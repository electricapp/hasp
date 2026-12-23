use crate::error::{Context, Result, bail};
use crate::manifest::InjectMode;
use crate::token::SecureToken;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

pub(crate) const FORWARD_PROXY_READY_MAGIC: &str = "HASP_FORWARD_PROXY_READY_V1";
pub(crate) const FORWARD_PROXY_DOMAINS_ENV: &str = "HASP_FWD_DOMAINS";
pub(crate) const FORWARD_PROXY_INJECT_ENV: &str = "HASP_FWD_INJECT";
pub(crate) const FORWARD_PROXY_PREFIX_ENV: &str = "HASP_FWD_PREFIX";
pub(crate) const FORWARD_PROXY_AUTH_ENV: &str = "HASP_FWD_AUTH";
pub(crate) const FORWARD_PROXY_UPSTREAM_ADDRS_ENV: &str = "HASP_FWD_UPSTREAM_ADDRS";

const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024; // 16 KiB
const MAX_REQUEST_HEADERS: usize = 128;
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_RESPONSE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
/// Connection RATE limit (not a lifetime cap). A large dependency install
/// legitimately opens tens of thousands of `Connection: close` sockets over a
/// step's life, so a lifetime ceiling would kill the proxy mid-build. We bound
/// the rate instead and reject only bursts beyond it, recovering each window.
const CONN_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_CONNS_PER_WINDOW: u32 = 20_000;
const MAX_AUTH_FAILURES: u32 = 5;
/// How long to wait per `poll` tick before re-checking liveness deadlines.
const ACCEPT_TICK: std::time::Duration = std::time::Duration::from_secs(1);
/// Backstop idle timeout. Orphan cleanup is primarily driven by parent-process
/// liveness (see `run_internal`): when the orchestrator exits, this process is
/// reparented and `getppid()` changes, so we shut down promptly *without*
/// false-positiving on a legitimate build step that simply makes no network
/// call for a while. This idle timer only catches the pathological case where
/// reparenting is not observable; it is deliberately long so a slow-but-alive
/// step is never killed out from under itself.
const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_hours(1);

/// Run as `hasp --internal-forward-proxy`. Reads configuration from env vars,
/// binds to an ephemeral localhost port, and announces readiness on stdout.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_internal(args: &crate::cli::Args) -> Result<()> {
    crate::sandbox::phase1_deny_writes_and_syscalls(
        args.allow_unsandboxed,
        crate::sandbox::NetworkPolicy::Allow,
        false,
    )?;

    // Make the proxy non-dumpable before the secret enters our address space,
    // so a same-uid sibling (the sandboxed step) can't scrape it out of
    // /proc/<proxy>/mem. See sandbox::harden_process_dumpable.
    crate::sandbox::harden_process_dumpable()?;

    // Read secret from stdin pipe — NOT from environment variables.
    // /proc/PID/environ on Linux exposes the initial exec-time environment
    // forever, even after remove_var(). A same-UID child could read it.
    // The stdin pipe is consumed and closed; no procfs trace remains.
    let secret = SecureToken::from_stdin()?;
    let auth = SecureToken::from_env(FORWARD_PROXY_AUTH_ENV)?;

    let domains_raw = std::env::var(FORWARD_PROXY_DOMAINS_ENV)
        .context(format!("{FORWARD_PROXY_DOMAINS_ENV} not set"))?;
    let allowed_domains: Vec<String> = domains_raw
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if allowed_domains.is_empty() {
        bail!("Forward proxy has no allowed domains");
    }

    // Parse pre-resolved per-domain upstream addresses (avoids DNS
    // re-resolution per request, and lets us dial the IP that belongs to the
    // requested host rather than whichever domain sorted first).
    let upstream_map = parse_upstream_map()?;

    let inject_mode = match std::env::var(FORWARD_PROXY_INJECT_ENV)
        .unwrap_or_else(|_| "header".to_string())
        .as_str()
    {
        "header" => InjectMode::Header,
        "basic" => InjectMode::Basic,
        "none" => InjectMode::None,
        other => bail!("Unknown inject mode: {other}"),
    };

    let header_prefix =
        std::env::var(FORWARD_PROXY_PREFIX_ENV).unwrap_or_else(|_| "Bearer ".to_string());

    let tls_config = build_tls_config();

    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("Failed to bind forward proxy")?;
    let listen_addr = listener
        .local_addr()
        .context("Failed to determine forward proxy listen address")?;

    // Announce readiness
    {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        writeln!(lock, "{FORWARD_PROXY_READY_MAGIC}\t{listen_addr}")
            .context("Failed to announce forward proxy readiness")?;
        lock.flush()
            .context("Failed to flush forward proxy ready line")?;
    }

    // Non-blocking listener so we can wait via poll(2) and re-check liveness
    // between connections (TcpListener has no native accept timeout).
    listener
        .set_nonblocking(true)
        .context("Failed to set listener non-blocking mode")?;

    // Orphan detection: the orchestrator holds the secret's lifecycle and kills
    // this proxy when the step finishes. If the orchestrator instead dies (e.g.
    // OOM-killed), this process is reparented and getppid() changes — that, not
    // an idle timer, is our primary "the parent is gone, stop holding the
    // secret" signal, so a long-but-alive step is never killed mid-flight.
    // SAFETY: getppid() takes no arguments and always succeeds.
    #[allow(unsafe_code)]
    let orig_ppid = unsafe { libc::getppid() };

    let mut window_start = std::time::Instant::now();
    let mut window_conns = 0_u32;
    let mut auth_failures = 0_u32;
    let mut last_activity = std::time::Instant::now();
    loop {
        // Wait for a pending connection. poll(2) wakes immediately when one
        // arrives (no per-request latency) and lets us re-check liveness on a
        // timeout tick without busy-waiting.
        if !wait_for_connection(&listener, ACCEPT_TICK)? {
            // SAFETY: getppid() takes no arguments and always succeeds.
            #[allow(unsafe_code)]
            let ppid = unsafe { libc::getppid() };
            if ppid != orig_ppid {
                eprintln!("hasp forward-proxy: orchestrator exited, shutting down");
                return Ok(());
            }
            if last_activity.elapsed() > IDLE_TIMEOUT {
                eprintln!("hasp forward-proxy: idle backstop reached, shutting down");
                return Ok(());
            }
            continue;
        }

        let mut stream = match listener.accept() {
            Ok((s, _)) => {
                last_activity = std::time::Instant::now();
                s
            }
            // A client that connected then reset surfaces as a spurious wakeup
            // (WouldBlock) or a transient accept error (ECONNABORTED/EINTR).
            // None of these are fatal — skip the connection and keep serving.
            // The idle/parent-liveness checks above backstop a wedged listener.
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                ) {
                    eprintln!("hasp forward-proxy: accept error (continuing): {e}");
                }
                continue;
            }
        };
        // Switch accepted stream back to blocking, and set read/write timeouts
        // BEFORE any response write — including the reject paths below — so a
        // shutdown/reject write can never block on an unresponsive client.
        stream
            .set_nonblocking(false)
            .context("Failed to set stream blocking mode")?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_mins(1)))
            .context("Failed to set read timeout")?;
        stream
            .set_write_timeout(Some(std::time::Duration::from_mins(1)))
            .context("Failed to set write timeout")?;

        // Rate-limit connections per rolling window instead of a lifetime cap,
        // so a big install is throttled at worst — never fatally shut down.
        if window_start.elapsed() >= CONN_RATE_WINDOW {
            window_start = std::time::Instant::now();
            window_conns = 0;
        }
        window_conns += 1;
        if window_conns > MAX_CONNS_PER_WINDOW {
            let _ = write_http_error(&mut stream, 503, "Connection rate limit exceeded");
            continue;
        }
        if auth_failures >= MAX_AUTH_FAILURES {
            let _ = write_http_error(&mut stream, 403, "Too many auth failures");
            bail!("Forward proxy shutting down after {MAX_AUTH_FAILURES} auth failures");
        }

        // Only accept loopback clients. A reset between accept and peer_addr
        // surfaces as an error here — skip the connection rather than abort.
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        if !peer.ip().is_loopback() {
            let _ = write_http_error(&mut stream, 403, "Only loopback clients allowed");
            continue;
        }

        match handle_request(
            &mut stream,
            &secret,
            &auth,
            &allowed_domains,
            &upstream_map,
            inject_mode,
            &header_prefix,
            &tls_config,
        ) {
            Ok(()) => {}
            // Match only the proxy's *own* auth-failure marker, not arbitrary
            // upstream errors that happen to mention authentication.
            Err(ref err) if err.msg().contains("Forward proxy authentication failed") => {
                auth_failures += 1;
                // Truncate error to avoid leaking internals to client
                let _ = write_http_error(&mut stream, 403, "Authentication failed");
            }
            Err(ref err) => {
                eprintln!("hasp forward-proxy: request error: {err}");
                // handle_request only returns Err *before* any response byte is
                // written to the client, so a clean 502 cannot corrupt a
                // partially-forwarded response.
                let _ = write_http_error(&mut stream, 502, "Proxy error");
            }
        }
    }
}

/// Wait up to `timeout` for `listener` to have a pending connection. Returns
/// `true` if a connection may be ready to accept, `false` on timeout. Uses
/// poll(2) so there is neither the latency nor the CPU cost of sleep-polling.
fn wait_for_connection(listener: &TcpListener, timeout: std::time::Duration) -> Result<bool> {
    use std::os::unix::io::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: poll() reads/writes exactly the one pollfd we own for this call.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, timeout_ms) };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        // EINTR: treat as a timeout; the caller re-checks deadlines and retries.
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(crate::error::Error::from(err))
            .context("poll on forward proxy listener failed");
    }
    Ok(ret > 0)
}

/// Parse readiness line from a forward proxy subprocess.
pub(crate) fn read_ready_line(reader: impl Read) -> Result<SocketAddr> {
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("Failed to read forward proxy ready line")?;
    let line = line.trim_end_matches(['\r', '\n']);
    let parts: Vec<&str> = line.splitn(2, '\t').collect();
    if parts.len() != 2 || parts[0] != FORWARD_PROXY_READY_MAGIC {
        bail!("Malformed forward proxy ready line");
    }
    parts[1]
        .parse::<SocketAddr>()
        .context("Invalid forward proxy ready address")
}

/// Copy exactly `remaining` bytes from `reader` to `writer` through a
/// fixed-size buffer, so a large request body is never buffered whole (nor
/// zero-allocated up front).
fn stream_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: usize,
) -> std::io::Result<()> {
    let mut buf = [0_u8; 16 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        reader.read_exact(&mut buf[..want])?;
        writer.write_all(&buf[..want])?;
        remaining -= want;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_request(
    client: &mut TcpStream,
    secret: &SecureToken,
    auth: &SecureToken,
    allowed_domains: &[String],
    upstream_map: &[(String, Vec<SocketAddr>)],
    inject_mode: InjectMode,
    header_prefix: &str,
    tls_config: &Arc<rustls::ClientConfig>,
) -> Result<()> {
    // Parse HTTP request line + headers
    let mut reader = BufReader::new(
        client
            .try_clone()
            .context("Failed to clone client stream")?,
    );
    let req = parse_http_request(&mut reader)?;

    // Auth validation: the child process does not carry auth tokens (they are
    // not exposed in its environment). Access control relies on:
    //   1. BPF cgroup: only the sandboxed child can connect (Linux)
    //   2. Loopback-only: proxy rejects non-127.0.0.1 clients
    //   3. Ephemeral port: proxy binds to a random port
    // If an X-Hasp-Auth header IS present (e.g. from a testing tool), we
    // validate it as defense-in-depth. If absent, we allow the request —
    // the kernel sandbox is the real gate.
    let client_auth = req.headers.iter().find_map(|(k, v): &(String, String)| {
        if k.eq_ignore_ascii_case("x-hasp-auth") {
            Some(v.as_str())
        } else {
            None
        }
    });
    if let Some(provided_auth) = client_auth {
        let auth_ok = auth.with_unmasked(|auth_plain| {
            constant_time_eq(provided_auth.as_bytes(), auth_plain.as_bytes())
        });
        if !auth_ok {
            bail!("Forward proxy authentication failed");
        }
    }

    // Validate Host against domain allowlist (case-insensitive — DNS is case-insensitive)
    let host_domain = req.host.split(':').next().unwrap_or(&req.host);
    if !allowed_domains
        .iter()
        .any(|d| d.eq_ignore_ascii_case(host_domain))
    {
        bail!("Blocked request to disallowed domain: {host_domain}");
    }

    // The request body is streamed straight to the upstream after the headers
    // (see below) rather than buffered here — a client could otherwise force a
    // 64 MiB zero-filled allocation per request by declaring a large body.
    // Validate the declared length up front.
    if req.content_length > MAX_REQUEST_BODY_BYTES {
        bail!("Request body too large: {} bytes", req.content_length);
    }

    // Use the pre-resolved upstream addresses for the *requested* host — never
    // re-resolve DNS. Eliminates DNS rebinding between pre-resolution and
    // request time, and ensures a multi-domain grant dials the IP that belongs
    // to this request's host rather than whichever domain sorted first. The
    // BPF cgroup on this proxy already only allows these IPs.
    let upstream_addrs = upstream_map
        .iter()
        .find(|(domain, _)| domain.eq_ignore_ascii_case(host_domain))
        .map(|(_, addrs)| addrs.as_slice())
        .filter(|addrs| !addrs.is_empty())
        .context("No pre-resolved upstream addresses for the requested host")?;

    let server_name = rustls::pki_types::ServerName::try_from(host_domain.to_string())
        .map_err(|e| format!("Invalid server name: {e}"))?;
    let mut tls_conn = rustls::ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|e| format!("TLS connection setup failed: {e}"))?;

    // Try each pre-resolved address in turn so a single dead anycast/rotation
    // member doesn't fail an otherwise-serviceable request. All candidates are
    // already in the BPF allowlist.
    let mut tcp = None;
    let mut last_err: Option<std::io::Error> = None;
    for addr in upstream_addrs {
        match TcpStream::connect(addr) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(mut tcp) = tcp else {
        let err = last_err.map_or_else(|| "no upstream addresses".to_string(), |e| e.to_string());
        bail!("Failed to connect to any upstream for {host_domain}: {err}");
    };
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .context("Failed to set upstream read timeout")?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .context("Failed to set upstream write timeout")?;

    let mut tls_stream = rustls::Stream::new(&mut tls_conn, &mut tcp);

    // Write request line
    write!(tls_stream, "{} {} HTTP/1.1\r\n", req.method, req.path)
        .context("Failed to write upstream request line")?;
    write!(tls_stream, "Host: {}\r\n", req.host).context("Failed to write upstream Host header")?;

    // Inject credential
    match inject_mode {
        InjectMode::Header => {
            secret.with_unmasked(|plain| -> Result<()> {
                write!(tls_stream, "Authorization: {header_prefix}{plain}\r\n")
                    .context("Failed to write Authorization header")
            })?;
        }
        InjectMode::Basic => {
            secret.with_unmasked(|plain| -> Result<()> {
                let mut encoded = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    plain.as_bytes(),
                );
                let result = write!(tls_stream, "Authorization: Basic {encoded}\r\n")
                    .context("Failed to write Basic auth header");
                // Scrub the base64-encoded secret from the heap before drop.
                // Without this, the encoded credential persists in freed memory
                // until mimalloc reuses the page.
                crate::token::scrub_string(&mut encoded);
                result
            })?;
        }
        InjectMode::None => {}
    }

    // Forward remaining headers (skip rewritten/injected ones)
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "authorization"
                | "x-hasp-auth"
                | "content-length"
                | "connection"
                | "transfer-encoding"
        ) {
            continue;
        }
        // Reject headers containing CR/LF to prevent header injection
        if name.bytes().any(|b| b == b'\r' || b == b'\n')
            || value.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            continue;
        }
        write!(tls_stream, "{name}: {value}\r\n").context("Failed to write upstream header")?;
    }

    // Emit Content-Length whenever there is a body, or when the client sent one
    // explicitly (including `Content-Length: 0` on a body-less POST/PUT, which
    // some upstreams require — dropping it yields a spurious 411 Length Required).
    if req.content_length > 0 || req.has_content_length {
        write!(tls_stream, "Content-Length: {}\r\n", req.content_length)
            .context("Failed to write Content-Length")?;
    }
    write!(tls_stream, "Connection: close\r\n").context("Failed to write Connection header")?;
    write!(tls_stream, "\r\n").context("Failed to end upstream headers")?;

    // Stream the body from the client to the upstream in fixed-size chunks
    // rather than buffering it all in memory first.
    if req.content_length > 0 {
        stream_exact(&mut reader, &mut tls_stream, req.content_length)
            .context("Failed to stream upstream body")?;
    }
    tls_stream.flush().context("Failed to flush upstream")?;

    // Stream response back to client through a fixed-size copy buffer.
    // Cap total bytes to prevent OOM from a malicious/broken upstream.
    //
    // Once the first response byte has been forwarded we are committed to this
    // byte stream: splicing an HTTP error onto it (or appending a second
    // response) would corrupt it. So after `response_started`, any further
    // problem is logged and we simply stop — the client sees a (possibly
    // truncated) but uncorrupted response, never a 502 glued onto the body.
    let mut total_forwarded = 0_u64;
    let mut response_started = false;
    let mut copy_buf = [0_u8; 16 * 1024]; // 16 KiB streaming buffer
    loop {
        let n = match tls_stream.read(&mut copy_buf) {
            Ok(n) => n,
            // rustls returns UnexpectedEof when the server closes the TCP
            // connection without a TLS close_notify (common for load balancers
            // and many origins). The response is complete; treat it as EOF
            // rather than an error so we don't append a bogus 502.
            Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                if response_started {
                    eprintln!(
                        "hasp forward-proxy: upstream read error after {total_forwarded} bytes: {e}"
                    );
                    break;
                }
                return Err(crate::error::Error::from(e))
                    .context("Failed to read upstream response");
            }
        };
        if n == 0 {
            break;
        }
        total_forwarded += n as u64;
        if total_forwarded > MAX_RESPONSE_BYTES {
            // Already streaming — can't cleanly signal an error, so truncate.
            eprintln!(
                "hasp forward-proxy: upstream response exceeded {MAX_RESPONSE_BYTES} bytes, truncating"
            );
            break;
        }
        if client.write_all(&copy_buf[..n]).is_err() {
            // Client hung up mid-response; nothing left to salvage.
            return Ok(());
        }
        response_started = true;
    }
    client.flush().ok();

    Ok(())
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    content_length: usize,
    has_content_length: bool,
}

/// Parse HTTP/1.1 request line + headers.
fn parse_http_request(reader: &mut BufReader<TcpStream>) -> Result<HttpRequest> {
    let mut total_read = 0_usize;
    let (method, path) = parse_request_line(reader, &mut total_read)?;
    let parsed = parse_headers(reader, &mut total_read)?;

    if parsed.host.is_empty() {
        bail!("HTTP request missing Host header");
    }
    // Reject control characters in Host — prevents header injection
    // when the Host value is written to the upstream request.
    if parsed.host.bytes().any(|b| b.is_ascii_control()) {
        bail!("Host header contains control characters");
    }

    Ok(HttpRequest {
        method,
        path,
        host: parsed.host,
        headers: parsed.headers,
        content_length: parsed.content_length,
        has_content_length: parsed.has_content_length,
    })
}

/// Read and validate the HTTP request line, returning `(method, path)`.
fn parse_request_line(
    reader: &mut BufReader<TcpStream>,
    total_read: &mut usize,
) -> Result<(String, String)> {
    let mut request_line = String::new();
    // Bound the single-line read so a peer that sends a huge line with no
    // newline can't grow the String past the header budget before the check.
    let n = reader
        .by_ref()
        .take(MAX_REQUEST_HEADER_BYTES as u64 + 1)
        .read_line(&mut request_line)
        .context("Failed to read HTTP request line")?;
    *total_read += n;
    if *total_read > MAX_REQUEST_HEADER_BYTES {
        bail!("HTTP request headers too large");
    }

    let request_line = request_line.trim_end();
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() != 3 {
        // Truncate on a char boundary — the request line is attacker-controlled
        // and a byte slice could split a multibyte UTF-8 sequence and panic.
        let preview: String = request_line.chars().take(64).collect();
        bail!("Malformed HTTP request line (truncated: {preview:?})");
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    if !parts[2].starts_with("HTTP/") {
        bail!("Invalid HTTP version in request line");
    }

    // Reject control characters in method/path — prevents HTTP response
    // splitting and header injection via the request line.
    if method.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        bail!("HTTP method contains invalid characters");
    }
    if path.bytes().any(|b| b.is_ascii_control()) {
        bail!("HTTP path contains control characters");
    }

    // Reject methods that could be used for tunneling or reflection attacks.
    // Case-insensitive: a lenient upstream may honor lowercase `trace`, which
    // would reflect the injected `Authorization: <secret>` header straight back
    // to the child — so `trace`/`track`/`connect` must be blocked too.
    if ["CONNECT", "TRACE", "TRACK"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
    {
        bail!("Blocked forbidden HTTP method: {method}");
    }

    // Reject absolute URIs in the request path — a child sending
    // "GET http://evil.com/ HTTP/1.1" with "Host: allowed.com" would
    // pass the Host allowlist but could cause the upstream (or any
    // intermediary) to follow the absolute URI, leaking the injected
    // Authorization header to an attacker-controlled server.
    if path.contains("://") {
        bail!("Absolute URI in request path is forbidden");
    }
    if !path.starts_with('/') {
        bail!("Request path must start with /");
    }

    Ok((method, path))
}

struct ParsedHeaders {
    headers: Vec<(String, String)>,
    host: String,
    content_length: usize,
    has_content_length: bool,
}

/// Read HTTP headers up to the blank line that ends them.
fn parse_headers(
    reader: &mut BufReader<TcpStream>,
    total_read: &mut usize,
) -> Result<ParsedHeaders> {
    let mut headers = Vec::with_capacity(32);
    let mut host = String::new();
    let mut content_length = 0_usize;
    let mut has_content_length = false;

    loop {
        if headers.len() >= MAX_REQUEST_HEADERS {
            bail!("Too many HTTP headers (max {MAX_REQUEST_HEADERS})");
        }
        let mut line = String::new();
        // Bound each header line to the remaining header budget so a single
        // newline-less line can't OOM the proxy (the cumulative check below
        // only fires after the line is fully read).
        let remaining = (MAX_REQUEST_HEADER_BYTES - *total_read) as u64 + 1;
        let n = reader
            .by_ref()
            .take(remaining)
            .read_line(&mut line)
            .context("Failed to read HTTP header")?;
        *total_read += n;
        if *total_read > MAX_REQUEST_HEADER_BYTES {
            bail!("HTTP request headers too large");
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if name.eq_ignore_ascii_case("host") {
                host.clone_from(&value);
            }
            if name.eq_ignore_ascii_case("content-length") {
                // Don't silently coerce a bad Content-Length to 0 — that would
                // forward a body-less request and hide the malformed input.
                content_length = value.parse().map_err(|_| {
                    crate::error::Error::new(format!("Invalid Content-Length header: `{value}`"))
                })?;
                has_content_length = true;
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                // We only support Content-Length framing. A chunked body would
                // otherwise be left unread and silently dropped, so reject it.
                bail!("Transfer-Encoding is not supported by this proxy");
            }
            headers.push((name, value));
        }
    }

    Ok(ParsedHeaders {
        headers,
        host,
        content_length,
        has_content_length,
    })
}

/// Parse the per-domain upstream map from the environment. Format is
/// `domain=addr1;addr2|domain2=addr3` — one group per domain, addresses
/// separated by `;`, groups by `|`. None of these separators can appear in a
/// validated domain (`[a-z0-9.-]`) or a `SocketAddr` rendering, so the split
/// is unambiguous.
fn parse_upstream_map() -> Result<Vec<(String, Vec<SocketAddr>)>> {
    let raw = std::env::var(FORWARD_PROXY_UPSTREAM_ADDRS_ENV)
        .context(format!("{FORWARD_PROXY_UPSTREAM_ADDRS_ENV} not set"))?;
    parse_upstream_map_str(&raw)
}

fn parse_upstream_map_str(raw: &str) -> Result<Vec<(String, Vec<SocketAddr>)>> {
    let mut map = Vec::new();
    for group in raw.split('|').filter(|g| !g.is_empty()) {
        let (domain, addrs_raw) = group
            .split_once('=')
            .context(format!("Malformed upstream map entry: `{group}`"))?;
        let mut addrs = Vec::new();
        for part in addrs_raw.split(';').filter(|p| !p.is_empty()) {
            addrs.push(
                part.parse::<SocketAddr>()
                    .context(format!("Invalid upstream address: `{part}`"))?,
            );
        }
        if addrs.is_empty() {
            bail!("Forward proxy domain `{domain}` has no upstream addresses");
        }
        map.push((domain.to_string(), addrs));
    }
    if map.is_empty() {
        bail!("Forward proxy received empty upstream address set");
    }
    Ok(map)
}

fn build_tls_config() -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(config)
}

fn write_http_error(stream: &mut TcpStream, code: u16, message: &str) -> Result<()> {
    let reason = match code {
        403 => "Forbidden",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let body = format!("{code} {reason}: {message}\n");
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .context("Failed to write HTTP error response")?;
    stream.flush().context("Failed to flush HTTP error")?;
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ready_line_round_trips() {
        let mut buf = Vec::new();
        writeln!(buf, "{FORWARD_PROXY_READY_MAGIC}\t127.0.0.1:9999").unwrap();
        let addr = read_ready_line(buf.as_slice()).unwrap();
        assert_eq!(addr, "127.0.0.1:9999".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn stream_exact_copies_exact_bytes_across_chunks() {
        // Larger than the 16 KiB internal buffer to exercise the chunk loop,
        // and with trailing bytes that must NOT be copied.
        let src: Vec<u8> = (0..40_000).map(|i| u8::try_from(i % 256).unwrap()).collect();
        let mut reader = src.as_slice();
        let mut out: Vec<u8> = Vec::new();
        stream_exact(&mut reader, &mut out, 30_000).unwrap();
        assert_eq!(out.len(), 30_000);
        assert_eq!(out, &src[..30_000]);
        // The remaining 10_000 bytes are still available in the reader.
        assert_eq!(reader.len(), 10_000);
    }

    #[test]
    fn stream_exact_errors_when_source_short() {
        let src = [1_u8, 2, 3];
        let mut reader = src.as_slice();
        let mut out: Vec<u8> = Vec::new();
        assert!(stream_exact(&mut reader, &mut out, 10).is_err());
    }

    #[test]
    fn rejects_malformed_ready_line() {
        let buf = b"WRONG_MAGIC\t127.0.0.1:9999\n";
        read_ready_line(&buf[..]).unwrap_err();
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"world"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }

    /// Helper: feed raw bytes into `parse_http_request` via a loopback socket pair.
    fn parse_raw_request(raw: &[u8]) -> Result<HttpRequest> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(raw).unwrap();
        drop(client);
        let (server, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(server);
        parse_http_request(&mut reader)
    }

    #[test]
    fn rejects_absolute_uri_in_path() {
        let req = parse_raw_request(b"GET http://evil.com/ HTTP/1.1\r\nHost: allowed.com\r\n\r\n");
        let err = req.unwrap_err();
        assert!(
            err.msg().contains("Absolute URI") || err.msg().contains("must start with /"),
            "expected path rejection, got: {err}"
        );
    }

    #[test]
    fn rejects_path_not_starting_with_slash() {
        let req = parse_raw_request(b"GET evil.com/path HTTP/1.1\r\nHost: allowed.com\r\n\r\n");
        req.unwrap_err();
    }

    #[test]
    fn rejects_connect_method() {
        let req = parse_raw_request(b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com\r\n\r\n");
        let err = req.unwrap_err();
        assert!(
            err.msg().contains("forbidden"),
            "expected method rejection, got: {err}"
        );
    }

    #[test]
    fn rejects_trace_method() {
        let req = parse_raw_request(b"TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        req.unwrap_err();
    }

    #[test]
    fn rejects_method_with_control_chars() {
        let req = parse_raw_request(b"GET\x00DROP / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        req.unwrap_err();
    }

    #[test]
    fn rejects_path_with_control_chars() {
        let req = parse_raw_request(b"GET /\x00evil HTTP/1.1\r\nHost: example.com\r\n\r\n");
        req.unwrap_err();
    }

    #[test]
    fn rejects_host_with_control_chars() {
        let req = parse_raw_request(b"GET / HTTP/1.1\r\nHost: example.com\r\nevil\r\n\r\n");
        // The \r\n in Host causes read_line to split, so Host = "example.com"
        // and "evil" becomes a separate (headerless) line that's ignored.
        // This is safe — but let's verify the parsed Host is clean.
        let parsed = req.unwrap();
        assert_eq!(parsed.host, "example.com");
    }

    #[test]
    fn rejects_oversized_headers() {
        let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
        // Add headers until we exceed MAX_REQUEST_HEADER_BYTES (16 KiB)
        for i in 0..200 {
            req.extend_from_slice(format!("X-Pad-{i}: {}\r\n", "A".repeat(100)).as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        let result = parse_raw_request(&req);
        result.unwrap_err();
    }

    #[test]
    fn accepts_valid_get_request() {
        let req = parse_raw_request(
            b"GET /v2/package HTTP/1.1\r\nHost: registry.npmjs.org\r\nAccept: application/json\r\n\r\n",
        );
        let parsed = req.unwrap();
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/v2/package");
        assert_eq!(parsed.host, "registry.npmjs.org");
        assert_eq!(parsed.content_length, 0);
    }

    #[test]
    fn parses_content_length() {
        let req = parse_raw_request(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\n\r\n",
        );
        let parsed = req.unwrap();
        assert_eq!(parsed.content_length, 42);
    }

    #[test]
    fn rejects_chunked_transfer_encoding() {
        // A chunked body would otherwise be left unread and silently dropped.
        let req = parse_raw_request(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let err = req.unwrap_err();
        assert!(
            err.msg().contains("Transfer-Encoding"),
            "expected transfer-encoding rejection, got: {err}"
        );
    }

    #[test]
    fn rejects_unparseable_content_length() {
        // A bad Content-Length must error, not silently coerce to 0 (which
        // would forward a body-less request and hide the malformed input).
        let req = parse_raw_request(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: notanumber\r\n\r\n",
        );
        let err = req.unwrap_err();
        assert!(
            err.msg().contains("Content-Length"),
            "expected content-length rejection, got: {err}"
        );
    }

    #[test]
    fn upstream_map_round_trips_multiple_domains() {
        let raw =
            "api.github.com=140.82.121.6:443;140.82.121.5:443|uploads.github.com=140.82.121.9:443";
        let map = parse_upstream_map_str(raw).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].0, "api.github.com");
        assert_eq!(map[0].1.len(), 2);
        assert_eq!(map[1].0, "uploads.github.com");
        assert_eq!(
            map[1].1[0],
            "140.82.121.9:443".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn upstream_map_selects_addr_for_requested_host() {
        // Regression: a request to the second domain must dial that domain's
        // IP, not whichever domain happened to be listed first.
        let map = parse_upstream_map_str("a.example.com=10.0.0.1:443|b.example.com=10.0.0.2:443")
            .unwrap();
        let pick = |host: &str| {
            map.iter()
                .find(|(d, _)| d.eq_ignore_ascii_case(host))
                .and_then(|(_, addrs)| addrs.first())
                .copied()
        };
        assert_eq!(pick("b.example.com"), Some("10.0.0.2:443".parse().unwrap()));
        assert_eq!(pick("A.EXAMPLE.COM"), Some("10.0.0.1:443".parse().unwrap()));
        assert_eq!(pick("c.example.com"), None);
    }

    #[test]
    fn upstream_map_rejects_empty() {
        parse_upstream_map_str("").unwrap_err();
    }
}
