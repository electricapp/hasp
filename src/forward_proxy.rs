//! `hasp exec`'s forward proxy: plain HTTP in on loopback, HTTPS out to a fixed
//! set of domains, with one credential added on the way.
//!
//! Each domain gets its own port, so a client only needs a base URL
//! (`http://127.0.0.1:<port>`) and the port alone says where a request goes.

use crate::error::{Context, Result, bail};
use crate::manifest::InjectMode;
use crate::token::{self, SecureToken};
use std::fmt::Display;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const FORWARD_PROXY_READY_MAGIC: &str = "HASP_FORWARD_PROXY_READY_V2";
pub(crate) const FORWARD_PROXY_INJECT_ENV: &str = "HASP_FWD_INJECT";
pub(crate) const FORWARD_PROXY_PREFIX_ENV: &str = "HASP_FWD_PREFIX";
pub(crate) const FORWARD_PROXY_UPSTREAMS_ENV: &str = "HASP_FWD_UPSTREAMS";
pub(crate) const FORWARD_PROXY_PARENT_ENV: &str = "HASP_FWD_PARENT_PID";

const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024; // 16 KiB
const MAX_REQUEST_HEADERS: usize = 128;
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_RESPONSE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// Requests served at once. Package managers open a few dozen connections at
/// most; further ones wait in the queue and the listen backlog.
const WORKERS: usize = 64;
/// How long a client may take to send its request head. Clients open spare
/// connections they may never use, and each one occupies a worker this long.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest pause while a request body or a response is on its way.
const CLIENT_TIMEOUT: Duration = Duration::from_mins(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the accept loop sleeps before it checks again that hasp is alive.
const LIVENESS_TICK: Duration = Duration::from_secs(1);

/// Why a request got an error response instead of being forwarded.
#[derive(Debug)]
struct Refusal {
    status: u16,
    reason: String,
}

impl Refusal {
    fn new(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }
}

type Handled<T> = std::result::Result<T, Refusal>;

trait OrRefuse<T> {
    fn or_refuse(self, status: u16, what: &str) -> Handled<T>;
}

impl<T, E: Display> OrRefuse<T> for std::result::Result<T, E> {
    fn or_refuse(self, status: u16, what: &str) -> Handled<T> {
        self.map_err(|e| Refusal::new(status, format!("{what}: {e}")))
    }
}

/// One domain and the addresses resolved for it before the step started. DNS is
/// never consulted again, so a later rebinding can't redirect the credential.
struct Upstream {
    domain: String,
    server_name: rustls::pki_types::ServerName<'static>,
    addrs: Vec<SocketAddr>,
    /// Index of the address that answered last, so that one dead address costs
    /// a single connect timeout rather than one per request.
    preferred: AtomicUsize,
}

/// The secret, and how it goes into the `Authorization` header.
struct Credential {
    prefix: String,
    base64: bool,
    secret: SecureToken,
}

struct Proxy {
    upstreams: Vec<Upstream>,
    /// `None` leaves the client's own `Authorization` header alone.
    credential: Option<Credential>,
    tls: Arc<rustls::ClientConfig>,
}

/// Run as `hasp --internal-forward-proxy`. Reads its configuration from env
/// vars and the secret from stdin, binds one loopback port per domain, and
/// announces them on stdout.
pub(crate) fn run_internal(args: &crate::cli::Args) -> Result<()> {
    crate::sandbox::phase1_deny_writes_and_syscalls(
        args.allow_unsandboxed,
        crate::sandbox::NetworkPolicy::Allow,
        false,
    )?;

    // Make the proxy non-dumpable before the secret enters our address space,
    // so another process of the same user can't scrape it out of
    // /proc/<proxy>/mem. See sandbox::harden_process_dumpable.
    crate::sandbox::harden_process_dumpable()?;

    let upstreams = parse_upstreams(&env(FORWARD_PROXY_UPSTREAMS_ENV)?)?;
    let parent = env(FORWARD_PROXY_PARENT_ENV)?
        .parse::<u32>()
        .context(format!("{FORWARD_PROXY_PARENT_ENV} is not a process ID"))?;

    // The secret comes through stdin — NOT the environment, which stays
    // readable in /proc/<pid>/environ for as long as the process lives. Its
    // arrival also means that hasp has put this process in its egress cgroup.
    let credential = match InjectMode::parse(&env(FORWARD_PROXY_INJECT_ENV)?)? {
        InjectMode::Header => Some(Credential {
            prefix: env(FORWARD_PROXY_PREFIX_ENV)?,
            base64: false,
            secret: SecureToken::from_stdin()?,
        }),
        InjectMode::Basic => Some(Credential {
            prefix: "Basic ".to_string(),
            base64: true,
            secret: SecureToken::from_stdin()?,
        }),
        InjectMode::None => {
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink())
                .context("Failed to wait for hasp on stdin")?;
            None
        }
    };

    let listeners = upstreams
        .iter()
        .map(|_| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            // accept() must not block: poll() can report a connection that is
            // gone again by the time it is accepted.
            listener.set_nonblocking(true)?;
            Ok(listener)
        })
        .collect::<std::io::Result<Vec<_>>>()
        .context("Failed to bind forward proxy")?;

    let pool = Pool::new(Proxy {
        upstreams,
        credential,
        tls: build_tls_config(),
    });
    announce(&listeners)?;
    accept_loop(&listeners, parent, pool)
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).context(format!("{name} not set"))
}

fn announce(listeners: &[TcpListener]) -> Result<()> {
    let addrs = listeners
        .iter()
        .map(|l| l.local_addr().map(|a| a.to_string()))
        .collect::<std::io::Result<Vec<_>>>()
        .context("Failed to determine forward proxy listen address")?
        .join(",");
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{FORWARD_PROXY_READY_MAGIC}\t{addrs}")
        .and_then(|()| stdout.flush())
        .context("Failed to announce forward proxy readiness")
}

/// Parse the readiness line from a forward proxy subprocess: one address per
/// domain, in the order the domains were given.
pub(crate) fn read_ready_line(reader: impl Read) -> Result<Vec<SocketAddr>> {
    let mut line = String::new();
    BufReader::new(reader)
        .read_line(&mut line)
        .context("Failed to read forward proxy ready line")?;
    let Some((FORWARD_PROXY_READY_MAGIC, addrs)) =
        line.trim_end_matches(['\r', '\n']).split_once('\t')
    else {
        bail!("Malformed forward proxy ready line");
    };
    addrs
        .split(',')
        .map(|addr| {
            addr.parse::<SocketAddr>()
                .context("Invalid forward proxy ready address")
        })
        .collect()
}

// ─── Connections ────────────────────────────────────────────────────────────

/// An accepted connection and the index of the listener it came in on.
type Job = (TcpStream, usize);

/// Worker threads, started as connections need them.
struct Pool {
    proxy: Arc<Proxy>,
    queue: SyncSender<Job>,
    waiting: Arc<Mutex<Receiver<Job>>>,
    /// Workers without a connection. Counted down when one is queued, not when
    /// a worker picks it up, so that two connections never count on the same one.
    idle: Arc<AtomicUsize>,
    started: usize,
}

impl Pool {
    fn new(proxy: Proxy) -> Self {
        let (queue, waiting) = sync_channel(WORKERS);
        Self {
            proxy: Arc::new(proxy),
            queue,
            waiting: Arc::new(Mutex::new(waiting)),
            idle: Arc::default(),
            started: 0,
        }
    }

    /// Queue a connection. Blocks while `WORKERS` are busy and as many
    /// connections are waiting.
    fn dispatch(&mut self, job: Job) -> Result<()> {
        let claimed = self
            .idle
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if !claimed
            && self.started < WORKERS
            && let Err(err) = self.start_worker()
            // Out of threads: the ones there are will get to it.
            && self.started == 0
        {
            return Err(err);
        }
        self.queue
            .send(job)
            .context("All forward proxy workers are gone")
    }

    fn start_worker(&mut self) -> Result<()> {
        let proxy = Arc::clone(&self.proxy);
        let waiting = Arc::clone(&self.waiting);
        let idle = Arc::clone(&self.idle);
        std::thread::Builder::new()
            .spawn(move || {
                loop {
                    let job = waiting
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv();
                    let Ok((client, listener)) = job else {
                        return;
                    };
                    proxy.serve(&client, listener);
                    drop(client);
                    idle.fetch_add(1, Ordering::AcqRel);
                }
            })
            .context("Failed to start forward proxy worker")?;
        self.started += 1;
        Ok(())
    }
}

/// Hand incoming connections to the workers until hasp goes away. The kernel
/// kills this process when that happens on Linux; checking the parent on every
/// round covers other systems.
fn accept_loop(listeners: &[TcpListener], parent: u32, mut pool: Pool) -> Result<()> {
    use std::os::fd::AsRawFd;

    let mut fds: Vec<libc::pollfd> = listeners
        .iter()
        .map(|l| libc::pollfd {
            fd: l.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let count = libc::nfds_t::try_from(fds.len()).context("too many listeners")?;
    let tick = i32::try_from(LIVENESS_TICK.as_millis()).expect("a second fits in an i32");

    loop {
        if std::os::unix::process::parent_id() != parent {
            eprintln!("hasp forward-proxy: hasp exited, shutting down");
            return Ok(());
        }
        // SAFETY: poll() reads and writes exactly the `count` entries of `fds`.
        #[allow(unsafe_code)]
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), count, tick) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll on forward proxy listeners failed");
        }
        for (index, (fd, listener)) in fds.iter().zip(listeners).enumerate() {
            if fd.revents == 0 {
                continue;
            }
            match listener.accept() {
                Ok((client, _)) => pool.dispatch((client, index))?,
                // The client gave up before it was accepted.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    // Out of file descriptors, most likely. The connection stays
                    // pending, so without a pause this would spin.
                    eprintln!("hasp forward-proxy: accept error (continuing): {e}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

/// Who opened a connection.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Peer {
    OwnUser,
    OtherUser,
    /// Nobody: the client has closed its end already.
    Gone,
}

/// Find out whether `client` was opened by the user hasp runs as.
///
/// Any user on the machine can connect to a loopback port, and a request through
/// this proxy carries the secret. Processes of the same user are let in even
/// from outside the sandbox: they can already read the secret where hasp got it
/// from, the environment of the shell that started it. A token would not have
/// that gap, but it would have to travel in the URL, where too many clients
/// drop it, send it on as credentials, or need the path for themselves.
#[cfg(target_os = "linux")]
fn identify(client: &TcpStream) -> std::io::Result<Peer> {
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (client.peer_addr()?, client.local_addr()?)
    else {
        return Err(std::io::Error::other("not an IPv4 connection"));
    };
    // SAFETY: geteuid() takes no arguments and always succeeds.
    #[allow(unsafe_code)]
    let own = unsafe { libc::geteuid() };
    // The kernel produces the table in chunks and can skip an entry when others
    // vanish in between, so not finding the client is worth another look.
    for _ in 0..3 {
        if let Some(uid) = socket_owner(peer, local)? {
            return Ok(if uid == own {
                Peer::OwnUser
            } else {
                Peer::OtherUser
            });
        }
    }
    Ok(Peer::Gone)
}

/// Off Linux, `hasp exec` is a development aid without a sandbox.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
const fn identify(_client: &TcpStream) -> std::io::Result<Peer> {
    Ok(Peer::OwnUser)
}

/// The user that owns the TCP socket connected from `local` to `remote`, or
/// `None` if there is no such socket or no process has it open any more.
#[cfg(target_os = "linux")]
fn socket_owner(
    local: std::net::SocketAddrV4,
    remote: std::net::SocketAddrV4,
) -> std::io::Result<Option<u32>> {
    // A dual-stack client is listed in tcp6, as ::ffff:a.b.c.d.
    for (table, prefix) in [
        ("/proc/net/tcp", ""),
        ("/proc/net/tcp6", "0000000000000000FFFF0000"),
    ] {
        let hex = |addr: std::net::SocketAddrV4| {
            let ip = u32::from_ne_bytes(addr.ip().octets());
            format!("{prefix}{ip:08X}:{:04X}", addr.port())
        };
        let (local, remote) = (hex(local), hex(remote));
        let file = match std::fs::File::open(table) {
            Ok(file) => file,
            // No IPv6 on this machine.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            // sl local remote st queues timer retransmits uid timeout inode …
            let mut fields = line.split_ascii_whitespace().skip(1);
            if fields.next() == Some(&local) && fields.next() == Some(&remote) {
                let (uid, inode) = (fields.nth(4), fields.nth(1));
                // A closed socket is listed with inode 0, and with root as owner.
                return Ok(uid
                    .filter(|_| inode != Some("0"))
                    .and_then(|uid| uid.parse().ok()));
            }
            line.clear();
        }
    }
    Ok(None)
}

// ─── Requests ───────────────────────────────────────────────────────────────

impl Proxy {
    fn serve(&self, client: &TcpStream, listener: usize) {
        let refusal = match self.forward(client, listener) {
            Ok(()) => return,
            Err(refusal) => refusal,
        };
        eprintln!(
            "hasp forward-proxy: {}: {}",
            self.upstreams[listener].domain, refusal.reason
        );
        send_refusal(client, &refusal);
    }

    /// Serve one request. An error is only returned while the client has not
    /// received any part of the final response, so it can always be the answer.
    fn forward(&self, mut client: &TcpStream, listener: usize) -> Handled<()> {
        let prepare = |timeout| {
            client.set_nonblocking(false)?;
            client.set_nodelay(true)?;
            client.set_read_timeout(Some(timeout))?;
            client.set_write_timeout(Some(CLIENT_TIMEOUT))
        };
        prepare(HEAD_TIMEOUT).or_refuse(500, "cannot configure client connection")?;

        match identify(client).or_refuse(500, "cannot tell which user is connecting")? {
            Peer::OwnUser => {}
            Peer::OtherUser => {
                return Err(Refusal::new(
                    403,
                    "this proxy only serves the user that runs hasp",
                ));
            }
            Peer::Gone => return Ok(()),
        }

        let mut from_client = BufReader::new(client);
        let Some(request) = read_request(&mut from_client)? else {
            return Ok(());
        };
        let upstream = self.route(listener, &request.host)?;
        let body_length = request.content_length.unwrap_or(0);
        if body_length > MAX_REQUEST_BODY_BYTES {
            return Err(Refusal::new(
                413,
                format!("request body of {body_length} bytes exceeds {MAX_REQUEST_BODY_BYTES}"),
            ));
        }

        let mut tcp = upstream.connect()?;
        let mut tls =
            rustls::ClientConnection::new(Arc::clone(&self.tls), upstream.server_name.clone())
                .or_refuse(502, "TLS setup failed")?;
        let mut to_upstream = rustls::Stream::new(&mut tls, &mut tcp);

        let mut head = self.request_head(&request, &upstream.domain);
        let sent = to_upstream
            .write_all(&head)
            .and_then(|()| to_upstream.flush());
        token::scrub_bytes(&mut head);
        sent.or_refuse(502, "failed to send request to upstream")?;

        prepare(CLIENT_TIMEOUT).or_refuse(500, "cannot configure client connection")?;
        if body_length > 0 {
            // Clients that ask first wait for this answer before sending. The
            // upstream is not asked: everything it could object to is in the
            // head, and its answer is relayed below either way.
            if request.expects_continue {
                client
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .or_refuse(400, "client went away")?;
            }
            stream_exact(&mut from_client, &mut to_upstream, body_length)
                .and_then(|()| to_upstream.flush())
                .or_refuse(502, "failed to stream request body")?;
        }

        relay_response(&mut to_upstream, client)
    }

    /// Pick the upstream for a request that arrived on `listener`.
    ///
    /// A client configured with nothing but the proxy's URL names the proxy as
    /// `Host`; the port it used says which domain it wants. A client may also
    /// name any domain of this proxy itself.
    fn route(&self, listener: usize, host: &str) -> Handled<&Upstream> {
        let name = match host.split_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            Some(_) => return Err(Refusal::new(400, format!("invalid Host header {host:?}"))),
            None => host,
        };
        if name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost") {
            return Ok(&self.upstreams[listener]);
        }
        self.upstreams
            .iter()
            .find(|u| u.domain.eq_ignore_ascii_case(name))
            .ok_or_else(|| Refusal::new(403, format!("{name:?} is not an allowed domain")))
    }

    /// The complete request head, as one buffer: every separate write would
    /// become its own TLS record and, on a slow link, its own round trip.
    fn request_head(&self, request: &Request, domain: &str) -> Vec<u8> {
        let mut head = Vec::with_capacity(MAX_REQUEST_HEADER_BYTES);
        let mut line = |parts: &[&str]| {
            for part in parts {
                head.extend_from_slice(part.as_bytes());
            }
            head.extend_from_slice(b"\r\n");
        };

        line(&[&request.method, " ", &request.path, " HTTP/1.1"]);
        line(&["Host: ", domain]);
        for (name, value) in &request.headers {
            if self.forwards_header(name, request) {
                line(&[name, ": ", value]);
            }
        }
        // Kept even when it is 0: some servers insist on it for a POST or PUT.
        if let Some(length) = request.content_length {
            line(&["Content-Length: ", &length.to_string()]);
        }
        line(&["Connection: close"]);
        if let Some(credential) = &self.credential {
            credential.append_to(&mut head);
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    fn forwards_header(&self, name: &str, request: &Request) -> bool {
        // Written by request_head(), or answered here.
        const REPLACED: &[&str] = &["host", "content-length", "expect"];
        // About the connection to the client, not the one to the upstream.
        const HOP_BY_HOP: &[&str] = &[
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ];
        let is = |other: &str| name.eq_ignore_ascii_case(other);
        !(REPLACED.iter().chain(HOP_BY_HOP).any(|h| is(h))
            || request.connection_headers.iter().any(|h| is(h))
            || (self.credential.is_some() && is("authorization")))
    }
}

impl Credential {
    /// Append the `Authorization` line. The caller scrubs `head` once it is sent.
    fn append_to(&self, head: &mut Vec<u8>) {
        self.secret.with_unmasked(|plain| {
            // Growing the buffer later would move it and leave a copy of the
            // secret behind. Base64 needs less than twice the length.
            head.reserve(self.prefix.len() + 2 * plain.len() + 64);
            head.extend_from_slice(b"Authorization: ");
            head.extend_from_slice(self.prefix.as_bytes());
            if self.base64 {
                let mut encoded = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    plain.as_bytes(),
                );
                head.extend_from_slice(encoded.as_bytes());
                token::scrub_string(&mut encoded);
            } else {
                head.extend_from_slice(plain.as_bytes());
            }
            head.extend_from_slice(b"\r\n");
        });
    }
}

impl Upstream {
    fn new(domain: &str, addrs: Vec<SocketAddr>) -> Result<Self> {
        Ok(Self {
            domain: domain.to_string(),
            server_name: rustls::pki_types::ServerName::try_from(domain.to_string())
                .context(format!("Invalid server name `{domain}`"))?,
            addrs,
            preferred: AtomicUsize::new(0),
        })
    }

    /// Connect to the first address that answers. All of them are in the BPF
    /// allowlist.
    fn connect(&self) -> Handled<TcpStream> {
        let first = self.preferred.load(Ordering::Relaxed);
        let mut last_err = None;
        for offset in 0..self.addrs.len() {
            let index = (first + offset) % self.addrs.len();
            match TcpStream::connect_timeout(&self.addrs[index], CONNECT_TIMEOUT) {
                Ok(tcp) => {
                    self.preferred.store(index, Ordering::Relaxed);
                    tcp.set_nodelay(true)
                        .and_then(|()| tcp.set_read_timeout(Some(UPSTREAM_TIMEOUT)))
                        .and_then(|()| tcp.set_write_timeout(Some(UPSTREAM_TIMEOUT)))
                        .or_refuse(502, "cannot configure upstream connection")?;
                    return Ok(tcp);
                }
                Err(e) => last_err = Some(e),
            }
        }
        let err = last_err.map_or_else(|| "no addresses".to_string(), |e| e.to_string());
        Err(Refusal::new(
            502,
            format!("cannot connect to any address of {}: {err}", self.domain),
        ))
    }
}

/// Copy exactly `remaining` bytes from `reader` to `writer` through a
/// fixed-size buffer, so a large request body is never buffered whole.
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

/// Copy the upstream's response to the client as it arrives.
///
/// Once the first byte is through, nothing but the response may follow it. A
/// later problem is logged and ends the response early; it must not add an
/// error page to a half-sent body.
fn relay_response(upstream: &mut impl Read, mut client: &TcpStream) -> Handled<()> {
    let mut forwarded = 0_u64;
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let n = match upstream.read(&mut buf) {
            Ok(n) => n,
            // The server closed the connection without a TLS close_notify, as
            // many load balancers do. That ends the response.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) if forwarded > 0 => {
                eprintln!("hasp forward-proxy: upstream failed after {forwarded} bytes: {e}");
                return Ok(());
            }
            Err(e) => {
                return Err(Refusal::new(502, format!("no response from upstream: {e}")));
            }
        };
        if n == 0 {
            if forwarded == 0 {
                return Err(Refusal::new(502, "upstream closed without a response"));
            }
            return Ok(());
        }
        forwarded += n as u64;
        if forwarded > MAX_RESPONSE_BYTES {
            eprintln!("hasp forward-proxy: response exceeds {MAX_RESPONSE_BYTES} bytes, cut off");
            return Ok(());
        }
        if client.write_all(&buf[..n]).is_err() {
            // The client hung up; nothing left to do.
            return Ok(());
        }
    }
}

fn send_refusal(mut client: &TcpStream, refusal: &Refusal) {
    let title = match refusal.status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Internal Server Error",
    };
    let Refusal { status, reason } = refusal;
    let body = format!("hasp: {reason}\n");
    let response = format!(
        "HTTP/1.1 {status} {title}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    if client.write_all(response.as_bytes()).is_err() {
        return;
    }
    // Closing with unread input would reset the connection, and the client
    // could lose the response. Let it finish sending first, within limits.
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = client.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = std::io::copy(
        &mut client.take(4 * MAX_REQUEST_BODY_BYTES as u64),
        &mut std::io::sink(),
    );
}

// ─── Request parsing ────────────────────────────────────────────────────────

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    /// Headers the client's `Connection` header declares to be hop-by-hop.
    connection_headers: Vec<String>,
    content_length: Option<usize>,
    expects_continue: bool,
}

/// Read a request line and headers. `None` means that the client closed the
/// connection, or let the head timeout pass, without sending anything.
fn read_request(reader: &mut impl BufRead) -> Handled<Option<Request>> {
    match reader.fill_buf() {
        Ok([]) => return Ok(None),
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(Refusal::new(400, format!("cannot read request: {e}"))),
    }

    let mut budget = MAX_REQUEST_HEADER_BYTES;
    let (method, path) = parse_request_line(&read_head_line(reader, &mut budget)?)?;
    let mut request = Request {
        method,
        path,
        host: String::new(),
        headers: Vec::with_capacity(32),
        connection_headers: Vec::new(),
        content_length: None,
        expects_continue: false,
    };
    loop {
        let line = read_head_line(reader, &mut budget)?;
        if line.is_empty() {
            break;
        }
        if request.headers.len() >= MAX_REQUEST_HEADERS {
            return Err(Refusal::new(
                431,
                format!("more than {MAX_REQUEST_HEADERS} headers"),
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            request.add_header(name.trim(), value.trim())?;
        }
    }

    if request.host.is_empty() {
        return Err(Refusal::new(400, "missing Host header"));
    }
    Ok(Some(request))
}

/// Read one line of the request head, without its line ending, and take its
/// length off `budget`.
fn read_head_line(reader: &mut impl BufRead, budget: &mut usize) -> Handled<String> {
    let mut line = Vec::new();
    // One byte more than allowed tells "too long" from "exactly at the limit".
    let read = reader
        .by_ref()
        .take(*budget as u64 + 1)
        .read_until(b'\n', &mut line)
        .or_refuse(400, "cannot read request head")?;
    *budget = budget.checked_sub(read).ok_or_else(|| {
        Refusal::new(
            431,
            format!("request head exceeds {MAX_REQUEST_HEADER_BYTES} bytes"),
        )
    })?;
    if line.pop() != Some(b'\n') {
        return Err(Refusal::new(400, "connection closed inside request head"));
    }
    let line = String::from_utf8(line).or_refuse(400, "request head is not UTF-8")?;
    Ok(line.trim_end().to_string())
}

impl Request {
    fn add_header(&mut self, name: &str, value: &str) -> Handled<()> {
        // A bare CR (LF can't occur inside a line) could read as a line break
        // to the upstream and smuggle in a header of its own.
        if [name, value].iter().any(|s| s.contains(['\r', '\0'])) {
            return Err(Refusal::new(400, "control character in request header"));
        }
        let is = |other: &str| name.eq_ignore_ascii_case(other);
        if is("host") {
            self.host = value.to_string();
        } else if is("content-length") {
            let length = value
                .parse()
                .or_refuse(400, "invalid Content-Length header")?;
            self.content_length = Some(length);
        } else if is("transfer-encoding") {
            return Err(Refusal::new(
                411,
                "Transfer-Encoding is not supported, send a Content-Length",
            ));
        } else if is("connection") {
            self.connection_headers
                .extend(value.split(',').map(|h| h.trim().to_string()));
        } else if is("expect") {
            self.expects_continue = value.eq_ignore_ascii_case("100-continue");
        }
        self.headers.push((name.to_string(), value.to_string()));
        Ok(())
    }
}

/// Validate the HTTP request line, returning `(method, path)`.
fn parse_request_line(line: &str) -> Handled<(String, String)> {
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(path), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        // Escaped and shortened: the line is whatever the client sent.
        let preview: String = line.chars().take(64).collect();
        return Err(Refusal::new(
            400,
            format!("malformed request line {preview:?}"),
        ));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Refusal::new(400, "unsupported HTTP version"));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Refusal::new(400, "invalid characters in HTTP method"));
    }
    if path.bytes().any(|b| b.is_ascii_control()) {
        return Err(Refusal::new(400, "control character in request path"));
    }

    // TRACE makes the upstream echo the request, credential included, and
    // CONNECT would tunnel past this proxy. Case-insensitive, because a lenient
    // upstream may accept `trace`.
    if ["CONNECT", "TRACE", "TRACK"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
    {
        return Err(Refusal::new(
            405,
            format!("{method} is not allowed; use the proxy's URL as the base URL"),
        ));
    }

    // An absolute URI could make the upstream, or something in front of it, pass
    // the request and its credential on to another server. In the query string a
    // URL is just data.
    let before_query = path.split('?').next().unwrap_or(path);
    if !path.starts_with('/') || before_query.contains("://") {
        return Err(Refusal::new(
            400,
            "the request target must be a path; use the proxy's URL as the base URL",
        ));
    }

    Ok((method.to_string(), path.to_string()))
}

// ─── Configuration ──────────────────────────────────────────────────────────

/// Render upstreams for [`FORWARD_PROXY_UPSTREAMS_ENV`]:
/// `domain=addr1;addr2|domain2=addr3`. None of the separators can appear in a
/// validated domain (`[a-z0-9.-]`) or a `SocketAddr`.
pub(crate) fn encode_upstreams(upstreams: &[(String, Vec<SocketAddr>)]) -> String {
    upstreams
        .iter()
        .map(|(domain, addrs)| {
            let addrs: Vec<String> = addrs.iter().map(ToString::to_string).collect();
            format!("{domain}={}", addrs.join(";"))
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn parse_upstreams(raw: &str) -> Result<Vec<Upstream>> {
    if raw.is_empty() {
        bail!("Forward proxy received no upstream domains");
    }
    raw.split('|')
        .map(|group| {
            let (domain, addrs) = group
                .split_once('=')
                .context(format!("Malformed upstream entry: `{group}`"))?;
            let addrs = addrs
                .split(';')
                .map(|addr| {
                    addr.parse::<SocketAddr>()
                        .context(format!("Invalid upstream address: `{addr}`"))
                })
                .collect::<Result<Vec<_>>>()?;
            Upstream::new(domain, addrs)
        })
        .collect()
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::time::Instant;

    // ── A TLS upstream on loopback ──

    /// Accepts any certificate, so that the test upstream needs none on disk.
    #[derive(Debug)]
    struct AcceptAny;

    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    fn test_client_config() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny))
                .with_no_client_auth(),
        )
    }

    fn test_server_config() -> Arc<rustls::ServerConfig> {
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        let provider = crate::tls::provider();
        let key = provider.key_provider.load_private_key(key.into()).unwrap();
        let certificate = rustls::pki_types::CertificateDer::from(vec![0_u8]);
        let identity = rustls::sign::CertifiedKey::new(vec![certificate], key);
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(identity))),
        )
    }

    /// Start an upstream that reads one request and answers it with
    /// `answer(request)`. An empty answer closes the connection.
    fn upstream(answer: impl Fn(&str) -> String + Send + Sync + 'static) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = test_server_config();
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let (config, answer) = (Arc::clone(&config), Arc::clone(&answer));
                std::thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::StreamOwned::new(connection, tcp.unwrap());
                    let mut seen = Vec::new();
                    let mut buf = [0_u8; 4096];
                    while !is_complete(&seen) {
                        match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = tls.write_all(answer(std::str::from_utf8(&seen).unwrap()).as_bytes());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        addr
    }

    fn is_complete(request: &[u8]) -> bool {
        let text = String::from_utf8_lossy(request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |v| v.parse().unwrap());
        body.len() >= length
    }

    /// Answers with the request it received, so that tests can inspect it.
    fn echo(request: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{request}",
            request.len()
        )
    }

    fn secret(value: &str) -> SecureToken {
        SecureToken::from_string(value.to_string()).unwrap()
    }

    fn bearer(value: &str) -> Credential {
        Credential {
            prefix: "Bearer ".to_string(),
            base64: false,
            secret: secret(value),
        }
    }

    fn proxy(credential: Option<Credential>, upstreams: &[(&str, Vec<SocketAddr>)]) -> Proxy {
        Proxy {
            upstreams: upstreams
                .iter()
                .map(|(domain, addrs)| Upstream::new(domain, addrs.clone()).unwrap())
                .collect(),
            credential,
            tls: test_client_config(),
        }
    }

    /// Run `proxy` the way `run_internal` does and return its ports.
    fn start(proxy: Proxy) -> Vec<SocketAddr> {
        let listeners: Vec<TcpListener> = proxy
            .upstreams
            .iter()
            .map(|_| {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                listener
            })
            .collect();
        let addrs = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let pool = Pool::new(proxy);
        std::thread::spawn(move || {
            accept_loop(&listeners, std::os::unix::process::parent_id(), pool)
        });
        addrs
    }

    fn send(addr: SocketAddr, request: &str) -> String {
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }

    fn get(addr: SocketAddr, host: &str) -> String {
        send(addr, &format!("GET /pkg HTTP/1.1\r\nHost: {host}\r\n\r\n"))
    }

    // ── Routing ──

    #[test]
    fn a_plain_base_url_reaches_the_domain_behind_the_port() {
        let server = upstream(echo);
        let ports = start(proxy(
            Some(bearer("s3cret")),
            &[("one.test", vec![server]), ("two.test", vec![server])],
        ));
        for (port, domain) in ports.iter().zip(["one.test", "two.test"]) {
            for host in [port.to_string(), format!("localhost:{}", port.port())] {
                let response = get(*port, &host);
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                assert!(
                    response.contains(&format!("\r\nHost: {domain}\r\n")),
                    "{response}"
                );
                assert!(
                    response.contains("\r\nAuthorization: Bearer s3cret\r\n"),
                    "{response}"
                );
            }
        }
    }

    #[test]
    fn a_client_may_name_any_domain_of_the_proxy() {
        let server = upstream(echo);
        let ports = start(proxy(
            None,
            &[("one.test", vec![server]), ("two.test", vec![server])],
        ));
        for host in ["two.test", "TWO.test:8080"] {
            let response = get(ports[0], host);
            // Exactly the configured domain, whatever the client added to it.
            assert!(response.contains("\r\nHost: two.test\r\n"), "{response}");
        }
    }

    #[test]
    fn other_hosts_are_refused_without_contacting_the_upstream() {
        static CONTACTS: AtomicU32 = AtomicU32::new(0);
        let server = upstream(|request| {
            CONTACTS.fetch_add(1, Ordering::SeqCst);
            echo(request)
        });
        let port = start(proxy(Some(bearer("s")), &[("one.test", vec![server])]))[0];
        for (host, status) in [
            ("evil.test", 403),
            ("one.test.evil.test", 403),
            ("one.test:80@evil.test", 400),
            ("one.test:443.evil.test", 400),
        ] {
            let response = get(port, host);
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{host}: {response}"
            );
        }
        assert_eq!(CONTACTS.load(Ordering::SeqCst), 0);
    }

    // ── Credentials and headers ──

    #[test]
    fn the_credential_replaces_the_clients_own() {
        let server = upstream(echo);
        let request = "GET / HTTP/1.1\r\nHost: one.test\r\nauthorization: Bearer mine\r\n\r\n";

        let port = start(proxy(Some(bearer("s3cret")), &[("one.test", vec![server])]))[0];
        let response = send(port, request);
        assert!(response.contains("Bearer s3cret"), "{response}");
        assert!(!response.contains("mine"), "{response}");

        let basic = Credential {
            prefix: "Basic ".to_string(),
            base64: true,
            secret: secret("user:pass"),
        };
        let port = start(proxy(Some(basic), &[("one.test", vec![server])]))[0];
        let response = send(port, request);
        assert!(
            response.contains("\r\nAuthorization: Basic dXNlcjpwYXNz\r\n"),
            "{response}"
        );
        assert!(!response.contains("mine"), "{response}");
    }

    #[test]
    fn without_a_credential_the_clients_own_is_kept() {
        let server = upstream(echo);
        let port = start(proxy(None, &[("one.test", vec![server])]))[0];
        let response = send(
            port,
            "GET / HTTP/1.1\r\nHost: one.test\r\nAuthorization: Bearer mine\r\n\r\n",
        );
        assert!(
            response.contains("\r\nAuthorization: Bearer mine\r\n"),
            "{response}"
        );
    }

    #[test]
    fn hop_by_hop_headers_stay_with_the_client_connection() {
        let request = parse(
            "GET / HTTP/1.1\r\nHost: one.test\r\nConnection: X-Drop, keep-alive\r\n\
             X-Drop: 1\r\nKeep-Alive: timeout=5\r\nProxy-Authorization: Basic zzz\r\n\
             TE: trailers\r\nUpgrade: h2c\r\nX-Keep: 1\r\n\r\n",
        )
        .unwrap();
        let head = proxy(None, &[]).request_head(&request, "one.test");
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "GET / HTTP/1.1\r\nHost: one.test\r\nX-Keep: 1\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn appending_a_credential_never_moves_the_buffer_afterwards() {
        let request = parse("GET / HTTP/1.1\r\nHost: one.test\r\n\r\n").unwrap();
        let long = "x".repeat(60_000);
        for base64 in [false, true] {
            let credential = Credential {
                prefix: "Basic ".to_string(),
                base64,
                secret: secret(&long),
            };
            let mut head = Vec::with_capacity(1);
            credential.append_to(&mut head);
            assert!(head.capacity() - head.len() >= 2, "no room for the end");
        }
        let head = proxy(Some(bearer(&long)), &[]).request_head(&request, "one.test");
        assert!(head.ends_with(b"xxx\r\n\r\n"), "credential line incomplete");
    }

    // ── Concurrency and failover ──

    #[test]
    fn idle_connections_do_not_hold_up_requests() {
        let server = upstream(echo);
        let port = start(proxy(None, &[("one.test", vec![server])]))[0];
        let idle: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(port).unwrap()).collect();
        let started = Instant::now();
        let response = get(port, "one.test");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            started.elapsed() < HEAD_TIMEOUT / 2,
            "waited {:?} behind idle connections",
            started.elapsed()
        );
        drop(idle);
    }

    #[test]
    fn requests_are_served_in_parallel() {
        const DELAY: Duration = Duration::from_millis(400);
        let server = upstream(|request| {
            std::thread::sleep(DELAY);
            echo(request)
        });
        let port = start(proxy(None, &[("one.test", vec![server])]))[0];
        let started = Instant::now();
        let clients: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(move || get(port, "one.test")))
            .collect();
        for client in clients {
            let response = client.join().unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        // One after another they would need eight times the delay.
        assert!(
            started.elapsed() < DELAY * 4,
            "8 requests took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn idle_workers_are_reused() {
        let server = upstream(echo);
        let mut pool = Pool::new(proxy(None, &[("one.test", vec![server])]));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        for _ in 0..5 {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            pool.dispatch((listener.accept().unwrap().0, 0)).unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: one.test\r\n\r\n")
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            while pool.idle.load(Ordering::Acquire) == 0 {
                std::thread::yield_now();
            }
        }
        assert_eq!(pool.started, 1);
    }

    #[test]
    fn a_dead_address_is_skipped_and_remembered() {
        let dead = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let alive = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = Upstream::new("one.test", vec![dead, alive.local_addr().unwrap()]).unwrap();
        let tcp = upstream.connect().unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), alive.local_addr().unwrap());
        assert_eq!(upstream.preferred.load(Ordering::Relaxed), 1);

        let none = Upstream::new("one.test", vec![dead]).unwrap();
        assert_eq!(none.connect().unwrap_err().status, 502);
    }

    // ── Bodies and responses ──

    #[test]
    fn expect_100_continue_is_answered_before_the_body_is_sent() {
        let server = upstream(echo);
        let port = start(proxy(None, &[("one.test", vec![server])]))[0];
        let mut client = TcpStream::connect(port).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(
                b"PUT /up HTTP/1.1\r\nHost: one.test\r\nContent-Length: 5\r\n\
                  Expect: 100-continue\r\n\r\n",
            )
            .unwrap();
        let mut interim = [0_u8; 25];
        client.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"hello").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("\r\n\r\nhello"), "{response}");
        assert!(!response.contains("Expect"), "{response}");
    }

    #[test]
    fn an_oversized_body_is_refused_with_413_that_the_client_can_read() {
        let port = start(proxy(None, &[("one.test", vec![])]))[0];
        let length = MAX_REQUEST_BODY_BYTES + 1;
        let mut client = TcpStream::connect(port).unwrap();
        write!(
            client,
            "PUT / HTTP/1.1\r\nHost: one.test\r\nContent-Length: {length}\r\n\r\n"
        )
        .unwrap();
        // Like many HTTP libraries, send everything before looking for an answer.
        stream_exact(&mut std::io::repeat(b'x'), &mut client, length).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
    }

    #[test]
    fn an_upstream_that_says_nothing_is_reported_as_502() {
        let server = upstream(|_| String::new());
        let port = start(proxy(None, &[("one.test", vec![server])]))[0];
        let response = get(port, "one.test");
        assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    }

    #[test]
    fn a_connection_that_sends_nothing_is_closed_without_an_answer() {
        let port = start(proxy(None, &[("one.test", vec![])]))[0];
        let mut client = TcpStream::connect(port).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert_eq!(response, "");
    }

    #[test]
    fn stream_exact_copies_exact_bytes_across_chunks() {
        // Larger than the 16 KiB internal buffer to exercise the chunk loop,
        // and with trailing bytes that must NOT be copied.
        let src: Vec<u8> = (0..40_000)
            .map(|i| u8::try_from(i % 256).unwrap())
            .collect();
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
        stream_exact(&mut reader, &mut out, 10).unwrap_err();
    }

    // ── Who may connect ──

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_owner_finds_ipv4_and_dual_stack_clients() {
        // SAFETY: geteuid() takes no arguments and always succeeds.
        #[allow(unsafe_code)]
        let own = unsafe { libc::geteuid() };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), addr.port()));
        for target in [addr, mapped] {
            let _client = TcpStream::connect(target).unwrap();
            let (accepted, _) = listener.accept().unwrap();
            let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (
                accepted.peer_addr().unwrap(),
                accepted.local_addr().unwrap(),
            ) else {
                panic!("the listener is IPv4");
            };
            assert_eq!(socket_owner(peer, local).unwrap(), Some(own), "{target}");
            assert_eq!(identify(&accepted).unwrap(), Peer::OwnUser, "{target}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_closed_client_has_no_owner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        drop(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(identify(&accepted).unwrap(), Peer::Gone);
    }

    // ── Request parsing ──

    fn parse(raw: &str) -> Handled<Request> {
        read_request(&mut raw.as_bytes()).map(|request| request.expect("a request was sent"))
    }

    #[test]
    fn accepts_valid_get_request() {
        let request = parse(
            "GET /v2/package HTTP/1.1\r\nHost: registry.npmjs.org\r\nAccept: application/json\r\n\r\n",
        )
        .unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/v2/package");
        assert_eq!(request.host, "registry.npmjs.org");
        assert_eq!(request.content_length, None);
    }

    #[test]
    fn parses_content_length() {
        let request =
            parse("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\n\r\n");
        assert_eq!(request.unwrap().content_length, Some(42));
    }

    #[test]
    fn keeps_an_explicit_zero_content_length() {
        let request =
            parse("POST / HTTP/1.1\r\nHost: one.test\r\nContent-Length: 0\r\n\r\n").unwrap();
        let head = proxy(None, &[]).request_head(&request, "one.test");
        assert!(
            String::from_utf8(head)
                .unwrap()
                .contains("\r\nContent-Length: 0\r\n"),
            "some servers answer 411 without it"
        );
    }

    #[test]
    fn a_url_in_the_query_is_data() {
        let request =
            parse("GET /login?next=https://a.b/c HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(request.path, "/login?next=https://a.b/c");
    }

    #[test]
    fn refuses_bad_requests_with_the_right_status() {
        for (raw, status) in [
            // absolute and relative targets
            ("GET http://evil.com/ HTTP/1.1\r\nHost: a.test\r\n\r\n", 400),
            (
                "GET /http://evil.com/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
                400,
            ),
            ("GET evil.com/path HTTP/1.1\r\nHost: a.test\r\n\r\n", 400),
            // methods that reflect the credential or leave the proxy
            (
                "CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com\r\n\r\n",
                405,
            ),
            ("TRACE / HTTP/1.1\r\nHost: a.test\r\n\r\n", 405),
            ("trace / HTTP/1.1\r\nHost: a.test\r\n\r\n", 405),
            // control characters
            ("GET\0DROP / HTTP/1.1\r\nHost: a.test\r\n\r\n", 400),
            ("GET /\0evil HTTP/1.1\r\nHost: a.test\r\n\r\n", 400),
            (
                "GET / HTTP/1.1\r\nHost: a.test\r\nX: a\rAuthorization: b\r\n\r\n",
                400,
            ),
            // framing the proxy can't pass on
            (
                "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n",
                411,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n",
                411,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: notanumber\r\n\r\n",
                400,
            ),
            // incomplete
            ("GET / HTTP/1.1\r\n\r\n", 400),
            ("GET / HTTP/1.1\r\nHost: a.test\r\n", 400),
            ("GET / HTTP/1.1\r\nHost: a.te", 400),
            ("garbage\r\n\r\n", 400),
        ] {
            assert_eq!(parse(raw).unwrap_err().status, status, "{raw:?}");
        }
    }

    #[test]
    fn a_line_without_a_colon_does_not_reach_the_host() {
        let request = parse("GET / HTTP/1.1\r\nHost: example.com\r\nevil\r\n\r\n").unwrap();
        assert_eq!(request.host, "example.com");
    }

    #[test]
    fn refuses_oversized_heads() {
        let many = format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\n{}\r\n",
            "X: 1\r\n".repeat(MAX_REQUEST_HEADERS + 1)
        );
        let long = format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_REQUEST_HEADER_BYTES)
        );
        let endless = "A".repeat(2 * MAX_REQUEST_HEADER_BYTES);
        for raw in [many, long, endless] {
            assert_eq!(parse(&raw).unwrap_err().status, 431);
        }
    }

    // ── Configuration ──

    #[test]
    fn ready_line_round_trips() {
        let line = format!("{FORWARD_PROXY_READY_MAGIC}\t127.0.0.1:9999,127.0.0.1:9998\n");
        assert_eq!(
            read_ready_line(line.as_bytes()).unwrap(),
            vec![
                "127.0.0.1:9999".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:9998".parse().unwrap()
            ]
        );
    }

    #[test]
    fn rejects_malformed_ready_line() {
        for line in ["WRONG_MAGIC\t127.0.0.1:9999\n", "", "nonsense\n"] {
            read_ready_line(line.as_bytes()).unwrap_err();
        }
    }

    #[test]
    fn upstreams_round_trip_in_order() {
        let given: Vec<(String, Vec<SocketAddr>)> = vec![
            (
                "uploads.github.com".to_string(),
                vec!["140.82.121.9:443".parse().unwrap()],
            ),
            (
                "api.github.com".to_string(),
                vec![
                    "140.82.121.6:443".parse().unwrap(),
                    "[2001:db8::1]:443".parse().unwrap(),
                ],
            ),
        ];
        let parsed = parse_upstreams(&encode_upstreams(&given)).unwrap();
        let parsed: Vec<_> = parsed.into_iter().map(|u| (u.domain, u.addrs)).collect();
        assert_eq!(parsed, given);
    }

    #[test]
    fn rejects_unusable_upstreams() {
        for raw in ["", "one.test", "one.test=", "one.test=nonsense"] {
            assert!(parse_upstreams(raw).is_err(), "{raw:?} must be rejected");
        }
    }
}
