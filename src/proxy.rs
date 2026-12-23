use crate::error::{Context, Result, bail};
use crate::github::{
    self, Api, CommitSignals, CompareResult, CompareStatus, Failure, ReachabilityStatus, RepoInfo,
};

use crate::token::SecureToken;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicU32, Ordering},
    mpsc,
};
use std::time::Duration;

pub(crate) const PROXY_ADDR_ENV: &str = "HASP_PROXY_ADDR";
pub(crate) const PROXY_AUTH_ENV: &str = "HASP_PROXY_AUTH";
pub(crate) const GITHUB_ADDRS_ENV: &str = "HASP_GITHUB_ADDRS";
pub(crate) const READY_MAGIC: &str = "HASP_PROXY_READY_V1";

const MAX_MESSAGE_BYTES: usize = 4096;
/// Ten bounded commit summaries, at worst percent-encoded to three times their
/// size.
const MAX_COMPARE_MESSAGE_BYTES: usize = 16 * 1024;
/// Client-side cap for multi-KB responses (action.yml and attestation
/// bundles). This must exceed the *encoded* size the server can produce: the
/// server reads up to 4 MiB (`github/client.rs`) and percent-encodes `%`, CR,
/// LF, TAB and NUL. 8 MiB covers that with headroom.
const MAX_LARGE_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_API_CALLS_PER_RUN: u32 = 300;
const MAX_AUTH_FAILURES: u32 = 5;
/// Connections that never present the auth secret. Ones that do are not
/// limited: they come from the verifier, and the API call budget bounds what
/// they can cause.
const MAX_STRAY_CONNECTIONS: u32 = 1000;
/// How long either side waits for the other to send or take a request.
const LOCAL_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait per `poll` tick before re-checking liveness deadlines.
const ACCEPT_TICK: Duration = Duration::from_secs(1);
/// Backstop idle timeout. Orphan cleanup is primarily driven by parent-process
/// liveness: when the launcher exits (e.g. OOM-killed before `terminate_child`)
/// this process is reparented and `getppid()` changes, so we stop holding the
/// decrypted `GITHUB_TOKEN` promptly. This idle timer is only a safety net for
/// the case where reparenting is not observable.
const IDLE_TIMEOUT: Duration = Duration::from_mins(30);

// ─── Client ──────────────────────────────────────────────────────────────────

pub(crate) struct Client {
    proxy_addr: SocketAddr,
    /// `SecureToken` unmasks into a buffer it owns, so workers take turns.
    auth: Mutex<SecureToken>,
    response_timeout: Duration,
}

impl Client {
    /// `timeout_secs` is the server's limit for one GitHub request.
    pub(crate) fn from_env(timeout_secs: u64) -> Result<Self> {
        let raw = std::env::var(PROXY_ADDR_ENV)
            .context(format!("{PROXY_ADDR_ENV} not set for verifier process"))?;
        let proxy_addr = raw
            .parse::<SocketAddr>()
            .context("Invalid local proxy address")?;
        if !proxy_addr.ip().is_loopback() {
            bail!("Verifier refused non-loopback proxy address {proxy_addr}");
        }
        let auth = SecureToken::from_env(PROXY_AUTH_ENV)?;
        Ok(Self::new(proxy_addr, auth, timeout_secs))
    }

    /// The server answers one call after at most `MAX_REQUESTS_PER_CALL` GitHub
    /// requests in a row. Giving up any earlier would report a slow answer as a
    /// failed one.
    fn new(proxy_addr: SocketAddr, auth: SecureToken, timeout_secs: u64) -> Self {
        Self {
            proxy_addr,
            auth: Mutex::new(auth),
            response_timeout: Duration::from_secs(timeout_secs) * github::MAX_REQUESTS_PER_CALL
                + LOCAL_IO_TIMEOUT,
        }
    }

    /// Send a request and return the fields of its response, which must have
    /// the tag `expected`.
    fn request(
        &self,
        command: &str,
        fields: &[&str],
        expected: &str,
        response_cap: usize,
    ) -> Result<Vec<String>> {
        let mut fields = self
            .exchange(command, fields, response_cap)
            .context("the token proxy gave no complete answer")?;
        let tag = fields.remove(0);
        if tag == "ERR" {
            bail!(
                "{}",
                fields
                    .first()
                    .map_or("the token proxy failed", String::as_str)
            );
        }
        if tag != expected {
            bail!("the token proxy sent a malformed {command} response");
        }
        Ok(fields)
    }

    fn exchange(&self, command: &str, fields: &[&str], response_cap: usize) -> Result<Vec<String>> {
        let mut stream = TcpStream::connect(self.proxy_addr)
            .context(format!("Failed to connect to {}", self.proxy_addr))?;
        stream
            .set_read_timeout(Some(self.response_timeout))
            .context("Failed to set proxy read timeout")?;
        stream
            .set_write_timeout(Some(LOCAL_IO_TIMEOUT))
            .context("Failed to set proxy write timeout")?;

        self.auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .with_unmasked(|auth_plain| -> Result<()> {
                let mut all_fields = Vec::with_capacity(fields.len() + 1);
                all_fields.push(auth_plain);
                all_fields.extend_from_slice(fields);
                write_record(&mut stream, command, &all_fields)
            })?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .context("Failed to half-close proxy request stream")?;

        read_record(&mut stream, response_cap)
    }

    /// A request whose response is one field, where empty means "none".
    fn request_optional(
        &self,
        command: &str,
        fields: &[&str],
        response_cap: usize,
    ) -> Result<Option<String>> {
        match <[String; 1]>::try_from(self.request(command, fields, "OPTION", response_cap)?) {
            Ok([value]) => Ok((!value.is_empty()).then_some(value)),
            Err(_) => malformed(command),
        }
    }
}

fn malformed<T>(command: &str) -> Result<T> {
    bail!("the token proxy sent a malformed {command} response")
}

impl Api for Client {
    fn get_commit_signals(&self, owner: &str, repo: &str, sha: &str) -> Result<CommitSignals> {
        const COMMAND: &str = "COMMIT_SIGNALS";
        let fields = self.request(COMMAND, &[owner, repo, sha], "COMMIT", MAX_MESSAGE_BYTES)?;
        let [exists, signed, date] = fields.as_slice() else {
            return malformed(COMMAND);
        };
        let flag = |value: &str| match value {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => malformed(COMMAND),
        };
        Ok(CommitSignals {
            exists: flag(exists)?,
            signed: flag(signed)?,
            commit_date: (!date.is_empty()).then(|| date.clone()),
        })
    }

    fn resolve_tag(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        self.request_optional("RESOLVE", &[owner, repo, tag], MAX_MESSAGE_BYTES)
    }

    fn find_tag_for_sha(&self, owner: &str, repo: &str, sha: &str) -> Option<String> {
        self.request_optional("FIND_TAG", &[owner, repo, sha], MAX_MESSAGE_BYTES)
            .ok()?
    }

    fn get_repo_info(&self, owner: &str, repo: &str) -> Result<RepoInfo> {
        const COMMAND: &str = "REPO_INFO";
        let fields = self.request(COMMAND, &[owner, repo], "REPO", MAX_MESSAGE_BYTES)?;
        let [default_branch, created_at, stars, forks] = fields.as_slice() else {
            return malformed(COMMAND);
        };
        Ok(RepoInfo {
            default_branch: default_branch.clone(),
            created_at: (!created_at.is_empty()).then(|| created_at.clone()),
            stargazers_count: parse_optional_u64(stars)?,
            forks_count: parse_optional_u64(forks)?,
        })
    }

    fn is_commit_reachable(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        default_branch: &str,
    ) -> Result<ReachabilityStatus> {
        const COMMAND: &str = "REACHABLE";
        let fields = self.request(
            COMMAND,
            &[owner, repo, sha, default_branch],
            "STATUS",
            MAX_MESSAGE_BYTES,
        )?;
        match fields.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["reachable"] => Ok(ReachabilityStatus::Reachable),
            ["ahead"] => Ok(ReachabilityStatus::Ahead),
            ["diverged"] => Ok(ReachabilityStatus::Diverged),
            ["unreachable"] => Ok(ReachabilityStatus::Unreachable),
            _ => malformed(COMMAND),
        }
    }

    fn get_tag_creation_date(&self, owner: &str, repo: &str, tag: &str) -> Result<Option<String>> {
        self.request_optional("TAG_DATE", &[owner, repo, tag], MAX_MESSAGE_BYTES)
    }

    fn get_action_yml(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
        sha: &str,
    ) -> Result<Option<String>> {
        self.request_optional(
            "GET_ACTION_YML",
            &[owner, repo, path.unwrap_or(""), sha],
            MAX_LARGE_MESSAGE_BYTES,
        )
    }

    fn compare_commits(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<CompareResult> {
        const COMMAND: &str = "COMPARE";
        let fields = self.request(
            COMMAND,
            &[owner, repo, base, head],
            "COMPARED",
            MAX_COMPARE_MESSAGE_BYTES,
        )?;
        let [
            status,
            ahead_by,
            behind_by,
            files_changed,
            html_url,
            summaries @ ..,
        ] = fields.as_slice()
        else {
            return malformed(COMMAND);
        };
        let count = |value: &str| value.parse().or_else(|_| malformed(COMMAND));
        Ok(CompareResult {
            owner: owner.to_string(),
            repo: repo.to_string(),
            old_sha: base.to_string(),
            new_sha: head.to_string(),
            status: CompareStatus::from_name(status).map_or_else(|| malformed(COMMAND), Ok)?,
            ahead_by: count(ahead_by)?,
            behind_by: count(behind_by)?,
            files_changed: count(files_changed)?,
            commit_summaries: summaries.to_vec(),
            html_url: html_url.clone(),
        })
    }

    fn get_attestation(&self, owner: &str, repo: &str, sha: &str) -> Result<Option<String>> {
        self.request_optional(
            "GET_ATTESTATION",
            &[owner, repo, sha],
            MAX_LARGE_MESSAGE_BYTES,
        )
    }
}

// ─── Server ──────────────────────────────────────────────────────────────────

struct ServerState<A> {
    api: A,
    auth: Mutex<SecureToken>,
    auth_failures: AtomicU32,
    stray_connections: AtomicU32,
    in_flight: AtomicU32,
}

impl<A: Api> ServerState<A> {
    const fn new(api: A, auth: SecureToken) -> Self {
        Self {
            api,
            auth: Mutex::new(auth),
            auth_failures: AtomicU32::new(0),
            stray_connections: AtomicU32::new(0),
            in_flight: AtomicU32::new(0),
        }
    }

    /// Handle one connection. Nothing that happens on it, including the client
    /// going away, affects any other.
    fn serve(&self, mut stream: TcpStream) {
        let line = match self.authenticated_request(&mut stream) {
            Ok(fields) => match answer(&self.api, &fields) {
                Ok((tag, fields)) => {
                    let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
                    record(tag, &fields)
                }
                Err(err) => {
                    let failure = Failure::of(&err);
                    // Every ref left over when the budget runs out would repeat
                    // this line, and the report names those refs anyway.
                    if failure != Some(Failure::Budget) {
                        eprintln!("hasp proxy: {err}");
                    }
                    // Only fixed texts cross over: the detail can quote
                    // upstream responses and URLs.
                    record(
                        "ERR",
                        &[failure.map_or("the token proxy failed", Failure::message)],
                    )
                }
            },
            Err(err) => {
                eprintln!("hasp proxy: {err}");
                record("ERR", &["request refused"])
            }
        };
        if let Err(err) = stream.write_all(line.as_bytes()) {
            eprintln!("hasp proxy: client went away: {err}");
        }
    }

    /// Read a request and check its auth secret. Returns the command and its
    /// arguments, without the secret.
    fn authenticated_request(&self, stream: &mut TcpStream) -> Result<Vec<String>> {
        let mut fields = read_request(stream).inspect_err(|_| {
            self.stray_connections.fetch_add(1, Ordering::Relaxed);
        })?;
        let secret = fields.remove(1);
        let authentic = self
            .auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .with_unmasked(|plain| constant_time_eq(secret.as_bytes(), plain.as_bytes()));
        if !authentic {
            self.auth_failures.fetch_add(1, Ordering::Relaxed);
            bail!("Proxy authentication failed");
        }
        Ok(fields)
    }

    /// Why the server has to stop accepting connections, if it does.
    fn abuse(&self) -> Option<&'static str> {
        if self.auth_failures.load(Ordering::Relaxed) >= MAX_AUTH_FAILURES {
            Some("too many authentication failures")
        } else if self.stray_connections.load(Ordering::Relaxed) >= MAX_STRAY_CONNECTIONS {
            Some("too many unauthenticated connections")
        } else {
            None
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Result<Vec<String>> {
    stream
        .set_read_timeout(Some(LOCAL_IO_TIMEOUT))
        .context("Failed to set proxy read timeout")?;
    stream
        .set_write_timeout(Some(LOCAL_IO_TIMEOUT))
        .context("Failed to set proxy write timeout")?;
    let fields = read_record(stream, MAX_MESSAGE_BYTES)?;
    if fields.len() < 2 {
        bail!("Malformed proxy request");
    }
    Ok(fields)
}

/// Run one command. The arguments are not checked here: every [`Api`] method of
/// the GitHub client validates its own.
fn answer(api: &impl Api, request: &[String]) -> Result<(&'static str, Vec<String>)> {
    let request: Vec<&str> = request.iter().map(String::as_str).collect();
    let optional = |value: Option<String>| ("OPTION", vec![value.unwrap_or_default()]);
    let number = |n: Option<u64>| n.map_or_default(|n| n.to_string());
    let flag = |b: bool| if b { "1" } else { "0" }.to_string();
    Ok(match request[..] {
        ["COMMIT_SIGNALS", owner, repo, sha] => {
            let signals = api.get_commit_signals(owner, repo, sha)?;
            (
                "COMMIT",
                vec![
                    flag(signals.exists),
                    flag(signals.signed),
                    signals.commit_date.unwrap_or_default(),
                ],
            )
        }
        ["RESOLVE", owner, repo, tag] => optional(api.resolve_tag(owner, repo, tag)?),
        ["FIND_TAG", owner, repo, sha] => optional(api.find_tag_for_sha(owner, repo, sha)),
        ["REPO_INFO", owner, repo] => {
            let info = api.get_repo_info(owner, repo)?;
            (
                "REPO",
                vec![
                    info.default_branch,
                    info.created_at.unwrap_or_default(),
                    number(info.stargazers_count),
                    number(info.forks_count),
                ],
            )
        }
        ["REACHABLE", owner, repo, sha, branch] => {
            let status = match api.is_commit_reachable(owner, repo, sha, branch)? {
                ReachabilityStatus::Reachable => "reachable",
                ReachabilityStatus::Ahead => "ahead",
                ReachabilityStatus::Diverged => "diverged",
                ReachabilityStatus::Unreachable => "unreachable",
            };
            ("STATUS", vec![status.to_string()])
        }
        ["TAG_DATE", owner, repo, tag] => optional(api.get_tag_creation_date(owner, repo, tag)?),
        ["GET_ACTION_YML", owner, repo, path, sha] => {
            let path = (!path.is_empty()).then_some(path);
            optional(api.get_action_yml(owner, repo, path, sha)?)
        }
        ["COMPARE", owner, repo, base, head] => {
            let result = api.compare_commits(owner, repo, base, head)?;
            let mut fields = vec![
                result.status.name().to_string(),
                result.ahead_by.to_string(),
                result.behind_by.to_string(),
                result.files_changed.to_string(),
                result.html_url,
            ];
            fields.extend(result.commit_summaries);
            ("COMPARED", fields)
        }
        ["GET_ATTESTATION", owner, repo, sha] => optional(api.get_attestation(owner, repo, sha)?),
        _ => bail!(
            "Unknown or malformed proxy request `{}`",
            request
                .first()
                .map_or_default(|c| c.chars().take(32).collect::<String>())
                .escape_debug()
        ),
    })
}

/// Block until a client connects, returning `Ok(None)` when the proxy should
/// shut down (launcher gone or idle backstop reached). The listener must be in
/// non-blocking mode; the returned stream is switched back to blocking for
/// request handling.
fn accept_with_idle(
    listener: &TcpListener,
    state: &ServerState<impl Api>,
    orig_ppid: i32,
) -> Result<Option<TcpStream>> {
    let mut last_activity = std::time::Instant::now();
    loop {
        // poll(2) wakes immediately on a pending connection (no per-request
        // latency) and lets us re-check liveness on a timeout tick.
        if !poll_listener_readable(listener, ACCEPT_TICK)? {
            // SAFETY: getppid() takes no arguments and always succeeds.
            #[allow(unsafe_code)]
            let ppid = unsafe { libc::getppid() };
            if ppid != orig_ppid {
                eprintln!("hasp proxy: launcher exited, shutting down");
                return Ok(None);
            }
            if state.in_flight.load(Ordering::Relaxed) > 0 {
                last_activity = std::time::Instant::now();
            }
            if last_activity.elapsed() > IDLE_TIMEOUT {
                eprintln!("hasp proxy: idle timeout, shutting down");
                return Ok(None);
            }
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .context("Failed to set proxy stream blocking mode")?;
                return Ok(Some(stream));
            }
            // A client that reset before we accepted it is transient, not fatal.
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                ) {
                    eprintln!("hasp proxy: accept error (continuing): {e}");
                }
            }
        }
    }
}

/// Wait up to `timeout` for `listener` to have a pending connection. Returns
/// `true` if it may be ready to accept, `false` on timeout. Uses poll(2) so
/// there is neither the latency nor the CPU cost of sleep-polling.
fn poll_listener_readable(listener: &TcpListener, timeout: Duration) -> Result<bool> {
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
        return Err(crate::error::Error::from(err)).context("poll on proxy listener failed");
    }
    Ok(ret > 0)
}

pub(crate) fn run_server(timeout_secs: u64) -> Result<()> {
    let upstream_addrs = parse_upstream_addrs()?;
    let token = SecureToken::from_env("GITHUB_TOKEN")?;
    let auth = SecureToken::from_env(PROXY_AUTH_ENV)?;
    let client = github::Client::new_with_call_budget(
        token,
        &upstream_addrs,
        Arc::new(AtomicU32::new(0)),
        MAX_API_CALLS_PER_RUN,
        timeout_secs,
    )?;

    // Check token scopes before entering the connection loop.  The
    // /rate_limit endpoint is free, so this does not count against the API
    // call budget.  Warnings go to stderr, which the launcher inherits.
    for warning in client.check_token_scopes() {
        eprintln!("hasp: warning: {warning}");
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("Failed to bind local verifier proxy")?;
    let listen_addr = listener
        .local_addr()
        .context("Failed to determine proxy listen address")?;

    {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        writeln!(
            lock,
            "{READY_MAGIC}\t{}",
            encode_field(&listen_addr.to_string())
        )
        .context("Failed to announce proxy readiness")?;
        lock.flush().context("Failed to flush proxy ready line")?;
    }

    // SAFETY: getppid() takes no arguments and always succeeds.
    #[allow(unsafe_code)]
    let orig_ppid = unsafe { libc::getppid() };
    accept_connections(
        &listener,
        &Arc::new(ServerState::new(client, auth)),
        orig_ppid,
    )
}

/// Hand connections to a fixed set of worker threads until the launcher is gone,
/// the idle backstop is reached, or someone is probing the port.
///
/// The workers are not joined: returning ends the process, and with it any
/// request still holding the token.
fn accept_connections<A: Api + Send + Sync + 'static>(
    listener: &TcpListener,
    state: &Arc<ServerState<A>>,
    orig_ppid: i32,
) -> Result<()> {
    // `accept_with_idle` polls so that it can enforce deadlines; the listener
    // has no native accept timeout.
    listener
        .set_nonblocking(true)
        .context("Failed to set proxy listener non-blocking mode")?;

    let (queue, jobs) = mpsc::channel::<TcpStream>();
    let jobs = Arc::new(Mutex::new(jobs));
    for _ in 0..github::WORKERS {
        let (jobs, state) = (Arc::clone(&jobs), Arc::clone(state));
        std::thread::Builder::new()
            .spawn(move || {
                loop {
                    let job = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
                    let Ok(stream) = job else { return };
                    state.serve(stream);
                    state.in_flight.fetch_sub(1, Ordering::Relaxed);
                }
            })
            .context("Failed to start proxy worker")?;
    }

    while let Some(stream) = accept_with_idle(listener, state, orig_ppid)? {
        if let Some(reason) = state.abuse() {
            bail!("Proxy shutting down: {reason}");
        }
        // A reset between accept and peer_addr surfaces as an error here.
        if !matches!(stream.peer_addr(), Ok(peer) if peer.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            continue;
        }
        state.in_flight.fetch_add(1, Ordering::Relaxed);
        queue.send(stream).context("Proxy workers are gone")?;
    }
    Ok(())
}

pub(crate) fn read_ready_line(reader: impl Read) -> Result<SocketAddr> {
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("Failed to read proxy ready line")?;
    let line = line.trim_end_matches(['\r', '\n']);
    let fields = split_fields(line)?;
    if fields.len() != 2 || fields[0] != READY_MAGIC {
        bail!("Malformed proxy ready line");
    }
    fields[1]
        .parse::<SocketAddr>()
        .context("Invalid proxy ready address")
}

fn parse_upstream_addrs() -> Result<Vec<SocketAddr>> {
    let raw = std::env::var(GITHUB_ADDRS_ENV)
        .context(format!("{GITHUB_ADDRS_ENV} not set for proxy process"))?;
    let mut addrs = Vec::new();
    for part in raw.split(',').filter(|part| !part.is_empty()) {
        addrs.push(
            part.parse::<SocketAddr>()
                .context(format!("Invalid upstream socket address `{part}`"))?,
        );
    }
    if addrs.is_empty() {
        bail!("Proxy received an empty upstream address set");
    }
    Ok(addrs)
}

// ─── Wire format ─────────────────────────────────────────────────────────────

/// One request or response line. Fields are encoded, so the newline that ends it
/// is the only one in it.
fn record(tag: &str, fields: &[&str]) -> String {
    let mut line = tag.to_string();
    for field in fields {
        line.push('\t');
        line.push_str(&encode_field(field));
    }
    line.push('\n');
    line
}

/// Read the one record a peer sends before it closes its side. A record without
/// its final newline was cut short, and part of an `action.yml` must not pass for
/// all of it.
fn read_record(stream: &mut impl Read, max_bytes: usize) -> Result<Vec<String>> {
    let mut line = String::new();
    stream
        .take(max_bytes as u64 + 1)
        .read_to_string(&mut line)
        .context("Failed to read proxy record")?;
    if line.len() > max_bytes {
        bail!("Proxy record exceeded {max_bytes} bytes");
    }
    split_fields(
        line.strip_suffix('\n')
            .context("Proxy record was cut short")?,
    )
}

/// Send a record that contains the auth secret, leaving no copy of it behind.
fn write_record(writer: &mut impl Write, tag: &str, fields: &[&str]) -> Result<()> {
    let mut line = record(tag, fields);
    let sent = writer.write_all(line.as_bytes());
    crate::token::scrub_string(&mut line);
    sent.context("Failed to write proxy record")
}

fn split_fields(line: &str) -> Result<Vec<String>> {
    let field_count = line.split('\t').count();
    let mut out = Vec::with_capacity(field_count);
    for (idx, field) in line.split('\t').enumerate() {
        if idx == 0 {
            out.push(field.to_string());
        } else {
            out.push(decode_field(field)?);
        }
    }
    // split('\t') always yields at least one element, but guard against
    // callers passing truly empty input (no tab-separated fields).
    if out.is_empty() || out[0].is_empty() {
        bail!("Malformed proxy record: empty command");
    }
    Ok(out)
}

fn encode_field(value: &str) -> String {
    crate::ipc::percent_encode(value)
}

fn decode_field(field: &str) -> Result<String> {
    crate::ipc::percent_decode(field)
}

/// Constant-time equality comparison for authentication tokens.
///
/// The length check is *not* constant-time, but that is acceptable here:
/// both sides of the comparison are fixed-length auth tokens whose length
/// is not secret in this protocol.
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

fn parse_optional_u64(field: &str) -> Result<Option<u64>> {
    if field.is_empty() {
        return Ok(None);
    }
    field
        .parse::<u64>()
        .map(Some)
        .context("Malformed numeric proxy field")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::github::testing::FakeApi;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn secret(value: &str) -> SecureToken {
        use std::sync::atomic::AtomicUsize;
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hasp-proxy-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, value).unwrap();
        let token = SecureToken::from_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        token
    }

    /// A real server on loopback in front of `api`.
    fn start(api: FakeApi) -> (Client, Arc<ServerState<FakeApi>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ServerState::new(api, secret("s3cret")));
        let server = Arc::clone(&state);
        // SAFETY: getppid() takes no arguments and always succeeds.
        #[allow(unsafe_code)]
        let ppid = unsafe { libc::getppid() };
        std::thread::spawn(move || accept_connections(&listener, &server, ppid));
        (Client::new(addr, secret("s3cret"), 5), state)
    }

    #[test]
    fn every_call_round_trips() {
        let api = FakeApi {
            tags: [("unstable/v1+b".to_string(), SHA.to_string())].into(),
            tag_date: Some("2024-02-03T00:00:00Z".into()),
            action_ymls: [(format!("a/b/sub@{SHA}"), "runs:\n\tx: 100%\r\n".to_string())].into(),
            attestation: Some("{\n}".into()),
            summaries: vec!["%".repeat(200); 10],
            reachability: ReachabilityStatus::Diverged,
            ..FakeApi::default()
        };
        let (client, state) = start(api);
        let direct = &state.api;
        assert_eq!(
            client.get_commit_signals("a", "b", SHA).unwrap(),
            direct.signals
        );
        assert_eq!(client.get_repo_info("a", "b").unwrap(), direct.repo);
        assert_eq!(
            client
                .resolve_tag("a", "b", "unstable/v1+b")
                .unwrap()
                .as_deref(),
            Some(SHA)
        );
        assert_eq!(client.resolve_tag("a", "b", "none").unwrap(), None);
        assert_eq!(
            client.find_tag_for_sha("a", "b", SHA).as_deref(),
            Some("unstable/v1+b")
        );
        assert_eq!(
            client.is_commit_reachable("a", "b", SHA, "main").unwrap(),
            ReachabilityStatus::Diverged
        );
        assert_eq!(
            client.get_tag_creation_date("a", "b", "v1").unwrap(),
            direct.tag_date
        );
        assert_eq!(
            client.get_action_yml("a", "b", Some("sub"), SHA).unwrap(),
            direct.get_action_yml("a", "b", Some("sub"), SHA).unwrap()
        );
        assert_eq!(client.get_action_yml("a", "b", None, SHA).unwrap(), None);
        assert_eq!(
            client.compare_commits("a", "b", SHA, SHA).unwrap(),
            direct.compare_commits("a", "b", SHA, SHA).unwrap()
        );
        assert_eq!(
            client.get_attestation("a", "b", SHA).unwrap(),
            direct.attestation
        );
    }

    #[test]
    fn failures_keep_their_class_and_lose_their_detail() {
        for failure in [Failure::Auth, Failure::Budget, Failure::RateLimited] {
            let (client, _state) = start(FakeApi {
                failing: vec![("signals", failure)],
                ..FakeApi::default()
            });
            let err = client.get_commit_signals("a", "b", SHA).unwrap_err();
            assert_eq!(err.to_string(), failure.message());
        }
    }

    #[test]
    fn a_client_that_leaves_early_does_not_stop_the_server() {
        let (client, state) = start(FakeApi {
            // Too large for the socket buffers, so the write is sure to fail.
            attestation: Some("x".repeat(7 * 1024 * 1024)),
            ..FakeApi::default()
        });
        for _ in 0..3 {
            let mut stream = TcpStream::connect(client.proxy_addr).unwrap();
            write_record(&mut stream, "GET_ATTESTATION", &["s3cret", "a", "b", SHA]).unwrap();
            drop(stream);
        }
        while state.api.count("attestation") < 3 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(client.get_commit_signals("a", "b", SHA).unwrap().exists);
    }

    #[test]
    fn a_response_that_is_cut_short_is_an_error() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = Client::new(listener.local_addr().unwrap(), secret("x"), 5);
        std::thread::spawn(move || {
            for full in [true, false] {
                let (mut stream, _) = listener.accept().unwrap();
                read_record(&mut stream, MAX_MESSAGE_BYTES).unwrap();
                let line = record("OPTION", &["runs: {}"]);
                let sent = if full { line.len() } else { line.len() - 1 };
                stream.write_all(&line.as_bytes()[..sent]).unwrap();
            }
        });
        let ask = || client.get_action_yml("a", "b", None, SHA);
        assert_eq!(ask().unwrap().as_deref(), Some("runs: {}"));
        ask().unwrap_err();
    }

    #[test]
    fn wrong_secrets_shut_the_server_down() {
        let (client, state) = start(FakeApi::default());
        let intruder = Client::new(client.proxy_addr, secret("guess"), 5);
        for _ in 0..MAX_AUTH_FAILURES {
            intruder.get_repo_info("a", "b").unwrap_err();
        }
        while state.auth_failures.load(Ordering::Relaxed) < MAX_AUTH_FAILURES {
            std::thread::sleep(Duration::from_millis(5));
        }
        client.get_repo_info("a", "b").unwrap_err();
        assert_eq!(state.api.count("repo"), 0);
    }

    #[test]
    fn waits_as_long_as_the_server_may_take() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let client = Client::new(addr, secret("x"), 60);
        assert!(client.response_timeout > Duration::from_secs(60) * github::MAX_REQUESTS_PER_CALL);
    }

    #[test]
    fn ready_line_round_trips() {
        let mut buf = Vec::new();
        writeln!(buf, "{READY_MAGIC}\t{}", encode_field("127.0.0.1:7777")).unwrap();
        let addr = read_ready_line(buf.as_slice()).unwrap();
        assert_eq!(addr, "127.0.0.1:7777".parse::<SocketAddr>().unwrap());
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn records_round_trip(fields in proptest::collection::vec("\\PC*|[\t\r\n%\0]*", 0..5)) {
                let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
                let line = record("TAG", &refs);
                prop_assert_eq!(line.matches('\n').count(), 1);
                let decoded = read_record(&mut line.as_bytes(), line.len()).unwrap();
                prop_assert_eq!(&decoded[1..], &*fields);
            }

            #[test]
            fn split_fields_never_panics(s in "\\PC{0,512}") {
                let _ = split_fields(&s);
            }
        }
    }
}
