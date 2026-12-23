use crate::error::{Context, Result};
use std::net::SocketAddr;
use std::process::{Child, Command};

#[cfg(target_os = "linux")]
use crate::error::bail;
#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "linux")]
use std::net::{SocketAddrV4, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{ChildStdin, ChildStdout, Stdio};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, PoisonError};

// ─── BPF syscall constants ───────────────────────────────────────────────────
// These were removed from the `libc` crate in 0.2.185. Values are from
// `<linux/bpf.h>` and are part of the stable Linux syscall ABI.

#[cfg(target_os = "linux")]
#[allow(non_camel_case_types)]
mod bpf {
    pub(super) const BPF_MAP_CREATE: libc::c_long = 0;
    pub(super) const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    pub(super) const BPF_PROG_LOAD: libc::c_long = 5;
    pub(super) const BPF_PROG_ATTACH: libc::c_long = 8;

    pub(super) const BPF_MAP_TYPE_HASH: u32 = 1;

    pub(super) const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

    pub(super) const BPF_CGROUP_INET4_CONNECT: u32 = 10;
    pub(super) const BPF_CGROUP_INET6_CONNECT: u32 = 11;
    pub(super) const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
    pub(super) const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
    // Linux 6.7 and later.
    pub(super) const BPF_CGROUP_UNIX_CONNECT: u32 = 49;
    pub(super) const BPF_CGROUP_UNIX_SENDMSG: u32 = 50;

    pub(super) const BPF_ANY: u64 = 0;
}

// ─── BPF helper IPC ──────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
const BPF_READY_MAGIC: &str = "HASP_BPF_READY_V1";
#[cfg(target_os = "linux")]
const BPF_HELPER_ALLOWLIST_ENV: &str = "HASP_BPF_ALLOWLIST";
#[cfg(target_os = "linux")]
const BPF_HELPER_MODE_ENV: &str = "HASP_BPF_MODE";

#[derive(Clone, Copy)]
pub(crate) enum SandboxMode {
    Proxy,
    Verifier,
    StepRunner,
    SecretProxy,
}

impl SandboxMode {
    /// All sandboxed processes try `sudo` when unprivileged BPF/cgroup
    /// setup fails. On GitHub-hosted runners and many CI envs, sudo is
    /// passwordless and the helper can engage the egress sandbox even
    /// for the scanner path. Without sudo, callers may still opt to
    /// continue via `--allow-unsandboxed`.
    #[cfg(target_os = "linux")]
    const fn use_sudo_fallback(self) -> bool {
        matches!(
            self,
            Self::Proxy | Self::Verifier | Self::StepRunner | Self::SecretProxy
        )
    }

    #[cfg(target_os = "linux")]
    const fn label(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Verifier => "verifier",
            Self::StepRunner => "step",
            Self::SecretProxy => "secret-proxy",
        }
    }

    #[cfg(target_os = "linux")]
    const fn detail(self) -> &'static str {
        match self {
            Self::Proxy => "proxy process constrained to GitHub API IPs",
            Self::Verifier => "verifier process constrained to the local proxy",
            Self::StepRunner => "step runner constrained to proxy localhost ports",
            Self::SecretProxy => "secret proxy constrained to upstream domain IPs",
        }
    }
}

pub(crate) struct SandboxHandle {
    #[cfg(target_os = "linux")]
    path: PathBuf,
    /// `Some` when the cgroup was set up via the privileged sudo helper:
    /// the helper stays alive and performs PID migrations on the parent's
    /// behalf because cgroup v2 forbids an unprivileged parent from
    /// satisfying the common-ancestor migration rule (the source cgroup
    /// is the runner's own, which is root-owned). The inner Mutex
    /// serializes concurrent migrations so two threads can't interleave
    /// bytes on the helper's stdin pipe. `None` means the unprivileged
    /// BPF setup succeeded and the parent owns the cgroup outright — no
    /// helper, no serialization needed.
    #[cfg(target_os = "linux")]
    helper: Option<Mutex<HelperChannel>>,
}

#[cfg(target_os = "linux")]
struct HelperChannel {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

#[cfg(target_os = "linux")]
impl SandboxHandle {
    fn move_pid(&self, pid: u32) -> Result<()> {
        let Some(mutex) = self.helper.as_ref() else {
            return std::fs::write(self.path.join("cgroup.procs"), format!("{pid}\n"))
                .context("Failed to move process into sandbox cgroup");
        };
        let mut helper = mutex
            .lock()
            .map_err(|_| crate::error::Error::new("BPF helper channel poisoned".to_string()))?;
        migrate_via_helper(&mut helper, pid)
    }
}

/// Poll a raw fd until it is readable or `timeout_secs` elapses. Returns
/// `Ok(true)` if readable, `Ok(false)` on timeout. Bounds otherwise-unbounded
/// blocking reads on the helper/proxy pipes so a child that wedges after
/// authenticating (but before responding) can't hang the orchestrator forever.
#[cfg(target_os = "linux")]
fn wait_readable(fd: libc::c_int, timeout_secs: i32) -> Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = timeout_secs.saturating_mul(1000);
    loop {
        // SAFETY: poll() with one valid pollfd and a scalar timeout; no aliasing.
        #[allow(unsafe_code)]
        let r = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            bail!("poll() failed waiting on helper pipe: {err}");
        }
        return Ok(r > 0);
    }
}

/// Start `cmd` with no signal blocked. A child inherits the mask of the thread
/// that spawns it, and `hasp exec` holds back the signals that ask it to stop.
#[cfg(target_os = "linux")]
fn unblock_signals(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;

    // SAFETY: the closure runs between fork and exec and calls only
    // async-signal-safe functions, on a sigset_t of its own.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(|| {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut none);
            match libc::pthread_sigmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut()) {
                0 => Ok(()),
                errno => Err(std::io::Error::from_raw_os_error(errno)),
            }
        });
    }
}

#[cfg(target_os = "linux")]
const HELPER_RESPONSE_TIMEOUT_SECS: i32 = 15;
#[cfg(target_os = "linux")]
const HELPER_READY_TIMEOUT_SECS: i32 = 30;

#[cfg(target_os = "linux")]
fn migrate_via_helper(helper: &mut HelperChannel, pid: u32) -> Result<()> {
    writeln!(helper.stdin, "{pid}").context("Failed to send PID to BPF helper")?;
    helper
        .stdin
        .flush()
        .context("Failed to flush PID to BPF helper")?;
    // Bound the response wait. Only poll when nothing is already buffered from a
    // prior over-read (the protocol is lock-step, so normally the buffer is
    // empty here).
    if helper.stdout.buffer().is_empty()
        && !wait_readable(
            helper.stdout.get_ref().as_raw_fd(),
            HELPER_RESPONSE_TIMEOUT_SECS,
        )?
    {
        bail!("BPF helper did not respond to PID {pid} within {HELPER_RESPONSE_TIMEOUT_SECS}s");
    }
    let mut response = String::new();
    let n = helper
        .stdout
        .read_line(&mut response)
        .context("Failed to read BPF helper response")?;
    if n == 0 {
        bail!("BPF helper closed stdout without responding to PID {pid}");
    }
    let trimmed = response.trim_end_matches(['\n', '\r']);
    let Some(echoed) = trimmed.strip_prefix("OK\t") else {
        bail!("BPF helper rejected migration of PID {pid}: {trimmed}");
    };
    if echoed != pid.to_string() {
        bail!("BPF helper response PID mismatch: expected {pid}, got {echoed}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl Drop for SandboxHandle {
    fn drop(&mut self) {
        if let Some(mutex) = self.helper.take() {
            // `into_inner` consumes the Mutex without acquiring its lock —
            // safe here because `&mut self` gives us unique ownership.
            // A poisoned mutex still hands back the inner value so we can
            // shut down the helper cleanly.
            let HelperChannel {
                mut child, stdin, ..
            } = mutex.into_inner().unwrap_or_else(PoisonError::into_inner);
            // End of input tells the helper to empty and remove the cgroup,
            // which only root can do. Waiting for it also reaps it.
            drop(stdin);
            let _ = child.wait();
        } else {
            remove_cgroup(&self.path);
        }
    }
}

/// How long to wait for killed processes to leave a cgroup.
#[cfg(target_os = "linux")]
const CGROUP_REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Remove a cgroup, killing whatever a step left running in the background.
///
/// Killing is asynchronous and a cgroup can't be removed until its last process
/// has exited, so this retries for a short while.
#[cfg(target_os = "linux")]
fn remove_cgroup(path: &Path) {
    let deadline = std::time::Instant::now() + CGROUP_REMOVE_TIMEOUT;
    while let Err(err) = std::fs::remove_dir(path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return;
        }
        if std::time::Instant::now() >= deadline {
            eprintln!(
                "hasp: warning: could not remove cgroup {}: {err}",
                path.display()
            );
            return;
        }
        // Needs kernel 5.14. Older ones end in the warning above.
        let _ = std::fs::write(path.join("cgroup.kill"), "1\n");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)]
pub(crate) fn maybe_prepare(
    mode: SandboxMode,
    allowlist: &[SocketAddr],
    allow_unsandboxed: bool,
) -> Result<Option<SandboxHandle>> {
    #[cfg(target_os = "linux")]
    {
        match prepare_linux(mode, allowlist) {
            Ok(handle) => {
                eprintln!(
                    "hasp: note: kernel egress sandbox active ({})",
                    mode.detail()
                );
                Ok(Some(handle))
            }
            Err(err) => {
                // If BPF failed (EPERM) and this mode supports sudo, try elevated helper
                if mode.use_sudo_fallback()
                    && (err.msg().contains("BPF") || err.msg().contains("Failed to create cgroup"))
                {
                    eprintln!("hasp: note: unprivileged BPF unavailable, trying sudo helper...");
                    match prepare_linux_via_sudo(mode, allowlist) {
                        Ok(handle) => {
                            eprintln!(
                                "hasp: note: kernel egress sandbox active via sudo ({})",
                                mode.detail()
                            );
                            return Ok(Some(handle));
                        }
                        Err(sudo_err) => {
                            if allow_unsandboxed {
                                eprintln!(
                                    "hasp: WARNING: kernel egress sandbox unavailable \
                                     (sudo fallback failed: {sudo_err}). \
                                     Continuing because --allow-unsandboxed was supplied."
                                );
                                return Ok(None);
                            }
                            return Err(crate::error::Error::new(format!(
                                "kernel egress sandbox unavailable: {err}; \
                                 sudo fallback also failed: {sudo_err}. \
                                 Rerun with --allow-unsandboxed only for development."
                            )));
                        }
                    }
                }
                if allow_unsandboxed {
                    eprintln!(
                        "hasp: WARNING: kernel egress sandbox unavailable: {err}. \
                         Continuing because --allow-unsandboxed was supplied."
                    );
                    return Ok(None);
                }
                Err(crate::error::Error::new(format!(
                    "kernel egress sandbox unavailable: {err}. \
                     Refusing to run without cgroup/BPF; \
                     rerun with --allow-unsandboxed only for development."
                )))
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        let _ = allowlist;
        let _ = allow_unsandboxed;
        Ok(None)
    }
}

/// Start one of hasp's own subprocesses and put it in its egress cgroup.
///
/// The child exists for a moment before it is moved. That is safe because every
/// internal mode waits for input from its parent before it does anything on the
/// network — a proxy for its secret, the verifier for its work list, the step
/// shim for its go-ahead — and callers send that input only after this returns.
/// A new internal mode must keep to that.
///
/// On Linux the child is killed as soon as the calling *thread* ends, so that
/// nothing holding a secret outlives hasp. Call this from the main thread.
pub(crate) fn spawn_command(
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))] mut cmd: Command,
    sandbox: Option<&SandboxHandle>,
) -> Result<Child> {
    #[cfg(target_os = "linux")]
    {
        die_with_parent(&mut cmd);
        unblock_signals(&mut cmd);
    }

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut child = cmd.spawn().context("Failed to spawn child process")?;

    #[cfg(target_os = "linux")]
    if let Some(sandbox) = sandbox
        && let Err(err) = sandbox.move_pid(child.id())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sandbox;

    Ok(child)
}

/// Have the kernel kill `cmd`'s process when the thread that spawns it ends.
/// The setting survives `exec`, so it also covers the step the shim turns into.
#[cfg(target_os = "linux")]
fn die_with_parent(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;

    let parent = std::process::id();
    // SAFETY: the closure runs between fork and exec and makes only two plain
    // syscalls; building the error from a number does not allocate.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The parent may already have gone before the call above took effect.
            if u32::try_from(libc::getppid()) != Ok(parent) {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

/// Deny every way to reach an `AF_UNIX` socket by address: `connect()`, and
/// `sendto()`/`sendmsg()` with a destination. This keeps the Docker socket,
/// D-Bus and SSH agents out of reach. Socket pairs have no address and keep
/// working.
#[cfg(target_os = "linux")]
fn attach_unix_deny_progs(cgroup_fd: libc::c_int) -> Result<()> {
    for attach_type in [bpf::BPF_CGROUP_UNIX_CONNECT, bpf::BPF_CGROUP_UNIX_SENDMSG] {
        let prog = FdGuard(load_deny_all_prog(attach_type)?);
        attach_prog(cgroup_fd, prog.0, attach_type)?;
    }
    Ok(())
}

/// Load a minimal BPF program: `mov r0, 0; exit` — unconditional deny.
#[cfg(target_os = "linux")]
fn load_deny_all_prog(attach_type: u32) -> Result<libc::c_int> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Insn {
        code: u8,
        regs: u8,
        off: i16,
        imm: i32,
    }

    #[repr(C)]
    struct Attr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    // r0 = 0 (deny); exit
    let program = [
        Insn {
            code: 0x07 | 0xb0, // BPF_ALU64 | BPF_MOV | BPF_K (BPF_K == 0)
            regs: 0,
            off: 0,
            imm: 0,
        },
        Insn {
            code: 0x05 | 0x90, // BPF_JMP | BPF_EXIT
            regs: 0,
            off: 0,
            imm: 0,
        },
    ];
    let license = b"GPL\0";
    let insn_cnt = u32::try_from(program.len()).expect("program length fits in u32");
    let attr = Attr {
        prog_type: bpf::BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        insn_cnt,
        insns: program.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: [0; 16],
        prog_ifindex: 0,
        expected_attach_type: attach_type,
    };

    // SAFETY: bpf(BPF_PROG_LOAD) is a well-defined Linux syscall. The Attr
    // struct and program array are valid for the duration of this call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf::BPF_PROG_LOAD,
            std::ptr::from_ref(&attr),
            size_of::<Attr>(),
        )
    };
    if ret < 0 {
        bail!(
            "BPF_PROG_LOAD (deny-all) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    libc::c_int::try_from(ret).context("BPF_PROG_LOAD returned fd out of c_int range")
}

/// Set the maximum number of PIDs in a cgroup (fork bomb prevention).
/// Best-effort: silently returns Ok if the write fails (e.g. non-root).
#[cfg(target_os = "linux")]
fn set_pids_max(cgroup_path: &Path, max: u32) -> Result<()> {
    let pids_max_path = cgroup_path.join("pids.max");
    std::fs::write(&pids_max_path, format!("{max}\n")).context(format!(
        "Failed to write pids.max for {}",
        cgroup_path.display()
    ))
}

/// Closes an owned file descriptor on drop, so an early `?` return doesn't leak
/// it (and its CLOEXEC-or-not status to any later child).
#[cfg(target_os = "linux")]
struct FdGuard(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: closing a file descriptor we opened and exclusively own.
            #[allow(unsafe_code)]
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn prepare_linux(mode: SandboxMode, allowlist: &[SocketAddr]) -> Result<SandboxHandle> {
    let cgroup_path = create_cgroup(mode)?;
    // If BPF setup fails after the cgroup was created (e.g. unprivileged
    // BPF_MAP_CREATE returns EPERM because kernel.unprivileged_bpf_disabled=1),
    // remove the directory so failed runs don't accumulate stale cgroups. The
    // fds opened inside are closed by their FdGuards regardless.
    match attach_bpf_to_cgroup(&cgroup_path, allowlist) {
        Ok(()) => Ok(SandboxHandle {
            path: cgroup_path,
            helper: None,
        }),
        Err(e) => {
            let _ = std::fs::remove_dir(&cgroup_path);
            Err(e)
        }
    }
}

/// The addresses an `AF_INET6` socket may connect to: the IPv6 entries, plus
/// every IPv4 entry in its `::ffff:a.b.c.d` form. Runtimes that use dual-stack
/// sockets for everything, such as Java, reach IPv4 hosts through that form.
#[cfg(target_os = "linux")]
fn v6_targets(allowlist: &[SocketAddr]) -> Vec<SocketAddrV6> {
    allowlist
        .iter()
        .map(|addr| match addr {
            SocketAddr::V4(v4) => SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
            SocketAddr::V6(v6) => *v6,
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn attach_bpf_to_cgroup(cgroup_path: &Path, allowlist: &[SocketAddr]) -> Result<()> {
    let cgroup_fd = FdGuard(open_dir_fd(cgroup_path)?);

    let v4_targets: Vec<SocketAddrV4> = allowlist
        .iter()
        .filter_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(*v4),
            SocketAddr::V6(_) => None,
        })
        .collect();
    let v6_targets = v6_targets(allowlist);

    let v4_entries = u32::try_from(std::cmp::max(v4_targets.len(), 1))
        .context("too many v4 allowlist entries")?;
    let v6_entries = u32::try_from(std::cmp::max(v6_targets.len(), 1))
        .context("too many v6 allowlist entries")?;
    let v4_map = FdGuard(create_hash_map(8, v4_entries)?);
    let v6_map = FdGuard(create_hash_map(20, v6_entries)?);

    for target in &v4_targets {
        update_v4_allowlist(v4_map.0, *target)?;
    }
    for target in &v6_targets {
        update_v6_allowlist(v6_map.0, *target)?;
    }

    attach_sock_addr_prog(
        cgroup_fd.0,
        v4_map.0,
        bpf::BPF_CGROUP_INET4_CONNECT,
        IpVersion::V4,
    )?;
    attach_sock_addr_prog(
        cgroup_fd.0,
        v6_map.0,
        bpf::BPF_CGROUP_INET6_CONNECT,
        IpVersion::V6,
    )?;
    attach_sock_addr_prog(
        cgroup_fd.0,
        v4_map.0,
        bpf::BPF_CGROUP_UDP4_SENDMSG,
        IpVersion::V4,
    )?;
    attach_sock_addr_prog(
        cgroup_fd.0,
        v6_map.0,
        bpf::BPF_CGROUP_UDP6_SENDMSG,
        IpVersion::V6,
    )?;

    // Requires kernel 6.7. INET confinement holds without it, but say plainly
    // what stays reachable.
    if let Err(e) = attach_unix_deny_progs(cgroup_fd.0) {
        eprintln!(
            "hasp: warning: cannot block AF_UNIX sockets ({e}); \
             local services such as the Docker socket stay reachable"
        );
    }

    // Best-effort: cap child process count to prevent fork bombs.
    // Succeeds as root (sudo helper path); silently ignored if unprivileged.
    let _ = set_pids_max(cgroup_path, 4096);

    // cgroup_fd / v4_map / v6_map are closed here by their FdGuards.
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_cgroup(mode: SandboxMode) -> Result<PathBuf> {
    let base = current_cgroup_dir()?;
    let path = base.join(format!(
        "hasp-{}-{}-{}",
        std::process::id(),
        mode.label(),
        unique_suffix()
    ));
    std::fs::create_dir_all(&path)
        .context(format!("Failed to create cgroup {}", path.display()))?;
    Ok(path)
}

#[cfg(target_os = "linux")]
fn current_cgroup_dir() -> Result<PathBuf> {
    let text =
        std::fs::read_to_string("/proc/self/cgroup").context("Failed to read /proc/self/cgroup")?;
    let rel = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("Current process is not running in a cgroup v2 hierarchy")?;
    let mut path = PathBuf::from("/sys/fs/cgroup");
    path.push(rel.trim_start_matches('/'));
    if !path.is_dir() {
        bail!("Resolved cgroup path {} is not a directory", path.display());
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    // A process-global monotonic counter guarantees uniqueness even when two
    // cgroups are created within the same clock tick (or across an NTP step) —
    // wall-clock nanoseconds alone can repeat or regress, which would make two
    // same-pid+same-label sandboxes collide onto one shared cgroup and let the
    // second BPF attach clobber the first proxy's allowlist.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos}-{seq}")
}

#[cfg(target_os = "linux")]
fn open_dir_fd(path: &Path) -> Result<libc::c_int> {
    let file = File::open(path).context(format!("Failed to open {}", path.display()))?;
    let fd = file.as_raw_fd();
    // fcntl(F_DUPFD_CLOEXEC), not dup(): a plain dup() clears FD_CLOEXEC, so the
    // duplicate would leak into any later-spawned child. This fd points at a
    // cgroup directory; it must never be inherited across an execve.
    // SAFETY: fcntl is a well-defined syscall taking a valid fd and a minimum
    // target fd number (0). No pointer arguments.
    #[allow(unsafe_code)]
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        bail!(
            "fcntl(F_DUPFD_CLOEXEC) failed for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(dup_fd)
}

#[cfg(target_os = "linux")]
fn create_hash_map(key_size: u32, max_entries: u32) -> Result<libc::c_int> {
    #[repr(C)]
    struct Attr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
    }

    let attr = Attr {
        map_type: bpf::BPF_MAP_TYPE_HASH,
        key_size,
        value_size: 1,
        max_entries,
        map_flags: 0,
    };
    // SAFETY: bpf(BPF_MAP_CREATE) is a well-defined Linux syscall.
    // `attr` is a valid stack-allocated struct for the duration of the call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf::BPF_MAP_CREATE,
            std::ptr::from_ref(&attr),
            size_of::<Attr>(),
        )
    };
    if ret < 0 {
        bail!("BPF_MAP_CREATE failed: {}", std::io::Error::last_os_error());
    }
    libc::c_int::try_from(ret).context("BPF_MAP_CREATE returned fd out of c_int range")
}

#[cfg(target_os = "linux")]
fn update_v4_allowlist(map_fd: libc::c_int, target: SocketAddrV4) -> Result<()> {
    #[repr(C)]
    struct Key {
        ip: u32,
        port: u32,
    }

    // BPF's `ldx user_ip4 ; stx key+0` preserves the four address bytes in
    // memory: the kernel's user_ip4 is stored in network byte order and BPF
    // restores those same bytes into the key. The hash map matches keys
    // byte-by-byte, so the Rust-side u32 must have those network-order
    // octets as its in-memory representation. `from_ne_bytes` is the only
    // conversion that lays the octets out unchanged in memory on both
    // little- and big-endian hosts; `from_be_bytes` byte-reverses them on
    // little-endian and silently produces a key that never matches.
    let key = Key {
        ip: u32::from_ne_bytes(target.ip().octets()),
        port: u32::from(target.port().to_be()),
    };
    update_map(map_fd, &key, &1_u8)
}

#[cfg(target_os = "linux")]
fn update_v6_allowlist(map_fd: libc::c_int, target: SocketAddrV6) -> Result<()> {
    #[repr(C)]
    struct Key {
        ip: [u32; 4],
        port: u32,
    }

    // Same memory-byte preservation as v4 (see `update_v4_allowlist`):
    // each 4-byte chunk of user_ip6 is copied verbatim by the BPF program,
    // so we must encode the host-side key with the network-order octets in
    // memory. `from_ne_bytes` does that on both endiannesses.
    let octets = target.ip().octets();
    let key = Key {
        ip: [
            u32::from_ne_bytes([octets[0], octets[1], octets[2], octets[3]]),
            u32::from_ne_bytes([octets[4], octets[5], octets[6], octets[7]]),
            u32::from_ne_bytes([octets[8], octets[9], octets[10], octets[11]]),
            u32::from_ne_bytes([octets[12], octets[13], octets[14], octets[15]]),
        ],
        port: u32::from(target.port().to_be()),
    };
    update_map(map_fd, &key, &1_u8)
}

#[cfg(target_os = "linux")]
fn update_map<K, V>(map_fd: libc::c_int, key: &K, value: &V) -> Result<()> {
    #[repr(C)]
    struct Attr {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    let attr = Attr {
        map_fd: u32::try_from(map_fd).context("map_fd must be non-negative")?,
        pad: 0,
        key: std::ptr::from_ref(key) as u64,
        value: std::ptr::from_ref(value) as u64,
        flags: bpf::BPF_ANY,
    };
    // SAFETY: bpf(BPF_MAP_UPDATE_ELEM) is a well-defined Linux syscall.
    // `attr` is valid for the duration of the call; the kernel reads `key`
    // and `value` via the embedded pointers, both of which outlive the call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf::BPF_MAP_UPDATE_ELEM,
            std::ptr::from_ref(&attr),
            size_of::<Attr>(),
        )
    };
    if ret != 0 {
        bail!(
            "BPF_MAP_UPDATE_ELEM failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum IpVersion {
    V4,
    V6,
}

#[cfg(target_os = "linux")]
fn attach_sock_addr_prog(
    cgroup_fd: libc::c_int,
    map_fd: libc::c_int,
    attach_type: u32,
    version: IpVersion,
) -> Result<()> {
    let prog_fd = load_sock_addr_prog(map_fd, attach_type, version)?;
    attach_prog(cgroup_fd, prog_fd, attach_type)?;
    // SAFETY: closing a file descriptor we received from load_sock_addr_prog.
    #[allow(unsafe_code)]
    unsafe {
        libc::close(prog_fd);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn attach_prog(cgroup_fd: libc::c_int, prog_fd: libc::c_int, attach_type: u32) -> Result<()> {
    #[repr(C)]
    struct Attr {
        target_fd: u32,
        attach_bpf_fd: u32,
        attach_type: u32,
        attach_flags: u32,
        replace_bpf_fd: u32,
    }

    let attr = Attr {
        target_fd: u32::try_from(cgroup_fd).context("cgroup_fd must be non-negative")?,
        attach_bpf_fd: u32::try_from(prog_fd).context("prog_fd must be non-negative")?,
        attach_type,
        attach_flags: 0,
        replace_bpf_fd: 0,
    };
    // SAFETY: bpf(BPF_PROG_ATTACH) is a well-defined Linux syscall; `attr`
    // is valid for the duration of the call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf::BPF_PROG_ATTACH,
            std::ptr::from_ref(&attr),
            size_of::<Attr>(),
        )
    };
    if ret != 0 {
        bail!(
            "BPF_PROG_ATTACH failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

#[cfg(target_os = "linux")]
const fn bpf_insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn {
        code,
        regs: (src << 4) | dst,
        off,
        imm,
    }
}

#[cfg(target_os = "linux")]
fn build_sock_addr_program(map_fd: libc::c_int, version: IpVersion) -> Vec<BpfInsn> {
    const BPF_LD: u8 = 0x00;
    const BPF_LDX: u8 = 0x01;
    const BPF_STX: u8 = 0x03;
    const BPF_JMP: u8 = 0x05;
    const BPF_ALU64: u8 = 0x07;
    const BPF_W: u8 = 0x00;
    const BPF_DW: u8 = 0x18;
    const BPF_MEM: u8 = 0x60;
    const BPF_IMM: u8 = 0x00;
    const BPF_K: u8 = 0x00;
    const BPF_X: u8 = 0x08;
    const BPF_ADD: u8 = 0x00;
    const BPF_JNE: u8 = 0x50;
    const BPF_CALL: u8 = 0x80;
    const BPF_EXIT: u8 = 0x90;
    const BPF_MOV: u8 = 0xb0;
    const BPF_PSEUDO_MAP_FD: u8 = 1;
    const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;

    const R0: u8 = 0;
    const R1: u8 = 1;
    const R2: u8 = 2;
    const R3: u8 = 3;
    const R6: u8 = 6;
    const R10: u8 = 10;

    const fn mov64_reg(dst: u8, src: u8) -> BpfInsn {
        bpf_insn(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
    }
    const fn mov64_imm(dst: u8, imm: i32) -> BpfInsn {
        bpf_insn(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
    }
    const fn add64_imm(dst: u8, imm: i32) -> BpfInsn {
        bpf_insn(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
    }
    const fn ldx_mem_w(dst: u8, src: u8, off: i16) -> BpfInsn {
        bpf_insn(BPF_LDX | BPF_W | BPF_MEM, dst, src, off, 0)
    }
    const fn stx_mem_w(dst: u8, off: i16, src: u8) -> BpfInsn {
        bpf_insn(BPF_STX | BPF_W | BPF_MEM, dst, src, off, 0)
    }
    const fn call(helper: i32) -> BpfInsn {
        bpf_insn(BPF_JMP | BPF_CALL, 0, 0, 0, helper)
    }
    const fn jne_imm(dst: u8, imm: i32, off: i16) -> BpfInsn {
        bpf_insn(BPF_JMP | BPF_JNE | BPF_K, dst, 0, off, imm)
    }
    const fn exit() -> BpfInsn {
        bpf_insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
    }
    const fn ld_map_fd(dst: u8, fd: i32) -> [BpfInsn; 2] {
        [
            bpf_insn(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd),
            bpf_insn(0, 0, 0, 0, 0),
        ]
    }

    match version {
        IpVersion::V4 => {
            let mut p = Vec::with_capacity(14);
            p.push(mov64_reg(R6, R1));
            p.push(mov64_reg(R2, R10));
            p.push(add64_imm(R2, -8));
            p.push(ldx_mem_w(R3, R6, 4));
            p.push(stx_mem_w(R2, 0, R3));
            p.push(ldx_mem_w(R3, R6, 24));
            p.push(stx_mem_w(R2, 4, R3));
            p.extend_from_slice(&ld_map_fd(R1, map_fd));
            p.push(call(BPF_FUNC_MAP_LOOKUP_ELEM));
            p.push(jne_imm(R0, 0, 2));
            p.push(mov64_imm(R0, 0));
            p.push(exit());
            p.push(mov64_imm(R0, 1));
            p.push(exit());
            p
        }
        IpVersion::V6 => {
            let mut p = Vec::with_capacity(20);
            p.push(mov64_reg(R6, R1));
            p.push(mov64_reg(R2, R10));
            p.push(add64_imm(R2, -24));
            p.push(ldx_mem_w(R3, R6, 8));
            p.push(stx_mem_w(R2, 0, R3));
            p.push(ldx_mem_w(R3, R6, 12));
            p.push(stx_mem_w(R2, 4, R3));
            p.push(ldx_mem_w(R3, R6, 16));
            p.push(stx_mem_w(R2, 8, R3));
            p.push(ldx_mem_w(R3, R6, 20));
            p.push(stx_mem_w(R2, 12, R3));
            p.push(ldx_mem_w(R3, R6, 24));
            p.push(stx_mem_w(R2, 16, R3));
            p.extend_from_slice(&ld_map_fd(R1, map_fd));
            p.push(call(BPF_FUNC_MAP_LOOKUP_ELEM));
            p.push(jne_imm(R0, 0, 2));
            p.push(mov64_imm(R0, 0));
            p.push(exit());
            p.push(mov64_imm(R0, 1));
            p.push(exit());
            p
        }
    }
}

#[cfg(target_os = "linux")]
fn load_sock_addr_prog(
    map_fd: libc::c_int,
    attach_type: u32,
    version: IpVersion,
) -> Result<libc::c_int> {
    #[repr(C)]
    struct Attr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    let program = build_sock_addr_program(map_fd, version);
    let license = b"GPL\0";
    let mut log_buf = vec![0_u8; 64 * 1024];
    let insn_cnt = u32::try_from(program.len()).expect("program length fits in u32");
    let log_size = u32::try_from(log_buf.len()).expect("log buffer size fits in u32");
    let attr = Attr {
        prog_type: bpf::BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        insn_cnt,
        insns: program.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 1,
        log_size,
        log_buf: log_buf.as_mut_ptr() as u64,
        kern_version: 0,
        prog_flags: 0,
        prog_name: [0; 16],
        prog_ifindex: 0,
        expected_attach_type: attach_type,
    };

    // SAFETY: bpf(BPF_PROG_LOAD) is a well-defined Linux syscall; `attr`,
    // the program slice, license, and log buffer all outlive the call.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf::BPF_PROG_LOAD,
            std::ptr::from_ref(&attr),
            size_of::<Attr>(),
        )
    };
    if ret < 0 {
        let log = String::from_utf8_lossy(&log_buf)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if log.is_empty() {
            bail!("BPF_PROG_LOAD failed: {}", std::io::Error::last_os_error());
        }
        bail!(
            "BPF_PROG_LOAD failed: {} ({log})",
            std::io::Error::last_os_error()
        );
    }
    libc::c_int::try_from(ret).context("BPF_PROG_LOAD returned fd out of c_int range")
}

// ─── Privileged BPF helper ──────────────────────────────────────────────────
//
// When unprivileged BPF is disabled (the default on Ubuntu), `hasp` spawns
// `sudo hasp --internal-bpf-helper` to create the cgroup and load BPF programs
// as root. The helper then stays alive on the other end of a pipe, accepting
// decimal PIDs on stdin and writing them to `cgroup.procs` (still as root) on
// the parent's behalf. This sidesteps cgroup v2's "common ancestor" migration
// rule, which an unprivileged parent cannot satisfy because the source cgroup
// (the runner's own cgroup) is root-owned.
//
// Protocol on the helper's stdio (newline-delimited, UTF-8):
//   helper → parent (once at startup): "<BPF_READY_MAGIC>\t<cgroup_path>\n"
//   parent → helper (per migration):  "<pid>\n"
//   helper → parent (per migration):  "OK\t<pid>\n"  on success
//                                  or "ERR\t<reason>\n" on failure
// EOF on stdin (parent dropped its end, or died) means "shut down": the helper
// kills whatever is left in the cgroup and removes it. The parent can't, because
// removing a cgroup needs write access to its root-owned parent directory.

/// Entry point for `hasp --internal-bpf-helper`. Runs as root via sudo.
#[cfg(target_os = "linux")]
pub(crate) fn run_bpf_helper() -> Result<()> {
    let allowlist = parse_helper_allowlist()?;
    let mode = parse_helper_mode()?;

    let handle = prepare_linux(mode, &allowlist)?;
    let cgroup_procs = handle.path.join("cgroup.procs");

    {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        writeln!(lock, "{BPF_READY_MAGIC}\t{}", handle.path.display())
            .context("Failed to announce BPF helper readiness")?;
        lock.flush().context("Failed to flush BPF helper output")?;
    }

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    for maybe_line in stdin.lock().lines() {
        let line = maybe_line.context("Failed to read migration request from parent")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = trimmed.parse::<u32>().map_or_else(
            |_| format!("ERR\tinvalid-pid: {trimmed}\n"),
            |pid| match std::fs::write(&cgroup_procs, format!("{pid}\n")) {
                Ok(()) => format!("OK\t{pid}\n"),
                Err(err) => format!("ERR\tcgroup-write: {err}\n"),
            },
        );
        let mut out = stdout.lock();
        out.write_all(response.as_bytes())
            .context("Failed to write migration response")?;
        out.flush().context("Failed to flush migration response")?;
    }

    // Dropping `handle` empties and removes the cgroup.
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn run_bpf_helper() -> Result<()> {
    crate::error::bail!("BPF helper is only available on Linux")
}

/// Parse and validate the BPF helper's `MAGIC\t<cgroup_path>` ready line.
#[cfg(target_os = "linux")]
fn parse_helper_ready_line(ready_line: &str) -> Result<PathBuf> {
    let trimmed = ready_line.trim_end_matches(['\n', '\r']);
    let Some((magic, path_str)) = trimmed.split_once('\t') else {
        bail!("Malformed BPF helper ready line: {trimmed}");
    };
    if magic != BPF_READY_MAGIC {
        bail!("Malformed BPF helper ready line: {trimmed}");
    }
    let path = PathBuf::from(path_str);
    if !path.is_dir() {
        bail!(
            "BPF helper returned non-existent cgroup path: {}",
            path.display()
        );
    }
    Ok(path)
}

/// Spawn `sudo hasp --internal-bpf-helper` and parse the cgroup path it creates.
#[cfg(target_os = "linux")]
fn prepare_linux_via_sudo(mode: SandboxMode, allowlist: &[SocketAddr]) -> Result<SandboxHandle> {
    use std::os::unix::process::CommandExt;

    let exe = std::env::current_exe().context("Cannot resolve executable for sudo BPF helper")?;

    let addrs_str = allowlist
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    // Use `sudo env KEY=VALUE ... hasp --internal-bpf-helper` so that env
    // vars survive regardless of the system's sudoers env_reset policy.
    // Helper stays alive — we only spawn here, never `output()` (which would
    // wait for the child to exit).
    let mut cmd = Command::new("sudo");
    unblock_signals(&mut cmd);
    let mut child = cmd
        .args(["--non-interactive", "env"])
        .arg(format!("{BPF_HELPER_ALLOWLIST_ENV}={addrs_str}"))
        .arg(format!("{BPF_HELPER_MODE_ENV}={}", mode.label()))
        .arg(&exe)
        .arg("--internal-bpf-helper")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        // Out of reach of a terminal's Ctrl-C: the helper has to outlive the
        // step to clean up after it.
        .process_group(0)
        .spawn()
        .context("Failed to spawn sudo BPF helper")?;

    let stdin = child
        .stdin
        .take()
        .context("BPF helper stdin was not piped")?;
    let stdout = child
        .stdout
        .take()
        .context("BPF helper stdout was not piped")?;
    let mut stdout_reader = BufReader::new(stdout);

    // Bound the ready-line wait so a helper that authenticates via sudo but then
    // wedges (e.g. stuck in prepare_linux) can't hang the orchestrator forever.
    if !wait_readable(
        stdout_reader.get_ref().as_raw_fd(),
        HELPER_READY_TIMEOUT_SECS,
    )? {
        let _ = child.kill();
        let _ = child.wait();
        bail!("sudo BPF helper did not announce ready within {HELPER_READY_TIMEOUT_SECS}s");
    }
    let mut ready_line = String::new();
    let n = stdout_reader
        .read_line(&mut ready_line)
        .context("Failed to read ready line from BPF helper")?;
    if n == 0 {
        // Helper exited before announcing — most likely BPF setup failed
        // or sudo itself rejected the invocation.
        let status = child.wait().context("Failed to reap dead BPF helper")?;
        let code = status.code().unwrap_or(-1);
        bail!("sudo BPF helper exited with code {code} before announcing ready");
    }
    // Parse the ready line. On any failure we never construct a SandboxHandle
    // to own `child`, so reap it here — otherwise the sudo helper lingers as a
    // zombie until the orchestrator exits.
    let path = match parse_helper_ready_line(&ready_line) {
        Ok(path) => path,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    Ok(SandboxHandle {
        path,
        helper: Some(Mutex::new(HelperChannel {
            child,
            stdin,
            stdout: stdout_reader,
        })),
    })
}

#[cfg(target_os = "linux")]
fn parse_helper_allowlist() -> Result<Vec<SocketAddr>> {
    let raw = std::env::var(BPF_HELPER_ALLOWLIST_ENV)
        .context(format!("{BPF_HELPER_ALLOWLIST_ENV} not set"))?;
    parse_allowlist(&raw)
}

/// An empty list is valid and means that nothing may be reached.
#[cfg(target_os = "linux")]
fn parse_allowlist(raw: &str) -> Result<Vec<SocketAddr>> {
    raw.split(',')
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.parse::<SocketAddr>()
                .context(format!("Invalid address in BPF helper allowlist: `{part}`"))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn parse_helper_mode() -> Result<SandboxMode> {
    let raw =
        std::env::var(BPF_HELPER_MODE_ENV).context(format!("{BPF_HELPER_MODE_ENV} not set"))?;
    match raw.as_str() {
        "proxy" => Ok(SandboxMode::Proxy),
        "verifier" => Ok(SandboxMode::Verifier),
        "step" => Ok(SandboxMode::StepRunner),
        "secret-proxy" => Ok(SandboxMode::SecretProxy),
        other => bail!("Unknown BPF helper mode: {other}"),
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn empty_allowlist_is_valid() {
        assert_eq!(parse_allowlist("").unwrap(), Vec::<SocketAddr>::new());
    }

    #[test]
    fn allowlist_rejects_garbage() {
        parse_allowlist("127.0.0.1:80,nonsense").unwrap_err();
    }

    #[test]
    fn ipv4_targets_are_also_reachable_from_dual_stack_sockets() {
        let allowlist = parse_allowlist("127.0.0.1:8080,[2001:db8::1]:443").unwrap();
        assert_eq!(
            v6_targets(&allowlist),
            vec![
                "[::ffff:127.0.0.1]:8080".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn spawned_child_dies_with_the_thread_that_spawned_it() {
        let pid = std::thread::spawn(|| {
            let mut cmd = Command::new("sleep");
            cmd.arg("30");
            // Dropping a Child neither kills nor reaps it.
            spawn_command(cmd, None).unwrap().id()
        })
        .join()
        .unwrap();

        let pid = libc::pid_t::try_from(pid).unwrap();
        let mut status = 0;
        // SAFETY: waits for a child of this process that nothing else reaps.
        #[allow(unsafe_code)]
        let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(reaped, pid);
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
            "expected SIGKILL, got status {status:#x}"
        );
    }
}
