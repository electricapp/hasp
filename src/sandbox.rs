/// Two-phase OS-level sandboxing.
///
/// FAIL-CLOSED DESIGN: If any sandbox layer cannot be enforced, the process
/// ABORTS rather than continuing unsandboxed. On non-Linux, the binary refuses
/// to run unless --allow-unsandboxed is passed.
use crate::error::Result;
use crate::error::bail;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkPolicy {
    Allow,
    DenyNewSockets,
}

// On Linux this is a no-op; the Result return and runtime work exist for the
// non-Linux build where the function refuses to run without --allow-unsandboxed.
#[cfg_attr(
    target_os = "linux",
    allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)
)]
pub(crate) fn platform_preflight(allow_unsandboxed: bool, emit_warning: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = allow_unsandboxed;
        let _ = emit_warning;
    }

    #[cfg(not(target_os = "linux"))]
    {
        if allow_unsandboxed {
            if emit_warning {
                eprintln!(
                    "hasp: WARNING: OS-level sandbox unavailable on this platform. \
                     Proceeding because --allow-unsandboxed was supplied."
                );
            }
        } else {
            bail!(
                "OS-level sandbox unavailable on this platform. \
                 Refusing to run without Landlock/seccomp; rerun with \
                 --allow-unsandboxed only for development."
            );
        }
    }

    Ok(())
}

/// Make the current process non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`).
///
/// A same-uid child can otherwise read `/proc/<pid>/{environ,mem,maps}` of a
/// parent or sibling. The `hasp exec` orchestrator captures each secret from
/// its own environment (`SecureToken::from_env`), and `env::remove_var` does
/// NOT scrub `/proc/self/environ` — the kernel keeps serving the original
/// stack block — so without this a sandboxed step could recover the plaintext
/// secret straight out of `/proc/<ppid>/environ`, defeating the proxy-mediated
/// isolation entirely. dumpable=0 reparents those proc files to root and denies
/// same-uid access (`PTRACE_MODE_READ_FSCREDS` fails). Applied to the
/// orchestrator and to every secret-holding forward proxy before any child is
/// spawned. On non-Linux this is a no-op (the exec path refuses to run
/// unsandboxed there anyway).
#[allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)]
pub(crate) fn harden_process_dumpable() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl(PR_SET_DUMPABLE, 0) sets a boolean process attribute;
        // it takes no pointer arguments and cannot corrupt memory.
        #[allow(unsafe_code)]
        let ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if ret != 0 {
            bail!(
                "prctl(PR_SET_DUMPABLE, 0) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

/// Human-facing summary of OS sandbox availability, for `hasp doctor`.
pub(crate) struct SandboxReport {
    /// Whether the OS sandbox can be enforced on this platform/kernel.
    pub(crate) available: bool,
    /// One-line detail (platform note, kernel requirement, or error).
    pub(crate) detail: String,
}

/// Detect — without self-restricting — whether the OS sandbox is available.
/// Used only by `hasp doctor`; never alters the calling process. On Linux it
/// creates (but does NOT enforce) a Landlock ruleset to confirm kernel support.
pub(crate) fn doctor_status() -> SandboxReport {
    #[cfg(target_os = "linux")]
    {
        use landlock::{AccessFs, Ruleset, RulesetAttr};

        let write_rights = AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile;
        match Ruleset::default()
            .handle_access(write_rights)
            .map_err(|e| format!("{e}"))
            .and_then(|r| r.create().map_err(|e| format!("{e}")))
        {
            Ok(_ruleset) => SandboxReport {
                available: true,
                detail: "Landlock + seccomp available (Linux)".to_string(),
            },
            Err(e) => SandboxReport {
                available: false,
                detail: format!("Landlock unavailable (kernel >= 5.13 required): {e}"),
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        SandboxReport {
            available: false,
            detail: "OS sandbox is Linux-only; use --allow-unsandboxed for development".to_string(),
        }
    }
}

pub(crate) fn phase1_deny_writes_and_syscalls(
    allow_unsandboxed: bool,
    network_policy: NetworkPolicy,
    emit_unsandboxed_warning: bool,
) -> Result<()> {
    platform_preflight(allow_unsandboxed, emit_unsandboxed_warning)?;
    let _ = network_policy;

    #[cfg(target_os = "linux")]
    {
        apply_landlock_deny_writes()?;
        apply_seccomp(network_policy)?;
    }

    Ok(())
}

#[allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)]
pub(crate) fn phase2_deny_reads() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        apply_landlock_deny_reads()?;
    }
    Ok(())
}

/// Phase 3: lock down the launcher process after all children have been
/// spawned. At this point the launcher only needs to read from pipes,
/// write to stdout/stderr, wait on children, and exit.
#[allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)]
pub(crate) fn phase3_deny_launcher(allow_unsandboxed: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Err(e) = apply_seccomp_launcher() {
            if allow_unsandboxed {
                eprintln!(
                    "hasp: WARNING: launcher self-sandbox failed: {e}. \
                     Continuing because --allow-unsandboxed was supplied."
                );
                return Ok(());
            }
            return Err(e);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = allow_unsandboxed;
    }

    Ok(())
}

// ─── Landlock Phase 1: deny writes ──────────────────────────────────────────

/// Every right that changes the filesystem, up to ABI 3 (kernel 6.2).
///
/// `Truncate` matters as much as `WriteFile`: a file can be emptied through
/// `truncate(2)` or `O_RDONLY | O_TRUNC` without ever being opened for writing.
/// `Refer` has to be handled for a rename or link between two directories to be
/// allowed anywhere at all. Kernels that lack a right ignore it.
#[cfg(target_os = "linux")]
fn write_rights() -> landlock::BitFlags<landlock::AccessFs> {
    use landlock::{ABI, AccessFs};
    AccessFs::from_write(ABI::V3)
}

#[cfg(target_os = "linux")]
fn apply_landlock_deny_writes() -> Result<()> {
    use landlock::{Ruleset, RulesetAttr};

    let status = Ruleset::default()
        .handle_access(write_rights())
        .map_err(|e| format!("Landlock ruleset error: {e}"))?
        .create()
        .map_err(|e| format!("Landlock create error: {e}"))?
        .restrict_self()
        .map_err(|e| format!("Landlock restrict error: {e}"))?;

    // FAIL CLOSED: if Landlock isn't enforced at all, abort.
    // PartiallyEnforced is acceptable — it means the kernel supports the V1
    // write restrictions but not the newer rights (Refer, Truncate).
    match status.ruleset {
        landlock::RulesetStatus::NotEnforced => {
            bail!(
                "Landlock not enforced (kernel >= 5.13 required). \
                 Refusing to run without filesystem sandbox."
            );
        }
        landlock::RulesetStatus::PartiallyEnforced | landlock::RulesetStatus::FullyEnforced => {}
    }

    Ok(())
}

// ─── Landlock Phase 2: deny reads ───────────────────────────────────────────

#[cfg(target_os = "linux")]
fn apply_landlock_deny_reads() -> Result<()> {
    use landlock::{AccessFs, Ruleset, RulesetAttr};

    let read_rights = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;

    let status = Ruleset::default()
        .handle_access(read_rights)
        .map_err(|e| format!("Landlock read-deny error: {e}"))?
        .create()
        .map_err(|e| format!("Landlock create error: {e}"))?
        .restrict_self()
        .map_err(|e| format!("Landlock restrict error: {e}"))?;

    // FAIL CLOSED on total failure; PartiallyEnforced is acceptable (core read
    // deny works, newer kernel rights may not be available).
    match status.ruleset {
        landlock::RulesetStatus::NotEnforced => {
            bail!(
                "Landlock read-deny not enforced (kernel >= 5.13 required). \
                 Refusing to run without filesystem sandbox."
            );
        }
        landlock::RulesetStatus::PartiallyEnforced | landlock::RulesetStatus::FullyEnforced => {}
    }

    Ok(())
}

// ─── Step sandbox: capabilities + Landlock write allowlist + seccomp ────────

/// Confine the calling process, which is about to `exec` the user's command.
///
/// This runs in its own process, never in the orchestrator: Landlock lets a
/// process inspect (`/proc/<pid>/environ`, `ptrace`) anything in its own domain,
/// so an orchestrator that shared the step's domain would hand a root step the
/// secrets sitting in its environment.
#[allow(clippy::missing_const_for_fn)]
pub(crate) fn confine_step(
    writable_dirs: &[std::path::PathBuf],
    allow_unsandboxed: bool,
) -> Result<()> {
    platform_preflight(allow_unsandboxed, false)?;

    #[cfg(target_os = "linux")]
    {
        drop_capabilities()?;
        apply_landlock_step(writable_dirs)?;
        apply_seccomp_step()?;
    }

    #[cfg(not(target_os = "linux"))]
    let _ = writable_dirs;

    Ok(())
}

/// Capabilities a root step keeps: the ones that decide which files root may
/// touch and which user it may become. A build running as root in a container
/// needs them for a workspace owned by someone else, and Landlock still limits
/// where it can write. Everything that reaches the kernel, the network or other
/// processes is dropped.
#[cfg(target_os = "linux")]
const STEP_CAPABILITIES: u64 = {
    const CAP_CHOWN: u64 = 0;
    const CAP_DAC_OVERRIDE: u64 = 1;
    const CAP_FOWNER: u64 = 3;
    const CAP_FSETID: u64 = 4;
    const CAP_SETGID: u64 = 6;
    const CAP_SETUID: u64 = 7;
    1 << CAP_CHOWN
        | 1 << CAP_DAC_OVERRIDE
        | 1 << CAP_FOWNER
        | 1 << CAP_FSETID
        | 1 << CAP_SETGID
        | 1 << CAP_SETUID
};

#[cfg(target_os = "linux")]
fn drop_capabilities() -> Result<()> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CAP_SETPCAP: u64 = 8;

    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    let mut header = Header {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: version 3 of capget reads the header and writes exactly two Data
    // elements, both owned by this frame.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
    if ret != 0 {
        bail!("capget failed: {}", std::io::Error::last_os_error());
    }
    let held = u64::from(data[0].permitted) | (u64::from(data[1].permitted) << 32);

    // Root regains whatever is left in its bounding set on exec, so that has to
    // shrink as well. Without CAP_SETPCAP it can't be changed, but then
    // NO_NEW_PRIVS already stops exec from adding anything.
    if held & (1 << CAP_SETPCAP) != 0 {
        for cap in 0..u64::BITS {
            if STEP_CAPABILITIES & (1 << cap) != 0 {
                continue;
            }
            // SAFETY: PR_CAPBSET_DROP takes a capability number, no pointers.
            #[allow(unsafe_code)]
            let ret = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap)) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                // The first unknown number is one past the kernel's last capability.
                if err.raw_os_error() == Some(libc::EINVAL) {
                    break;
                }
                bail!("cannot drop capability {cap} from the bounding set: {err}");
            }
        }
    }

    let keep = held & STEP_CAPABILITIES;
    for (word, slot) in data.iter_mut().enumerate() {
        let bits =
            u32::try_from((keep >> (32 * word)) & u64::from(u32::MAX)).expect("masked to 32 bits");
        *slot = Data {
            effective: bits,
            permitted: bits,
            inheritable: 0,
        };
    }
    // SAFETY: capset reads the header and two Data elements, both initialized.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) };
    if ret != 0 {
        bail!("capset failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Device files every step may write to. They store nothing, and shells, git
/// and most build tools open at least `/dev/null` for writing.
#[cfg(target_os = "linux")]
const WRITABLE_DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/full", "/dev/tty"];

#[cfg(target_os = "linux")]
fn apply_landlock_step(writable_dirs: &[std::path::PathBuf]) -> Result<()> {
    use landlock::{ABI, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr};

    let mut ruleset = Ruleset::default()
        .handle_access(write_rights())
        .map_err(|e| format!("Landlock ruleset error: {e}"))?
        .create()
        .map_err(|e| format!("Landlock create error: {e}"))?;

    for dir in writable_dirs {
        // canonicalize() resolves ALL symlinks, preventing a symlink at
        // ./dist → / from granting write to the root filesystem. It also
        // resolves relative paths to absolute ones.
        let Ok(path) = dir.canonicalize() else {
            eprintln!(
                "hasp exec: warning: writable dir {} does not exist or is not resolvable, skipping",
                dir.display()
            );
            continue;
        };
        if !path.is_dir() {
            eprintln!(
                "hasp exec: warning: writable path {} is not a directory, skipping",
                path.display()
            );
            continue;
        }
        let fd = PathFd::new(&path)
            .map_err(|e| format!("Landlock PathFd error for {}: {e}", path.display()))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, write_rights()))
            .map_err(|e| format!("Landlock add_rule error for {}: {e}", path.display()))?;
    }

    // Only rights that apply to a file, not a directory, are valid here.
    let device_rights = write_rights() & AccessFs::from_file(ABI::V3);
    for device in WRITABLE_DEVICES {
        // A minimal container may lack one of these, which leaves nothing to allow.
        let Ok(fd) = PathFd::new(device) else {
            continue;
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, device_rights))
            .map_err(|e| format!("Landlock add_rule error for {device}: {e}"))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("Landlock restrict error: {e}"))?;

    match status.ruleset {
        landlock::RulesetStatus::NotEnforced => {
            bail!(
                "Landlock not enforced (kernel >= 5.13 required). \
                 Refusing to run the step without filesystem sandbox."
            );
        }
        landlock::RulesetStatus::PartiallyEnforced => {
            eprintln!(
                "hasp exec: warning: this kernel is older than 6.2, so the step can \
                 still empty (truncate) files outside its writable directories"
            );
        }
        landlock::RulesetStatus::FullyEnforced => {}
    }

    Ok(())
}

/// Seccomp for the step. It may run any program and use the network (the cgroup
/// limits where to), but not the calls that would reach around the sandbox.
///
/// Denied calls fail with `EPERM` instead of killing the process: ordinary
/// programs probe for some of them (Node tries `io_uring` at startup) and carry
/// on without.
///
/// Namespace syscalls (`unshare`/`clone`/`setns`) stay allowed. A user namespace
/// can't relax the sandbox — `NO_NEW_PRIVS`, Landlock, seccomp and the cgroup
/// egress rules are all inherited and can't be dropped — and rootless container
/// builds need them.
#[cfg(target_os = "linux")]
fn apply_seccomp_step() -> Result<()> {
    let deny = libc::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).expect("EPERM is positive");
    install_seccomp_filter(
        &seccomp_program(&[ESCAPE_SYSCALLS], SocketRule::Step, deny),
        "step",
    )
}

// ─── Seccomp-BPF ─────────────────────────────────────────────────────────────

/// Calls that act on other processes, on kernel key storage, or on the sandbox
/// itself. No process hasp confines needs any of them.
#[cfg(target_os = "linux")]
const ESCAPE_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // Copies a file descriptor, such as a connected socket, out of another process.
    libc::SYS_pidfd_getfd,
    // Kernel keyring entries can be inherited (SSH keys, etc.).
    libc::SYS_keyctl,
    libc::SYS_request_key,
    libc::SYS_add_key,
    // BPF_PROG_DETACH needs no privileges on current kernels, only a file
    // descriptor for the cgroup directory: one call removes the egress filter.
    libc::SYS_bpf,
    // io_uring performs socket, connect and send without making those syscalls,
    // so no other entry in these lists applies to it.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
];

#[cfg(target_os = "linux")]
const EXEC_SYSCALLS: &[libc::c_long] = &[libc::SYS_execve, libc::SYS_execveat];

#[cfg(target_os = "linux")]
const NETWORK_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    // Block fd-passing via SCM_RIGHTS to prevent exfiltration over
    // any hypothetically inherited socket fds.
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
];

/// What `socket(2)` may create, for processes that keep network access.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SocketRule {
    /// No rule of its own; the syscall list decides.
    ByList,
    /// `AF_UNIX`, and TCP or UDP over IPv4/IPv6. The cgroup egress hooks see
    /// exactly these. Everything else (ICMP, raw, vsock, SCTP, …) would leave
    /// the machine unfiltered.
    InternetAndUnix,
    /// The same, plus read-only access to the machine's own network interfaces
    /// (route netlink), which `os.networkInterfaces()` in Node and
    /// `getifaddrs(3)` use. It never leaves the machine, and changing anything
    /// takes `CAP_NET_ADMIN`, which a step doesn't have.
    Step,
}

#[cfg(target_os = "linux")]
const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Skip `jt` instructions if the accumulator equals `k`, else `jf`.
#[cfg(target_os = "linux")]
const fn bpf_jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    libc::sock_filter {
        code: JEQ_K,
        jt,
        jf,
        k,
    }
}

/// Build a filter that answers `deny` to every syscall in `lists`, applies
/// `sockets` to `socket(2)`, and allows the rest.
#[cfg(target_os = "linux")]
fn seccomp_program(
    lists: &[&[libc::c_long]],
    sockets: SocketRule,
    deny: u32,
) -> Vec<libc::sock_filter> {
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;

    const LD_ABS_W: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const AND_K: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
    const RET_K: u16 = 0x06; // BPF_RET | BPF_K

    // Offsets into struct seccomp_data. Arguments are 64-bit; the values used
    // here are C ints, which the kernel reads from the low half. Both supported
    // architectures are little-endian, so the low half comes first.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    const ARG0: u32 = 16;
    const ARG1: u32 = 24;
    const ARG2: u32 = 32;

    let kill = bpf_stmt(RET_K, libc::SECCOMP_RET_KILL_PROCESS);
    let allow = bpf_stmt(RET_K, libc::SECCOMP_RET_ALLOW);
    let refuse = bpf_stmt(RET_K, deny);

    let mut program = vec![
        bpf_stmt(LD_ABS_W, ARCH),
        bpf_jeq(AUDIT_ARCH, 1, 0),
        kill,
        bpf_stmt(LD_ABS_W, NR),
    ];

    // Syscalls made through the x32 ABI report AUDIT_ARCH_X86_64 but carry
    // __X32_SYSCALL_BIT in the number, so they would match no entry below.
    #[cfg(target_arch = "x86_64")]
    {
        const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        program.push(libc::sock_filter {
            code: JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        program.push(kill);
    }

    // Each entry carries its own return, so there are no long jumps to compute.
    for &nr in lists.iter().copied().flatten() {
        let nr = u32::try_from(nr).expect("libc::SYS_* constants are positive and fit in u32");
        program.push(bpf_jeq(nr, 0, 1));
        program.push(refuse);
    }

    let socket_nr = u32::try_from(libc::SYS_socket).expect("syscall numbers fit in u32");
    if sockets == SocketRule::Step {
        program.extend([
            bpf_jeq(socket_nr, 0, 5),
            bpf_stmt(LD_ABS_W, ARG0),
            bpf_jeq(libc::AF_NETLINK.cast_unsigned(), 0, 3),
            bpf_stmt(LD_ABS_W, ARG2),
            bpf_jeq(libc::NETLINK_ROUTE.cast_unsigned(), 0, 1),
            allow,
            // Everything else goes on to the rules below.
            bpf_stmt(LD_ABS_W, NR),
        ]);
    }

    if sockets != SocketRule::ByList {
        const SOCK_TYPE_MASK: u32 = 0xf; // the rest is SOCK_CLOEXEC / SOCK_NONBLOCK
        const fn k(value: libc::c_int) -> u32 {
            value.cast_unsigned()
        }
        let rule = [
            bpf_stmt(LD_ABS_W, ARG0),
            bpf_jeq(k(libc::AF_UNIX), 11, 0),
            bpf_jeq(k(libc::AF_INET), 1, 0),
            bpf_jeq(k(libc::AF_INET6), 0, 10),
            bpf_stmt(LD_ABS_W, ARG1),
            bpf_stmt(AND_K, SOCK_TYPE_MASK),
            bpf_jeq(k(libc::SOCK_STREAM), 1, 0),
            bpf_jeq(k(libc::SOCK_DGRAM), 2, 6),
            bpf_stmt(LD_ABS_W, ARG2),
            bpf_jeq(k(libc::IPPROTO_TCP), 3, 2),
            bpf_stmt(LD_ABS_W, ARG2),
            bpf_jeq(k(libc::IPPROTO_UDP), 1, 0),
            // Protocol 0 means TCP for a stream and UDP for a datagram socket.
            bpf_jeq(0, 0, 1),
            allow,
            refuse,
        ];
        let len = u8::try_from(rule.len()).expect("the rule is a dozen instructions");
        program.push(bpf_jeq(socket_nr, 0, len));
        program.extend(rule);
    }

    program.push(allow);
    program
}

#[cfg(target_os = "linux")]
fn install_seccomp_filter(program: &[libc::sock_filter], label: &str) -> Result<()> {
    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) is a well-defined Linux syscall that
    // sets a process attribute. No pointer aliasing or memory safety concerns.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        bail!(
            "prctl(NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let prog = libc::sock_fprog {
        len: u16::try_from(program.len()).expect("filters are a few dozen instructions"),
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) installs a
    // BPF filter. `prog` and `program` are valid for the duration of this call,
    // and the kernel only reads and copies them.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
            std::ptr::from_ref(&prog) as libc::c_ulong,
            0,
            0,
        )
    };

    if ret != 0 {
        let err = std::io::Error::last_os_error();
        bail!("{label} seccomp-bpf failed: {err}. Refusing to run without syscall filter.");
    }

    Ok(())
}

/// Filter for hasp's own subprocesses. None of them has a reason to make a
/// denied call, so one that does is taken for compromised and killed.
#[cfg(target_os = "linux")]
fn apply_seccomp(network_policy: NetworkPolicy) -> Result<()> {
    let program = match network_policy {
        NetworkPolicy::DenyNewSockets => seccomp_program(
            &[EXEC_SYSCALLS, ESCAPE_SYSCALLS, NETWORK_SYSCALLS],
            SocketRule::ByList,
            libc::SECCOMP_RET_KILL_PROCESS,
        ),
        NetworkPolicy::Allow => seccomp_program(
            &[EXEC_SYSCALLS, ESCAPE_SYSCALLS],
            SocketRule::InternetAndUnix,
            libc::SECCOMP_RET_KILL_PROCESS,
        ),
    };
    install_seccomp_filter(&program, "subprocess")
}

/// Applies a seccomp-BPF filter to the launcher process itself after all
/// children have been spawned.  Denies exec, ptrace, and all network syscalls.
/// The launcher only needs: read from pipes, write to stdout/stderr, wait on
/// children, and exit.
#[cfg(target_os = "linux")]
fn apply_seccomp_launcher() -> Result<()> {
    apply_seccomp(NetworkPolicy::DenyNewSockets)
}

/// Landlock, seccomp, capabilities and `NO_NEW_PRIVS` all apply per thread, so
/// each test confines a thread of its own and leaves the test process alone.
#[cfg(test)]
#[cfg(target_os = "linux")]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    const AUDIT_ARCH_NATIVE: u32 = if cfg!(target_arch = "x86_64") {
        0xC000_003E
    } else {
        0xC000_00B7
    };
    const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

    fn in_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::spawn(f).join().unwrap()
    }

    /// Run a filter the way the kernel does.
    fn verdict(program: &[libc::sock_filter], arch: u32, nr: u32, args: [libc::c_int; 3]) -> u32 {
        let mut acc = 0_u32;
        let mut pc = 0_usize;
        loop {
            let insn = program[pc];
            pc += 1;
            match insn.code {
                0x20 => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => args[0].cast_unsigned(),
                        24 => args[1].cast_unsigned(),
                        32 => args[2].cast_unsigned(),
                        other => panic!("load from unexpected offset {other}"),
                    }
                }
                0x54 => acc &= insn.k,
                0x15 => pc += usize::from(if acc == insn.k { insn.jt } else { insn.jf }),
                0x35 => pc += usize::from(if acc >= insn.k { insn.jt } else { insn.jf }),
                0x06 => return insn.k,
                other => panic!("unexpected instruction {other:#x}"),
            }
        }
    }

    fn nr(syscall: libc::c_long) -> u32 {
        u32::try_from(syscall).unwrap()
    }

    fn errno_of(ret: libc::c_long) -> Option<i32> {
        (ret < 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap())
    }

    fn try_socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> Option<i32> {
        // SAFETY: socket() takes three integers; the fd is closed right away.
        #[allow(unsafe_code)]
        unsafe {
            let fd = libc::socket(domain, kind, protocol);
            let errno = errno_of(libc::c_long::from(fd));
            if fd >= 0 {
                libc::close(fd);
            }
            errno
        }
    }

    #[test]
    fn scanner_filter_kills_every_listed_syscall() {
        let program = seccomp_program(
            &[EXEC_SYSCALLS, ESCAPE_SYSCALLS, NETWORK_SYSCALLS],
            SocketRule::ByList,
            KILL,
        );
        for &sc in [EXEC_SYSCALLS, ESCAPE_SYSCALLS, NETWORK_SYSCALLS]
            .iter()
            .copied()
            .flatten()
        {
            assert_eq!(
                verdict(&program, AUDIT_ARCH_NATIVE, nr(sc), [0; 3]),
                KILL,
                "syscall {sc} must be denied"
            );
        }
        for sc in [libc::SYS_read, libc::SYS_write, libc::SYS_exit_group] {
            assert_eq!(
                verdict(&program, AUDIT_ARCH_NATIVE, nr(sc), [0; 3]),
                ALLOW,
                "syscall {sc} must stay allowed"
            );
        }
    }

    #[test]
    fn every_filter_kills_foreign_architectures() {
        const AUDIT_ARCH_I386: u32 = 0x4000_0003;
        for rule in [
            SocketRule::ByList,
            SocketRule::InternetAndUnix,
            SocketRule::Step,
        ] {
            let program = seccomp_program(&[ESCAPE_SYSCALLS], rule, KILL);
            assert_eq!(
                verdict(&program, AUDIT_ARCH_I386, nr(libc::SYS_read), [0; 3]),
                KILL
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn every_filter_kills_x32_syscalls() {
        let program = seccomp_program(&[ESCAPE_SYSCALLS], SocketRule::InternetAndUnix, KILL);
        assert_eq!(
            verdict(
                &program,
                AUDIT_ARCH_NATIVE,
                nr(libc::SYS_read) | 0x4000_0000,
                [0; 3]
            ),
            KILL
        );
    }

    #[test]
    fn socket_rule_admits_only_what_the_egress_hooks_filter() {
        use libc::{
            AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNIX, AF_VSOCK, IPPROTO_ICMP,
            IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP, NETLINK_NETFILTER, NETLINK_ROUTE, SOCK_CLOEXEC,
            SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
        };
        for (rule, netlink) in [
            (SocketRule::InternetAndUnix, KILL),
            (SocketRule::Step, ALLOW),
        ] {
            let program = seccomp_program(&[ESCAPE_SYSCALLS], rule, KILL);
            let socket = |args| verdict(&program, AUDIT_ARCH_NATIVE, nr(libc::SYS_socket), args);
            assert_eq!(socket([AF_NETLINK, SOCK_RAW, NETLINK_ROUTE]), netlink);

            for args in [
                [AF_UNIX, SOCK_STREAM, 0],
                [AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0],
                [AF_UNIX, SOCK_SEQPACKET, 0],
                [AF_INET, SOCK_STREAM, 0],
                [
                    AF_INET,
                    SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                    IPPROTO_TCP,
                ],
                [AF_INET6, SOCK_STREAM, IPPROTO_TCP],
                [AF_INET, SOCK_DGRAM, 0],
                [AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP],
            ] {
                assert_eq!(socket(args), ALLOW, "socket{args:?} must stay allowed");
            }
            for args in [
                [AF_INET, SOCK_DGRAM, IPPROTO_ICMP],
                [AF_INET, SOCK_RAW, 253],
                [AF_INET6, SOCK_RAW, IPPROTO_TCP],
                [AF_INET, SOCK_STREAM, IPPROTO_SCTP],
                [AF_INET, SOCK_STREAM, IPPROTO_UDP],
                [AF_INET, SOCK_DGRAM, IPPROTO_TCP],
                [AF_INET, SOCK_SEQPACKET, IPPROTO_SCTP],
                [AF_VSOCK, SOCK_STREAM, 0],
                [AF_PACKET, SOCK_RAW, 0],
                [AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER],
                [AF_NETLINK, SOCK_RAW, IPPROTO_UDP],
            ] {
                assert_eq!(socket(args), KILL, "socket{args:?} must be denied");
            }
            assert_eq!(
                verdict(&program, AUDIT_ARCH_NATIVE, nr(libc::SYS_connect), [0; 3]),
                ALLOW,
                "the rule must only affect socket()"
            );
            assert_eq!(
                verdict(&program, AUDIT_ARCH_NATIVE, nr(libc::SYS_bpf), [0; 3]),
                KILL,
                "the lists still apply"
            );
        }
    }

    #[test]
    fn step_filter_refuses_with_eperm_and_leaves_ordinary_sockets_working() {
        in_thread(|| {
            apply_seccomp_step().unwrap();
            // SAFETY: each call is refused before the kernel looks at its arguments.
            #[allow(unsafe_code)]
            unsafe {
                for sc in [
                    libc::SYS_bpf,
                    libc::SYS_io_uring_setup,
                    libc::SYS_pidfd_getfd,
                ] {
                    assert_eq!(errno_of(libc::syscall(sc, 0, 0, 0, 0)), Some(libc::EPERM));
                }
            }
            assert_eq!(
                try_socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
                Some(libc::EPERM)
            );
            assert_eq!(try_socket(libc::AF_INET, libc::SOCK_STREAM, 0), None);
            assert_eq!(try_socket(libc::AF_UNIX, libc::SOCK_STREAM, 0), None);
            assert_eq!(
                try_socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
                None
            );
            std::os::unix::net::UnixStream::pair().unwrap();
        });
    }

    fn landlock_fixture(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("hasp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["dist/a", "dist/b"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("keep.txt"), "precious").unwrap();
        std::fs::write(root.join("dist/a/file"), "x").unwrap();
        let dist = root.join("dist");
        (root, dist)
    }

    #[test]
    fn step_cannot_change_files_outside_its_writable_dirs() {
        let (root, dist) = landlock_fixture("outside");
        let keep = root.join("keep.txt");
        let path = keep.clone();
        in_thread(move || {
            apply_landlock_step(&[dist]).unwrap();
            std::fs::write(&path, "gone").unwrap_err();
            std::fs::remove_file(&path).unwrap_err();
            let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: a valid NUL-terminated path and a length.
            #[allow(unsafe_code)]
            let ret = unsafe { libc::truncate(c_path.as_ptr(), 0) };
            assert_eq!(errno_of(libc::c_long::from(ret)), Some(libc::EACCES));
            std::fs::File::options()
                .read(true)
                .custom_flags(libc::O_TRUNC)
                .open(&path)
                .unwrap_err();
        });
        assert_eq!(std::fs::read_to_string(&keep).unwrap(), "precious");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn step_can_rename_and_link_between_writable_directories() {
        let (root, dist) = landlock_fixture("refer");
        in_thread(move || {
            apply_landlock_step(std::slice::from_ref(&dist)).unwrap();
            std::fs::hard_link(dist.join("a/file"), dist.join("b/linked")).unwrap();
            std::fs::rename(dist.join("a/file"), dist.join("b/moved")).unwrap();
            std::fs::write(dist.join("b/moved"), "rewritten").unwrap();
        });
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn step_can_write_to_dev_null_and_friends() {
        in_thread(|| {
            apply_landlock_step(&[]).unwrap();
            for device in ["/dev/null", "/dev/zero"] {
                // What `> /dev/null` does in a shell.
                std::fs::File::options()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(device)
                    .unwrap()
                    .write_all(b"x")
                    .unwrap();
            }
            // Opens, then reports the disk as full, which is its purpose.
            std::fs::File::options()
                .write(true)
                .open("/dev/full")
                .unwrap();
        });
    }

    #[test]
    fn scanner_cannot_truncate_files() {
        let (root, _) = landlock_fixture("scanner");
        let keep = root.join("keep.txt");
        let path = keep.clone();
        in_thread(move || {
            apply_landlock_deny_writes().unwrap();
            std::fs::File::options()
                .read(true)
                .custom_flags(libc::O_TRUNC)
                .open(&path)
                .unwrap_err();
        });
        assert_eq!(std::fs::read_to_string(&keep).unwrap(), "precious");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn step_keeps_no_capability_beyond_the_file_ownership_set() {
        in_thread(|| {
            drop_capabilities().unwrap();
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            for field in ["CapPrm:", "CapEff:", "CapInh:", "CapAmb:"] {
                let line = status.lines().find(|l| l.starts_with(field)).unwrap();
                let caps = u64::from_str_radix(line[field.len()..].trim(), 16).unwrap();
                assert_eq!(caps & !STEP_CAPABILITIES, 0, "{line}");
            }
        });
    }
}
