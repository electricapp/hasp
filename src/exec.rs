use crate::cli::{Args, ExecArgs};
use crate::error::{Context, Result, bail};
use crate::forward_proxy;
use crate::manifest::{InjectMode, SecretGrant, StepManifest};
use crate::netguard;
use crate::token::SecureToken;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};

/// Environment variables preserved for the child process.
/// Minimal set — no TERM (minor info leak), no SHELL, no EDITOR.
const PRESERVED_ENV_VARS: &[&str] = &["PATH", "HOME", "USER", "LANG"];

/// Hard limits to prevent resource exhaustion from malicious manifests.
const MAX_SECRETS: usize = 32;
const MAX_WRITABLE_DIRS: usize = 64;

/// A domain and the addresses it resolved to before the step started.
type Resolved = (String, Vec<SocketAddr>);

pub(crate) fn run_exec(args: &Args) -> Result<()> {
    let exec_args = exec_args(args)?;
    // `exit` runs no destructors, so everything that needs cleaning up lives,
    // and ends, inside this call.
    let code = run_step(args, exec_args)?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn exec_args(args: &Args) -> Result<&ExecArgs> {
    args.exec
        .as_ref()
        .context("exec subcommand requires ExecArgs")
}

/// Run the step to its end and return the exit code to pass on.
fn run_step(args: &Args, exec_args: &ExecArgs) -> Result<i32> {
    crate::sandbox::platform_preflight(args.allow_unsandboxed, true)?;

    // Secrets stay readable in our `/proc/<pid>/environ` even after they are
    // removed from the environment. See sandbox::harden_process_dumpable.
    crate::sandbox::harden_process_dumpable()?;

    let manifest = load_manifest(exec_args)?;
    let specs = proxy_specs(&manifest)?;
    let resolved = resolve_domains(&manifest.network_allow)?;
    let secrets = specs
        .iter()
        .map(capture_secret)
        .collect::<Result<Vec<_>>>()?;

    // From here on there are processes and cgroups to clean up, so a request to
    // stop has to go through the step instead of ending hasp on the spot.
    #[cfg(target_os = "linux")]
    let signals = signals::Signals::hold()?;

    let exe = std::env::current_exe().context("Cannot resolve current executable path")?;
    let proxies = specs
        .iter()
        .zip(&secrets)
        .map(|(spec, secret)| RunningProxy::start(&exe, args, spec, secret.as_ref(), &resolved))
        .collect::<Result<Vec<_>>>()?;
    drop(secrets);

    let addrs: Vec<SocketAddr> = proxies
        .iter()
        .flat_map(|p| p.addrs.iter().copied())
        .collect();
    // Declared after the proxies so that it is dropped before them: that ends
    // whatever the step left running in the background.
    let step_sandbox = netguard::maybe_prepare(
        netguard::SandboxMode::StepRunner,
        &addrs,
        args.allow_unsandboxed,
    )?;

    let proxy_urls = specs
        .iter()
        .flat_map(|spec| &spec.routes)
        .zip(&addrs)
        .flat_map(|(route, addr)| {
            let url = format!("http://{addr}");
            route.variables.iter().map(move |v| (v, url.clone()))
        });
    let mut step = start_step(
        &exe,
        args,
        exec_args,
        &manifest.writable_dirs,
        proxy_urls,
        step_sandbox.as_ref(),
    )?;

    #[cfg(target_os = "linux")]
    let status = signals.wait_for(&mut step)?;
    #[cfg(not(target_os = "linux"))]
    let status = step.wait().context("Failed to wait for the step")?;

    Ok(exit_code(status))
}

/// A process killed by a signal has no exit code. Shells report 128 + signal
/// for it, which lets callers tell a crash from an ordinary failure.
fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(1)
}

fn load_manifest(exec_args: &ExecArgs) -> Result<StepManifest> {
    let manifest = if let Some(path) = &exec_args.manifest {
        let canonical = path
            .canonicalize()
            .context(format!("Cannot resolve manifest path {}", path.display()))?;
        eprintln!("hasp exec: loaded manifest from {}", canonical.display());
        StepManifest::load(&canonical)?
    } else {
        eprintln!("hasp exec: no manifest — zero secrets, zero network, read-only fs");
        StepManifest::empty()
    };

    if manifest.secrets.len() > MAX_SECRETS {
        bail!(
            "Manifest declares {} secrets (max {MAX_SECRETS})",
            manifest.secrets.len()
        );
    }
    let writable = exec_args.writable_dirs.len() + manifest.writable_dirs.len();
    if writable > MAX_WRITABLE_DIRS {
        bail!("Too many writable directories: {writable} (max {MAX_WRITABLE_DIRS})");
    }
    Ok(manifest)
}

fn resolve_domains(domains: &[String]) -> Result<Vec<Resolved>> {
    use std::net::ToSocketAddrs;
    let mut results = Vec::with_capacity(domains.len());
    for domain in domains {
        let addrs: Vec<SocketAddr> = (domain.as_str(), 443_u16)
            .to_socket_addrs()
            .context(format!("DNS resolution failed for {domain}"))?
            .collect();
        if addrs.is_empty() {
            bail!("No addresses found for domain {domain}");
        }
        eprintln!(
            "hasp exec: resolved {domain} → {}",
            addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        results.push((domain.clone(), addrs));
    }
    Ok(results)
}

// ─── Proxies ────────────────────────────────────────────────────────────────

/// A forward proxy to start: one per secret, plus one that adds no credential
/// for the domains in `network.allow` that no secret covers.
struct ProxySpec<'a> {
    grant: Option<&'a SecretGrant>,
    routes: Vec<Route>,
}

/// One domain of a proxy and the variables that tell the step its address.
#[derive(Debug, PartialEq, Eq)]
struct Route {
    domain: String,
    variables: Vec<String>,
}

fn proxy_specs(manifest: &StepManifest) -> Result<Vec<ProxySpec<'_>>> {
    let mut specs: Vec<ProxySpec<'_>> = manifest
        .secrets
        .iter()
        .map(|grant| {
            let name = &grant.env_var;
            let mut routes: Vec<Route> = grant
                .domains
                .iter()
                .map(|domain| Route {
                    domain: domain.clone(),
                    variables: vec![format!("HASP_PROXY_{name}_{}", variable_part(domain))],
                })
                .collect();
            if let Some(first) = routes.first_mut() {
                first.variables.insert(0, format!("HASP_PROXY_{name}"));
            }
            ProxySpec {
                grant: Some(grant),
                routes,
            }
        })
        .collect();

    let open = manifest.domains_without_secret();
    if !open.is_empty() {
        specs.push(ProxySpec {
            grant: None,
            routes: open
                .into_iter()
                .map(|domain| Route {
                    variables: vec![format!("HASP_PROXY_{}", variable_part(&domain))],
                    domain,
                })
                .collect(),
        });
    }

    // `a-b.com` and `a.b.com` give the same variable name, for one. Picking
    // either would send requests to the wrong domain, so refuse instead.
    let mut taken = BTreeMap::new();
    for route in specs.iter().flat_map(|spec| &spec.routes) {
        for variable in &route.variables {
            if let Some(other) = taken.insert(variable, &route.domain) {
                bail!(
                    "manifest domains `{other}` and `{}` would both be announced as ${variable}",
                    route.domain
                );
            }
        }
    }
    Ok(specs)
}

/// `registry.npmjs.org` → `REGISTRY_NPMJS_ORG`
fn variable_part(domain: &str) -> String {
    domain.to_ascii_uppercase().replace(['.', '-'], "_")
}

/// Take a secret out of the environment. `None` if the proxy won't need it.
fn capture_secret(spec: &ProxySpec<'_>) -> Result<Option<SecureToken>> {
    let Some(grant) = spec.grant else {
        return Ok(None);
    };
    let name = &grant.env_var;
    let secret = SecureToken::from_env(name).context("Secret not found in environment")?;
    if grant.inject == InjectMode::None {
        return Ok(None);
    }
    // A line break, often left over from the file the secret was stored in,
    // would end the header early and corrupt the request.
    if secret.with_unmasked(|plain| plain.is_empty() || plain.bytes().any(|b| b.is_ascii_control()))
    {
        bail!("Secret ${name} is empty or contains a line break or other control character");
    }
    Ok(Some(secret))
}

struct RunningProxy {
    child: Child,
    /// One address per route, in the same order.
    addrs: Vec<SocketAddr>,
    /// Dropped after `child` is gone; an occupied cgroup can't be removed.
    _sandbox: Option<netguard::SandboxHandle>,
}

impl RunningProxy {
    fn start(
        exe: &Path,
        args: &Args,
        spec: &ProxySpec<'_>,
        secret: Option<&SecureToken>,
        resolved: &[Resolved],
    ) -> Result<Self> {
        let upstreams: Vec<Resolved> = spec
            .routes
            .iter()
            .map(|route| {
                resolved
                    .iter()
                    .find(|(domain, _)| *domain == route.domain)
                    .cloned()
                    .context(format!("{} was not resolved", route.domain))
            })
            .collect::<Result<_>>()?;
        let egress: Vec<SocketAddr> = upstreams
            .iter()
            .flat_map(|(_, addrs)| addrs.iter().copied())
            .collect();
        let sandbox = netguard::maybe_prepare(
            netguard::SandboxMode::SecretProxy,
            &egress,
            args.allow_unsandboxed,
        )?;

        let inject = spec.grant.map_or(InjectMode::None, |grant| grant.inject);
        let prefix = spec.grant.map_or("", |grant| &grant.header_prefix);
        let mut cmd = Command::new(exe);
        if args.allow_unsandboxed {
            cmd.arg("--allow-unsandboxed");
        }
        cmd.arg("--internal-forward-proxy")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            // Out of reach of a terminal's Ctrl-C: the step may still need the
            // network to shut down properly.
            .process_group(0)
            .env_clear()
            .env(
                forward_proxy::FORWARD_PROXY_UPSTREAMS_ENV,
                forward_proxy::encode_upstreams(&upstreams),
            )
            .env(forward_proxy::FORWARD_PROXY_INJECT_ENV, inject.as_str())
            .env(forward_proxy::FORWARD_PROXY_PREFIX_ENV, prefix)
            .env(
                forward_proxy::FORWARD_PROXY_PARENT_ENV,
                std::process::id().to_string(),
            );

        // From here on, returning early drops `proxy`, which stops the process.
        let child = netguard::spawn_command(cmd, sandbox.as_ref())?;
        let mut proxy = Self {
            child,
            addrs: Vec::new(),
            _sandbox: sandbox,
        };

        // The secret goes through a pipe, not the environment, which would keep
        // it in /proc/<pid>/environ. Closing the pipe marks its end.
        let mut stdin = proxy
            .child
            .stdin
            .take()
            .context("Failed to capture forward proxy stdin")?;
        if let Some(secret) = secret {
            secret
                .with_unmasked(|plain| stdin.write_all(plain.as_bytes()))
                .context("Failed to write secret to proxy stdin")?;
        }
        drop(stdin);

        let stdout = proxy
            .child
            .stdout
            .take()
            .context("Failed to capture forward proxy stdout")?;
        proxy.addrs = forward_proxy::read_ready_line(stdout)?;
        if proxy.addrs.len() != spec.routes.len() {
            bail!(
                "Forward proxy announced {} addresses for {} domains",
                proxy.addrs.len(),
                spec.routes.len()
            );
        }

        let what = spec.grant.map_or_else(
            || "no credential".to_string(),
            |g| format!("${}", g.env_var),
        );
        for (route, addr) in spec.routes.iter().zip(&proxy.addrs) {
            eprintln!(
                "hasp exec: proxy for {} ({what}) at http://{addr} (${})",
                route.domain, route.variables[0]
            );
        }
        Ok(proxy)
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ─── The step ───────────────────────────────────────────────────────────────

/// Start the user's command behind a shim: hasp itself, in a mode that waits for
/// a byte on a pipe, confines itself, and then becomes the command.
///
/// The byte is sent once the shim is in the egress cgroup, so the command never
/// runs outside it. And because the shim is the process that confines itself,
/// the orchestrator, which had the secrets in its environment, stays outside the
/// step's Landlock domain, where the step can't inspect it even as root.
fn start_step<'a>(
    exe: &Path,
    args: &Args,
    exec_args: &ExecArgs,
    manifest_writable: &[String],
    proxy_urls: impl Iterator<Item = (&'a String, String)>,
    sandbox: Option<&netguard::SandboxHandle>,
) -> Result<Child> {
    let (go_read, mut go_write) = std::io::pipe().context("Failed to create pipe for the step")?;
    let go_fd = go_read.as_raw_fd();

    let mut cmd = Command::new(exe);
    cmd.arg("--internal-step").arg(go_fd.to_string());
    if args.allow_unsandboxed {
        cmd.arg("--allow-unsandboxed");
    }
    for dir in &exec_args.writable_dirs {
        cmd.arg("--writable").arg(dir);
    }
    for dir in manifest_writable {
        cmd.arg("--writable").arg(dir);
    }
    cmd.arg("--").args(&exec_args.command);

    cmd.env_clear();
    for var in PRESERVED_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    // Only proxy addresses, never a secret.
    cmd.envs(proxy_urls);

    // SAFETY: the closure runs between fork and exec and makes one plain
    // syscall, on a descriptor that `go_read` keeps open until after the spawn.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            // Pipes are created close-on-exec; this end has to survive it.
            if libc::fcntl(go_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let step = netguard::spawn_command(cmd, sandbox)?;
    // If this fails the shim is already gone, and its exit status says why.
    let _ = go_write.write_all(b"g");
    Ok(step)
}

/// Run as `hasp --internal-step <fd>`: the shim described at [`start_step`].
/// Only returns if the command could not be started.
pub(crate) fn run_internal_step(args: &Args, go_fd: RawFd) -> Result<()> {
    let exec_args = exec_args(args)?;

    // SAFETY: the parent passed this descriptor for the shim to own.
    #[allow(unsafe_code)]
    let mut go = unsafe { std::fs::File::from_raw_fd(go_fd) };
    go.read_exact(&mut [0_u8])
        .context("hasp stopped before the step was sandboxed")?;
    drop(go);

    crate::sandbox::confine_step(&exec_args.writable_dirs, args.allow_unsandboxed)?;

    let program = &exec_args.command[0];
    let err = Command::new(program).args(&exec_args.command[1..]).exec();
    bail!("Cannot run `{program}`: {err}");
}

/// Passing on the signals that ask hasp to stop.
#[cfg(target_os = "linux")]
mod signals {
    use crate::error::{Context, Result, bail};
    use std::process::{Child, ExitStatus};

    /// Holds back SIGINT, SIGTERM and SIGHUP until [`Self::wait_for`] picks them
    /// up. `netguard` unblocks them again in the processes it starts.
    pub(super) struct Signals {
        set: libc::sigset_t,
    }

    impl Signals {
        pub(super) fn hold() -> Result<Self> {
            // SAFETY: an all-zero sigset_t is valid storage, sigemptyset
            // initializes it, and every pointer is to a local that outlives
            // the calls.
            #[allow(unsafe_code)]
            let (ret, set) = unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&raw mut set);
                // SIGCHLD wakes `wait_for` when the step ends.
                for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGCHLD] {
                    libc::sigaddset(&raw mut set, signal);
                }
                let ret =
                    libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
                (ret, set)
            };
            if ret != 0 {
                bail!(
                    "Cannot block signals: {}",
                    std::io::Error::from_raw_os_error(ret)
                );
            }
            Ok(Self { set })
        }

        /// Wait for `step` to end, passing on every request to stop.
        pub(super) fn wait_for(&self, step: &mut Child) -> Result<ExitStatus> {
            let pid = libc::pid_t::try_from(step.id()).context("PID does not fit in pid_t")?;
            loop {
                if let Some(status) = step.try_wait().context("Failed to wait for the step")? {
                    return Ok(status);
                }
                // SAFETY: an all-zero siginfo_t is valid storage, and
                // sigwaitinfo only reads the set and writes `info`.
                #[allow(unsafe_code)]
                let (signal, info) = unsafe {
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    let signal = libc::sigwaitinfo(&raw const self.set, &raw mut info);
                    (signal, info)
                };
                if signal < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err).context("Failed to wait for signals");
                }
                // A terminal signals its whole foreground process group. The step
                // has already got that one, and a second Ctrl-C makes many
                // programs give up on a clean shutdown.
                if signal == libc::SIGCHLD || info.si_code == libc::SI_KERNEL {
                    continue;
                }
                // SAFETY: the step has not been reaped yet, so `pid` is still it.
                #[allow(unsafe_code)]
                unsafe {
                    libc::kill(pid, signal);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn routes(yaml: &str) -> Result<Vec<(Option<String>, Vec<Route>)>> {
        let manifest = StepManifest::parse_text(yaml).unwrap();
        Ok(proxy_specs(&manifest)?
            .into_iter()
            .map(|spec| (spec.grant.map(|g| g.env_var.clone()), spec.routes))
            .collect())
    }

    fn route(domain: &str, variables: &[&str]) -> Route {
        Route {
            domain: domain.to_string(),
            variables: variables.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn every_domain_gets_a_variable_and_the_first_one_the_short_name() {
        let specs = routes(
            "secrets: {TOKEN: {domains: [api.example.com, up-loads.example.com]}}\n\
             network: {allow: [api.example.com, cdn.example.com]}\n",
        )
        .unwrap();
        assert_eq!(
            specs,
            vec![
                (
                    Some("TOKEN".to_string()),
                    vec![
                        route(
                            "api.example.com",
                            &["HASP_PROXY_TOKEN", "HASP_PROXY_TOKEN_API_EXAMPLE_COM"]
                        ),
                        route(
                            "up-loads.example.com",
                            &["HASP_PROXY_TOKEN_UP_LOADS_EXAMPLE_COM"]
                        ),
                    ]
                ),
                (
                    None,
                    vec![route("cdn.example.com", &["HASP_PROXY_CDN_EXAMPLE_COM"])]
                ),
            ]
        );
    }

    #[test]
    fn network_allow_without_secrets_still_gets_a_proxy() {
        let specs = routes("network: {allow: [cdn.example.com]}").unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].0, None);
        assert_eq!(specs[0].1[0].domain, "cdn.example.com");
    }

    #[test]
    fn colliding_variable_names_are_refused() {
        let err = routes("network: {allow: [a-b.com, a.b.com]}").unwrap_err();
        assert!(err.msg().contains("HASP_PROXY_A_B_COM"), "{err}");
    }

    fn captured(name: &str, value: &str, inject: &str) -> Result<Option<SecureToken>> {
        // SAFETY: each test uses a variable name of its own.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var(name, value);
        }
        let yaml = format!("secrets: {{{name}: {{domains: [a.test], inject: {inject}}}}}");
        let manifest = StepManifest::parse_text(&yaml).unwrap();
        capture_secret(&proxy_specs(&manifest)?[0])
    }

    #[test]
    fn a_secret_that_would_break_the_header_is_refused() {
        for value in ["token\n", "to\r\nX: ken", ""] {
            assert!(
                captured("HASP_TEST_BAD_SECRET", value, "header").is_err(),
                "{value:?}"
            );
            assert!(
                std::env::var_os("HASP_TEST_BAD_SECRET").is_none(),
                "the secret must leave the environment either way"
            );
        }
    }

    #[test]
    fn a_secret_that_is_not_injected_is_not_handed_on() {
        let secret = captured("HASP_TEST_UNUSED_SECRET", "token", "none").unwrap();
        assert!(secret.is_none(), "the proxy has no use for it");
        let secret = captured("HASP_TEST_USED_SECRET", "token", "header").unwrap();
        assert!(secret.is_some(), "the proxy needs it");
    }

    #[test]
    fn a_signal_becomes_128_plus_its_number() {
        assert_eq!(exit_code(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(exit_code(ExitStatus::from_raw(libc::SIGKILL)), 137);
    }
}
