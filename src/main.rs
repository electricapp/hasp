mod audit;
mod cli;
mod completion;
mod diff;
mod docs;
mod doctor;
mod error;
mod exec;
mod forward_proxy;
mod git_util;
mod github;
mod integrity;
mod ipc;
mod jsonout;
mod manifest;
mod netguard;
mod oidc;
mod output;
mod policy;
mod proxy;
mod replay;
mod report;
mod sandbox;
mod scanner;
mod selfcheck;
mod supply_chain_graph;
mod tls;
mod token;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use cli::Mode;
use error::{Context, Result};
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

fn scrubbed_subprocess_vars() -> &'static [&'static str] {
    static DATA: std::sync::OnceLock<Vec<&str>> = std::sync::OnceLock::new();
    DATA.get_or_init(|| {
        include_str!("../data/scrubbed_env_vars.txt")
            .lines()
            .filter(|l| !l.is_empty())
            .collect()
    })
}

fn main() {
    install_panic_hook();

    #[cfg(target_os = "linux")]
    maybe_self_stop_for_sandbox();

    std::sync::Arc::unwrap_or_clone(tls::provider())
        .install_default()
        .expect("rustls CryptoProvider already installed");

    if let Err(e) = run() {
        eprintln!("hasp: error: {}", output::text(&e.to_string()));
        std::process::exit(2);
    }
}

/// Install a panic hook that, after the default message, points the user at
/// the issue tracker. A panic is always a hasp bug (not user error), so this
/// is the one place a "report this" URL belongs. Runs even under
/// `panic = "abort"`: the hook fires before the process aborts.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        eprintln!(
            "\nhasp: this is a bug. Please report it, including the message above:\n  \
             https://github.com/{}/issues",
            env!("GITHUB_REPO"),
        );
    }));
}

/// If the parent set `HASP_AWAIT_SANDBOX=1` AND the parent process really
/// is the same `hasp` binary we're running, self-SIGSTOP so the parent
/// can migrate us into the BPF egress cgroup before any user code runs.
/// The parent is waiting on us in `waitid(..., WSTOPPED)` and will
/// `SIGCONT` after migration. The exec→sandbox window is bounded by ld.so
/// and the Rust runtime init that precedes `main()`; nothing in that
/// window touches the network.
///
/// The "parent is our binary" check is critical: an attacker who can write
/// to `$GITHUB_ENV` in an earlier CI step (the exact threat hasp scans
/// for) could otherwise set `HASP_AWAIT_SANDBOX=1` and cause every
/// subsequent hasp invocation to SIGSTOP itself with no one to send
/// SIGCONT — silently hanging the security check until the job times out.
/// We compare `/proc/<ppid>/exe` to `/proc/self/exe`; on mismatch we
/// ignore the env var, scrub it, and print a warning.
#[cfg(target_os = "linux")]
fn maybe_self_stop_for_sandbox() {
    if std::env::var_os("HASP_AWAIT_SANDBOX").is_none() {
        return;
    }
    let parent_is_hasp = parent_exe_matches_self().unwrap_or(false);
    // SAFETY: single-threaded (before rustls/mimalloc init). `remove_var`
    // and `raise` have no pointer arguments and no aliasing concerns.
    #[allow(unsafe_code)]
    unsafe {
        std::env::remove_var("HASP_AWAIT_SANDBOX");
        if parent_is_hasp {
            libc::raise(libc::SIGSTOP);
        } else {
            eprintln!(
                "hasp: warning: HASP_AWAIT_SANDBOX was set but parent is not hasp; \
                 ignoring (refusing to self-SIGSTOP for an untrusted parent)."
            );
        }
    }
}

/// True iff `readlink /proc/<ppid>/exe` resolves to the same path as
/// `readlink /proc/self/exe`. Returns `None` (which the caller treats as
/// "don't trust the env var") on any error: missing /proc, permission
/// denial, dangling exe symlink (parent already exited), or mismatch.
#[cfg(target_os = "linux")]
fn parent_exe_matches_self() -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: getppid is a trivial POSIX syscall with no pointer arguments.
    #[allow(unsafe_code)]
    let ppid = unsafe { libc::getppid() };
    if ppid <= 1 {
        return None;
    }
    let parent_exe = std::fs::read_link(format!("/proc/{ppid}/exe")).ok()?;
    let self_exe = std::fs::read_link("/proc/self/exe").ok()?;
    Some(parent_exe.as_os_str().as_bytes() == self_exe.as_os_str().as_bytes())
}

fn run() -> Result<()> {
    // Covers help text and the subcommands that only print. The modes that
    // write to child processes turn it off again below.
    let internal = std::env::args().any(|arg| arg.starts_with("--internal-"));
    output::die_on_closed_pipe(!internal);
    let args = cli::parse();
    if matches!(args.mode, Mode::Launcher | Mode::Exec) {
        output::die_on_closed_pipe(false);
    }

    // ── Self-check (needs full filesystem + network, runs before sandbox) ─────
    if args.self_check {
        return selfcheck::run();
    }

    match args.mode {
        Mode::Launcher => run_launcher(&args),
        Mode::Diff => diff::run(&args),
        Mode::Tree => supply_chain_graph::run_tree(&args),
        Mode::Replay => replay::run(&args),
        Mode::Exec => exec::run_exec(&args),
        Mode::Doctor => doctor::run(&args),
        Mode::Docs => docs::run(args.docs_topic.as_deref()),
        Mode::Completion => completion::run(args.completion_shell.as_deref().unwrap_or("")),
        Mode::InternalScan => run_internal_scan(&args),
        Mode::InternalVerify => run_internal_verify(&args),
        Mode::InternalProxy => run_internal_proxy(&args),
        Mode::InternalForwardProxy => forward_proxy::run_internal(&args),
        Mode::InternalBpfHelper => netguard::run_bpf_helper(),
    }
}

#[allow(clippy::too_many_lines)]
fn run_launcher(args: &cli::Args) -> Result<()> {
    sandbox::platform_preflight(args.allow_unsandboxed, true)?;
    scrub_parent_environment();
    apply_token_file(args)?;

    let canonical_dir = args
        .dir
        .canonicalize()
        .context("Cannot resolve workflow dir")?;
    if !canonical_dir.is_dir() {
        error::bail!("{} is not a directory", canonical_dir.display());
    }

    // ── Load policy ──────────────────────────────────────────────────────
    let policy = load_policy(args, &canonical_dir, true)?;
    let has_policy_checks = policy.has_any_enabled_check();

    // ── Policy drift detection (--diff-base) ─────────────────────────────
    if let Some(ref base) = args.diff_base {
        check_policy_drift(base, &policy, &canonical_dir);
    }

    // Defense-in-depth: verify workflow files haven't been tampered with after
    // git checkout (e.g. by a prior CI step). Skipped with --allow-unsandboxed
    // since dev workflows may have uncommitted changes.
    let integrity_hashes = if args.allow_unsandboxed {
        if !args.quiet {
            eprintln!("hasp: note: workflow integrity check skipped (--allow-unsandboxed)");
        }
        None
    } else {
        match integrity::expected_workflow_hashes(&canonical_dir)? {
            Some(entries) => {
                // Launcher-side pre-check, then hand the expected hashes to the
                // scan subprocess so it re-verifies the exact bytes it scans —
                // closing the TOCTOU window between this read and the scan's
                // read. The subprocess can't run git itself (execve is denied
                // by its seccomp policy), so the launcher supplies the hashes.
                integrity::verify_entries(&canonical_dir, &entries)?;
                Some(integrity::encode_expected_hashes(&entries))
            }
            None => None,
        }
    };

    // Status/progress lines go to stderr so stdout carries only the report
    // (or, with --json, only the JSON document). Suppressed by --quiet.
    if !args.quiet {
        eprintln!("hasp: scanning {}/", canonical_dir.display());
    }
    if args.verbose {
        eprintln!(
            "hasp: settings: strict={} paranoid={} no_verify={} max_transitive_depth={}",
            args.strict,
            args.paranoid,
            args.no_verify,
            transitive_depth(args, &policy)
        );
    }
    let exe = std::env::current_exe().context("Cannot resolve current executable path")?;
    let scan = run_scan_subprocess(&exe, args, integrity_hashes.as_deref())?;

    if scan.action_refs.is_empty()
        && scan.container_refs.is_empty()
        && scan.skipped_refs.is_empty()
        && !args.paranoid
        && !has_policy_checks
    {
        if args.json {
            let (json, _) = report::scan_json(
                &[],
                &scan.container_refs,
                &scan.skipped_refs,
                &[],
                args.strict,
                &policy,
                0,
                &[],
            );
            print!("{json}");
        } else if !args.quiet {
            eprintln!("hasp: no executable dependency references found.");
        }
        return Ok(());
    }

    if !args.quiet {
        if !scan.action_refs.is_empty() {
            eprintln!("hasp: found {} action reference(s)", scan.action_refs.len());
        }
        if !scan.container_refs.is_empty() {
            eprintln!(
                "hasp: found {} container image reference(s)",
                scan.container_refs.len()
            );
        }
        if !scan.skipped_refs.is_empty() {
            eprintln!(
                "hasp: found {} unauditable reference(s)",
                scan.skipped_refs.len()
            );
        }
    }

    // ── Compute diff-base changes (before any env scrubbing) ──────────
    let diff_changes = if let Some(ref base) = args.diff_base {
        let changes = compute_diff_base_changes(base, &scan.action_refs, &canonical_dir);
        if changes.is_empty() {
            eprintln!("hasp: no SHA changes found since {base}");
        } else {
            eprintln!(
                "hasp: found {} action SHA change(s) since {base}",
                changes.len()
            );
        }
        changes
    } else {
        Vec::new()
    };

    let has_token = std::env::var_os("GITHUB_TOKEN").is_some();
    let (results, mut provenance_findings, compare_results) = if scan.action_refs.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else if args.no_verify {
        (
            github::skip_verify(&scan.action_refs),
            Vec::new(),
            Vec::new(),
        )
    } else if has_token {
        // run_verify_subprocess scrubs GITHUB_TOKEN from the environment
        // immediately after capturing it for the proxy child.
        let payload = run_verify_subprocess(&exe, args, &scan.action_refs, &diff_changes)?;
        (
            payload.results,
            payload.provenance_findings,
            payload.compare_results,
        )
    } else {
        if args.strict {
            error::bail!(
                "GITHUB_TOKEN not set in --strict mode. \
                 Pass --no-verify to explicitly skip verification."
            );
        }
        if !args.quiet {
            eprintln!(
                "hasp: note: GITHUB_TOKEN not set — SHA verification skipped. \
                 Pass --no-verify to silence."
            );
        }
        (
            github::skip_verify(&scan.action_refs),
            Vec::new(),
            Vec::new(),
        )
    };

    // ── Phase 3: self-sandbox the launcher ────────────────────────────────
    // All children have exited and their output has been collected. The
    // launcher only needs to format results to stdout/stderr and exit.
    sandbox::phase3_deny_launcher(args.allow_unsandboxed)?;
    output::die_on_closed_pipe(true);

    // Policy enables audit even without --paranoid. Compute the (possibly
    // suppressed) finding set once; it feeds both the text and JSON output.
    let run_audit = args.paranoid || args.has_age_policy() || has_policy_checks;
    let (audit_findings, suppressed_count) = if run_audit {
        let mut all_findings = scan.audit_findings.clone();
        all_findings.append(&mut provenance_findings);
        let suppressed = apply_suppressions(&policy, &mut all_findings);
        (all_findings, suppressed)
    } else {
        (Vec::new(), 0)
    };

    // ── JSON output: one machine-readable document, then exit ──────────────
    if args.json {
        let (json, failed) = report::scan_json(
            &results,
            &scan.container_refs,
            &scan.skipped_refs,
            &audit_findings,
            args.strict,
            &policy,
            suppressed_count,
            &compare_results,
        );
        print!("{json}");
        if failed {
            std::process::exit(1);
        }
        return Ok(());
    }

    // ── Human-readable report ──────────────────────────────────────────────
    let has_unsupported_refs = report::print_skipped_refs(&scan.skipped_refs);
    let has_container_failures = report::print_container_refs(&scan.container_refs, args.strict);
    let has_pin_failures = report::print_results(&results, args.strict, &policy);
    let has_audit_failures = if run_audit {
        report::print_audit_findings(&audit_findings, suppressed_count)
    } else {
        false
    };

    // Upstream changes section (informational, never causes exit 1)
    if !compare_results.is_empty() {
        report::print_upstream_changes(&compare_results);
    } else if !diff_changes.is_empty() && (args.no_verify || !has_token) {
        report::print_upstream_changes_no_detail(&diff_changes);
    }

    if has_unsupported_refs || has_container_failures || has_pin_failures || has_audit_failures {
        std::process::exit(1);
    }

    Ok(())
}

/// If `--token-file` was given, read the token and place it in `GITHUB_TOKEN`
/// so the existing env-based verification flow (which captures and scrubs the
/// var before spawning the proxy child) picks it up. A flag beats the ambient
/// env var, so the file always wins. The launcher is single-threaded with no
/// children yet at this point, so the brief in-process env write is no worse
/// than the user having exported `GITHUB_TOKEN` themselves — and it keeps the
/// secret out of their shell history and sibling processes.
fn apply_token_file(args: &cli::Args) -> Result<()> {
    let Some(path) = &args.token_file else {
        return Ok(());
    };
    // Reads with a size cap and scrubs the full file buffer, leaving only the
    // trimmed secret (which we scrub below after copying it into the env).
    let mut secret = token::read_trimmed_token_file(path)?;
    // SAFETY: the launcher is single-threaded here (before any thread or child
    // process is spawned), so set_var has no data races.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("GITHUB_TOKEN", &secret);
    }
    token::scrub_string(&mut secret);
    Ok(())
}

/// Load policy. `announce` controls the user-facing status/warning lines: the
/// launcher passes `true`; the `--internal-scan`/`--internal-verify`
/// subprocesses (which inherit the launcher's stderr) pass `false` so the same
/// messages aren't printed up to three times per run.
fn load_policy(args: &cli::Args, canonical_dir: &Path, announce: bool) -> Result<policy::Policy> {
    let (pol, loaded_from) = policy::Policy::resolve(args, canonical_dir)?;
    if announce {
        if let Some(path) = loaded_from
            && !args.quiet
        {
            eprintln!("hasp: loaded policy from {}", path.display());
        }

        if !pol.has_any_enabled_check() {
            eprintln!("hasp: warning: policy disables all security checks");
        }

        if pol.has_broad_suppressions() {
            eprintln!(
                "hasp: warning: policy contains broad suppression patterns (*/*, *) \
                 — some findings will be silently hidden"
            );
        }
    }

    Ok(pol)
}

/// Compare the current `.hasp.yml` against the version at `diff_base` and
/// warn loudly if any security checks were weakened.  This catches malicious
/// PRs that weaken the policy file as part of the same change they're scanning.
fn check_policy_drift(diff_base: &str, current: &policy::Policy, workflow_dir: &Path) {
    // Validate the ref BEFORE it reaches `git show` — this runs before
    // `compute_diff_base_changes` (which validates it too), so without this
    // guard a `--diff-base=--output=…` style value would be interpreted by git
    // as an option (argument injection) at this earlier, pre-sandbox call site.
    if !git_util::is_sane_git_ref(diff_base) {
        return;
    }
    // Find repo root to locate .hasp.yml
    let repo_root = git_util::find_repo_root(workflow_dir);
    let policy_path = policy::Policy::policy_path(&repo_root);
    let relative = policy_path.strip_prefix(&repo_root).unwrap_or(&policy_path);
    let git_path = format!("{diff_base}:{}", relative.display());

    let output = git_util::git_cmd().args(["show", &git_path]).output();

    let Ok(output) = output else { return };
    if !output.status.success() {
        // Policy didn't exist at base — new policy file, nothing to compare.
        return;
    }
    let Ok(old_content) = String::from_utf8(output.stdout) else {
        return;
    };

    let Ok(old_policy) = policy::Policy::parse_text(&old_content) else {
        eprintln!("hasp: warning: could not parse base-branch policy — drift check skipped");
        return;
    };

    let drifts = policy::detect_policy_drift(&old_policy, current);
    if drifts.is_empty() {
        return;
    }

    eprintln!();
    eprintln!(
        "hasp: WARNING: policy file was weakened in this change ({} drift(s) since {diff_base}):",
        drifts.len()
    );
    for drift in &drifts {
        eprintln!("  - {}", drift.description);
    }
    eprintln!("hasp: A malicious PR that weakens the policy file can hide its own findings.");
    eprintln!(
        "hasp: Require CODEOWNERS review for .hasp.yml, or use --paranoid to override the policy."
    );
    eprintln!();
}

fn load_oidc_acceptances(
    args: &cli::Args,
    policy: &policy::Policy,
    workflow_dir: &Path,
) -> Vec<oidc::OidcAcceptance> {
    oidc::load_policy_acceptances(&args.oidc_policies, &policy.oidc_policies, workflow_dir)
}

fn apply_suppressions(policy: &policy::Policy, findings: &mut Vec<audit::AuditFinding>) -> usize {
    if !policy.has_suppressions() {
        return 0;
    }

    let mut suppressed = 0_usize;
    findings.retain(|f| {
        if policy
            .is_suppressed(f.check, f.target.as_deref(), &f.file)
            .is_some()
        {
            suppressed += 1;
            false
        } else {
            true
        }
    });

    suppressed
}

/// Compute action ref changes between `diff_base` and HEAD for all workflow files.
fn compute_diff_base_changes(
    diff_base: &str,
    head_refs: &[scanner::ActionRef],
    workflow_dir: &Path,
) -> Vec<scanner::ActionRefChange> {
    // Validate the ref to prevent git option injection and path traversal.
    // Command::args() prevents shell injection, but git itself interprets
    // leading dashes as options. The shared check also rejects control
    // characters, path-traversal, backslashes, and enforces a length limit.
    if !git_util::is_sane_git_ref(diff_base) {
        eprintln!("hasp: warning: invalid diff-base ref — skipping");
        return Vec::new();
    }

    // Deduplicate file paths
    let files: Vec<&Path> = {
        let mut seen = HashSet::new();
        head_refs
            .iter()
            .filter_map(|r| {
                if seen.insert(&r.file) {
                    Some(r.file.as_path())
                } else {
                    None
                }
            })
            .collect()
    };

    // Get repo root for relative path calculation. Anchor on the workflow dir
    // (not the process CWD) so `hasp --dir /other/repo/... --diff-base main`
    // run from an unrelated directory resolves the *workflow's* repo, instead
    // of silently reporting "no SHA changes".
    let repo_root = git_util::git_cmd()
        .current_dir(workflow_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                String::from_utf8(o.stdout)
                    .ok()
                    .map(|s| PathBuf::from(s.trim()))
            } else {
                None
            }
        });

    let Some(repo_root) = repo_root else {
        eprintln!("hasp: warning: not a git repository — cannot compute diff-base changes");
        return Vec::new();
    };

    // Verify the ref actually resolves; otherwise `git show` will silently
    // miss every file and we'd report "no SHA changes" for what is really a
    // typo in the diff-base ref.
    let resolved = git_util::git_cmd()
        .args(["rev-parse", "--verify", "--quiet", diff_base])
        .current_dir(&repo_root)
        .output();
    match resolved {
        Ok(o) if o.status.success() => {}
        _ => {
            eprintln!(
                "hasp: warning: diff-base ref `{diff_base}` could not be resolved \
                 — skipping diff-base comparison"
            );
            return Vec::new();
        }
    }

    let mut changes = Vec::new();

    for &file in &files {
        let relative = file.strip_prefix(&repo_root).unwrap_or(file);
        let git_path = format!("{diff_base}:{}", relative.display());

        let output = git_util::git_cmd()
            .current_dir(&repo_root)
            .args(["show", &git_path])
            .output();

        let Ok(output) = output else {
            continue; // git show failed, skip
        };
        if !output.status.success() {
            continue; // file didn't exist at diff_base
        }
        let Ok(old_content) = String::from_utf8(output.stdout) else {
            continue;
        };

        let Ok(old_refs) = scanner::extract_action_refs_from_content(&old_content, file) else {
            continue;
        };

        let new_refs: Vec<_> = head_refs.iter().filter(|r| r.file == file).collect();
        changes.extend(sha_changes(&old_refs, &new_refs));
    }

    changes
}

/// Actions in one file whose pinned SHA is not one the file already used. An
/// action can be pinned more than once in a file, so each is checked against
/// every earlier pin of that action.
fn sha_changes(
    old_refs: &[scanner::ActionRef],
    new_refs: &[&scanner::ActionRef],
) -> Vec<scanner::ActionRefChange> {
    let is_pin = |r: &scanner::ActionRef| r.ref_kind == scanner::RefKind::FullSha;
    let mut changes = Vec::new();
    for new in new_refs.iter().filter(|r| is_pin(r)) {
        let old_pins: Vec<_> = old_refs
            .iter()
            .filter(|old| {
                is_pin(old)
                    && (&old.owner, &old.repo, &old.path) == (&new.owner, &new.repo, &new.path)
            })
            .collect();
        if old_pins.iter().any(|old| old.ref_str == new.ref_str) {
            continue;
        }
        if let Some(old) = old_pins.first() {
            changes.push(scanner::ActionRefChange {
                file: new.file.clone(),
                owner: new.owner.clone(),
                repo: new.repo.clone(),
                path: new.path.clone(),
                old_sha: old.ref_str.clone(),
                new_sha: new.ref_str.clone(),
                old_comment: old.comment_version.clone(),
                new_comment: new.comment_version.clone(),
            });
        }
    }
    changes
}

/// Run compare API calls for each unique `(owner, repo, old_sha, new_sha)` pair.
fn run_compare_for_changes(
    client: &impl github::Api,
    changes: &[scanner::ActionRefChange],
) -> Vec<github::CompareResult> {
    if changes.is_empty() {
        return Vec::new();
    }

    // Deduplicate by (owner, repo, old_sha, new_sha) using references
    let mut seen: HashSet<(&str, &str, &str, &str)> = HashSet::new();
    let mut results = Vec::new();

    for change in changes {
        let key = (
            change.owner.as_str(),
            change.repo.as_str(),
            change.old_sha.as_str(),
            change.new_sha.as_str(),
        );
        if !seen.insert(key) {
            continue;
        }

        match client.compare_commits(
            &change.owner,
            &change.repo,
            &change.old_sha,
            &change.new_sha,
        ) {
            Ok(result) => results.push(result),
            Err(e) => {
                eprintln!(
                    "hasp: warning: compare API failed for {}/{}: {e}",
                    change.owner, change.repo
                );
            }
        }
    }

    results
}

fn run_internal_scan(args: &cli::Args) -> Result<()> {
    sandbox::phase1_deny_writes_and_syscalls(
        args.allow_unsandboxed,
        sandbox::NetworkPolicy::DenyNewSockets,
        false,
    )?;

    let canonical_dir = args
        .dir
        .canonicalize()
        .context("Cannot resolve workflow dir")?;
    if !canonical_dir.is_dir() {
        error::bail!("{} is not a directory", canonical_dir.display());
    }

    // Load policy before scanning (needs filesystem access)
    let policy = load_policy(args, &canonical_dir, false)?;

    // Committed workflow hashes handed down by the launcher (which can run git);
    // the scanner verifies the bytes it actually reads against them.
    let expected_hashes = if std::env::var_os(integrity::HASHES_ON_STDIN_ENV).is_some() {
        let encoded = std::io::read_to_string(std::io::stdin())
            .context("Failed to read workflow integrity data")?;
        Some(integrity::decode_expected_hashes(&encoded)?)
    } else {
        None
    };
    let scan = scanner::scan_directory_with_integrity(&canonical_dir, expected_hashes)?;
    let run_audit = args.paranoid || policy.has_any_enabled_check();
    let audit_findings = if run_audit {
        let mut findings = audit::run(
            &scan.workflow_docs,
            &scan.action_refs,
            &scan.action_docs,
            &policy.checks,
            &policy.trust_lists(),
        );
        if !policy.checks.oidc.is_off() && !args.no_oidc {
            let acceptances = load_oidc_acceptances(args, &policy, &canonical_dir);
            audit::oidc::run(
                &scan.workflow_docs,
                &acceptances,
                &mut findings,
                policy.checks.oidc,
            );
        }
        findings
    } else {
        Vec::new()
    };

    sandbox::phase2_deny_reads()?;

    let payload = ipc::ScanPayload {
        action_refs: scan.action_refs,
        skipped_refs: scan.skipped_refs,
        container_refs: scan.container_refs,
        audit_findings,
    };

    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    ipc::write_scan_payload(&mut lock, &payload)?;
    lock.flush().context("Failed to flush scan payload")?;
    Ok(())
}

/// The command line wins over `.hasp.yml`, which wins over the default.
fn transitive_depth(args: &cli::Args, policy: &policy::Policy) -> u8 {
    args.max_transitive_depth
        .or(policy.max_transitive_depth)
        .unwrap_or(3)
}

fn run_internal_verify(args: &cli::Args) -> Result<()> {
    sandbox::phase1_deny_writes_and_syscalls(
        args.allow_unsandboxed,
        sandbox::NetworkPolicy::Allow,
        false,
    )?;

    let verifier_input = {
        let stdin = std::io::stdin();
        let lock = stdin.lock();
        ipc::read_verifier_input(lock)?
    };

    if verifier_input.action_refs.is_empty() {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        ipc::write_verification_results(&mut lock, &[], &[], &[])?;
        lock.flush()
            .context("Failed to flush empty verification payload")?;
        return Ok(());
    }

    // Load policy BEFORE phase2_deny_reads (policy loading needs filesystem access)
    let canonical_dir = args
        .dir
        .canonicalize()
        .context("Cannot resolve workflow dir")?;
    let policy = load_policy(args, &canonical_dir, false)?;

    sandbox::phase2_deny_reads()?;
    let client = proxy::Client::from_env(
        args.timeout_seconds
            .unwrap_or(github::DEFAULT_HTTP_TIMEOUT_SECS),
    )?;
    let results = github::verify_all_with_api(&client, &verifier_input.action_refs)?;

    let provenance_findings =
        if args.paranoid || args.has_age_policy() || policy.has_any_provenance_check() {
            let mut findings = github::check_provenance_with_api(&client, &results, &policy)?;
            if args.paranoid
                || !policy.checks.provenance.transitive.is_off()
                || !policy.checks.provenance.hidden_execution.is_off()
            {
                findings.extend(github::scan_transitive_with_api(
                    &client,
                    &results,
                    transitive_depth(args, &policy),
                    policy.checks.provenance.transitive,
                    policy.checks.provenance.hidden_execution,
                    &policy.trust_lists(),
                ));
            }
            findings
        } else {
            Vec::new()
        };

    // Compare API calls for diff-base changes
    let compare_results = run_compare_for_changes(&client, &verifier_input.diff_changes);

    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    ipc::write_verification_results(&mut lock, &results, &provenance_findings, &compare_results)?;
    lock.flush()
        .context("Failed to flush verification payload")?;
    Ok(())
}

fn run_internal_proxy(args: &cli::Args) -> Result<()> {
    sandbox::phase1_deny_writes_and_syscalls(
        args.allow_unsandboxed,
        sandbox::NetworkPolicy::Allow,
        false,
    )?;
    proxy::run_server(
        args.timeout_seconds
            .unwrap_or(github::DEFAULT_HTTP_TIMEOUT_SECS),
    )
}

fn run_scan_subprocess(
    exe: &Path,
    args: &cli::Args,
    integrity_hashes: Option<&str>,
) -> Result<ipc::ScanPayload> {
    let mut cmd = build_child_command(exe, args);
    cmd.arg("--internal-scan")
        .stdin(if integrity_hashes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let on_stdin = integrity_hashes.map(|_| OsString::from("1"));
    apply_env_allowlist(&mut cmd, &[(integrity::HASHES_ON_STDIN_ENV, on_stdin)]);

    let mut child = cmd.spawn().context("Failed to launch scanner subprocess")?;
    if let (Some(hashes), Some(mut stdin)) = (integrity_hashes, child.stdin.take()) {
        // The scanner reads all of this before it writes anything. If it has
        // already died, its exit status below is the error worth reporting.
        let _ = stdin.write_all(hashes.as_bytes());
    }
    let output = child
        .wait_with_output()
        .context("Failed to read scanner subprocess output")?;

    ensure_child_success("scanner", output.status)?;
    ipc::read_scan_payload(output.stdout.as_slice())
}

#[allow(clippy::too_many_lines)]
fn run_verify_subprocess(
    exe: &Path,
    args: &cli::Args,
    action_refs: &[scanner::ActionRef],
    diff_changes: &[scanner::ActionRefChange],
) -> Result<ipc::VerifyPayload> {
    let github_addrs = github::pre_resolve_api()?;
    let mut proxy_auth = token::generate_ephemeral_secret_hex(32)?;

    let proxy_sandbox = netguard::maybe_prepare(
        netguard::SandboxMode::Proxy,
        &github_addrs,
        args.allow_unsandboxed,
    )?;
    let mut proxy_cmd = build_child_command(exe, args);
    proxy_cmd
        .arg("--internal-proxy")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // Scrub GITHUB_TOKEN from the launcher environment immediately after
    // capturing it for the proxy child. The OsString copy inside the
    // Command env map is freed when spawn_command() consumes the Command;
    // mimalloc "secure" mode zeros freed pages as a residual mitigation.
    let github_token = std::env::var_os("GITHUB_TOKEN");
    // SAFETY: single-threaded at this point — no child processes yet.
    #[allow(unsafe_code)]
    unsafe {
        std::env::remove_var("GITHUB_TOKEN");
    }
    let proxy_env = [
        ("GITHUB_TOKEN", github_token),
        (
            proxy::PROXY_AUTH_ENV,
            Some(OsString::from(proxy_auth.as_str())),
        ),
        (
            proxy::GITHUB_ADDRS_ENV,
            Some(OsString::from(join_socket_addrs(&github_addrs))),
        ),
    ];
    apply_env_allowlist(&mut proxy_cmd, &proxy_env);
    drop(proxy_env);

    let mut proxy_child = match netguard::spawn_command(
        proxy_cmd,
        proxy_sandbox.as_ref(),
        netguard::StopProtocol::SelfStop,
    ) {
        Ok(child) => child,
        Err(err) => {
            token::scrub_string(&mut proxy_auth);
            return Err(err);
        }
    };
    let proxy_addr = {
        let stdout = proxy_child
            .stdout
            .take()
            .context("Failed to capture proxy ready stream")?;
        match proxy::read_ready_line(BufReader::new(stdout)) {
            Ok(addr) => addr,
            Err(err) => {
                token::scrub_string(&mut proxy_auth);
                terminate_child(&mut proxy_child);
                return Err(err);
            }
        }
    };

    let verifier_allowlist = [proxy_addr];
    let verifier_sandbox = match netguard::maybe_prepare(
        netguard::SandboxMode::Verifier,
        &verifier_allowlist,
        args.allow_unsandboxed,
    ) {
        Ok(s) => s,
        Err(err) => {
            // The token-holding proxy is already running — tear it down and
            // scrub its auth secret before bailing.
            token::scrub_string(&mut proxy_auth);
            terminate_child(&mut proxy_child);
            return Err(err);
        }
    };
    let mut verifier_cmd = build_child_command(exe, args);
    verifier_cmd
        .arg("--internal-verify")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let verifier_env = [
        (
            proxy::PROXY_AUTH_ENV,
            Some(OsString::from(proxy_auth.as_str())),
        ),
        (
            proxy::PROXY_ADDR_ENV,
            Some(OsString::from(proxy_addr.to_string())),
        ),
    ];
    apply_env_allowlist(&mut verifier_cmd, &verifier_env);
    drop(verifier_env);
    let mut child = match netguard::spawn_command(
        verifier_cmd,
        verifier_sandbox.as_ref(),
        netguard::StopProtocol::SelfStop,
    ) {
        Ok(child) => {
            token::scrub_string(&mut proxy_auth);
            child
        }
        Err(err) => {
            token::scrub_string(&mut proxy_auth);
            terminate_child(&mut proxy_child);
            return Err(err);
        }
    };

    // Send the payload; on any failure tear down BOTH children so neither the
    // token-holding proxy nor the verifier is left running for its idle window.
    if let Err(err) = (|| -> Result<()> {
        let mut stdin = child
            .stdin
            .take()
            .context("Failed to open verifier stdin")?;
        ipc::write_action_refs_with_changes(&mut stdin, action_refs, diff_changes)?;
        stdin
            .flush()
            .context("Failed to flush verifier input payload")?;
        Ok(())
    })() {
        terminate_child(&mut child);
        terminate_child(&mut proxy_child);
        return Err(err);
    }

    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(err) => {
            // `child` is consumed by wait_with_output; only the proxy remains.
            terminate_child(&mut proxy_child);
            return Err(error::Error::from(err))
                .context("Failed to read verifier subprocess output");
        }
    };
    terminate_child(&mut proxy_child);
    ensure_child_success("verifier", output.status)?;
    ipc::read_verification_results(output.stdout.as_slice())
}

fn build_child_command(exe: &Path, args: &cli::Args) -> Command {
    let mut cmd = Command::new(exe);
    if args.allow_unsandboxed {
        cmd.arg("--allow-unsandboxed");
    }
    if args.paranoid {
        cmd.arg("--paranoid");
    }
    if args.strict {
        cmd.arg("--strict");
    }
    if args.quiet {
        cmd.arg("--quiet");
    }
    if args.verbose {
        cmd.arg("--verbose");
    }
    if let Some(seconds) = args.min_sha_age_seconds {
        cmd.arg("--min-sha-age").arg(format!("{seconds}s"));
    }
    if let Some(seconds) = args.security_action_min_sha_age_seconds {
        cmd.arg("--security-action-min-sha-age")
            .arg(format!("{seconds}s"));
    }
    if let Some(path) = &args.policy_path {
        cmd.arg("--policy").arg(path);
    }
    if args.no_policy {
        cmd.arg("--no-policy");
    }
    cmd.arg("--dir").arg(&args.dir);
    if let Some(secs) = args.timeout_seconds {
        cmd.arg("--timeout").arg(format!("{secs}"));
    }
    if let Some(depth) = args.max_transitive_depth {
        cmd.arg("--max-transitive-depth").arg(depth.to_string());
    }
    for (provider, path) in &args.oidc_policies {
        cmd.arg("--oidc-policy")
            .arg(format!("{provider}:{}", path.display()));
    }
    if args.no_oidc {
        cmd.arg("--no-oidc");
    }
    cmd
}

fn scrub_parent_environment() {
    for var in scrubbed_subprocess_vars() {
        // SAFETY: hasp is single-threaded at this point (before any child
        // processes are spawned), so remove_var has no data races.
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(var);
        }
    }
}

fn apply_env_allowlist(cmd: &mut Command, allowed: &[(&str, Option<OsString>)]) {
    cmd.env_clear();
    for (key, value) in allowed {
        if let Some(value) = value {
            cmd.env(key, value);
        }
    }
}

fn ensure_child_success(label: &str, status: ExitStatus) -> Result<()> {
    if status.success() {
        return Ok(());
    }

    match status.code() {
        Some(code) => error::bail!("{label} subprocess failed with exit code {code}"),
        None => error::bail!("{label} subprocess terminated by signal"),
    }
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn join_socket_addrs(addrs: &[std::net::SocketAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use scanner::{ActionRef, RefKind};

    fn action(ref_str: &str) -> ActionRef {
        let is_sha = ref_str.len() == 40;
        ActionRef {
            file: PathBuf::from("ci.yml"),
            owner: "o".into(),
            repo: "r".into(),
            path: None,
            ref_str: ref_str.into(),
            ref_kind: if is_sha {
                RefKind::FullSha
            } else {
                RefKind::Mutable
            },
            comment_version: None,
        }
    }

    #[test]
    fn only_a_sha_the_file_did_not_use_before_is_a_change() {
        let [a, b, c] = ["a", "b", "c"].map(|x| action(&x.repeat(40)));
        let old = [a.clone(), b.clone()];
        assert_eq!(sha_changes(&old, &[&a, &b]), Vec::new());
        assert_eq!(sha_changes(&old, &[&b, &a]), Vec::new());

        let changed = sha_changes(&old, &[&a, &c]);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].new_sha, c.ref_str);

        // Pinning a tag for the first time leaves no SHA to compare with.
        assert_eq!(sha_changes(&[action("v4")], &[&a]), Vec::new());
    }

    #[test]
    fn transitive_depth_prefers_the_command_line_then_the_policy() {
        let mut args = cli::Args::default();
        let mut policy = policy::Policy::default();
        assert_eq!(transitive_depth(&args, &policy), 3);
        policy.max_transitive_depth = Some(5);
        assert_eq!(transitive_depth(&args, &policy), 5);
        // Even when it names the default.
        args.max_transitive_depth = Some(3);
        assert_eq!(transitive_depth(&args, &policy), 3);
    }
}
