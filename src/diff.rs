//! `hasp diff <base>` -- PR-delta mode.
//!
//! Re-runs the static audit against a git worktree checked out at `<base>`,
//! scans HEAD, then emits the finding-level delta: new findings, fixed
//! findings, and unchanged findings. Output is terse-text, markdown (PR
//! comment-friendly), or JSON (CI-consumable).
//!
//! Each scan runs in a separate sandboxed `--internal-scan` subprocess
//! (Landlock / seccomp / BPF where available), matching the threat model
//! of the regular `hasp --paranoid` pass. The launcher orchestrates the
//! two subprocesses, normalizes finding paths to scan-root-relative form
//! so base/HEAD paths key identically, and computes the delta.

use crate::audit::{AuditFinding, Severity};
use crate::error::{Context, Result, bail};
use crate::git_util;
use crate::ipc::ScanPayload;
use crate::jsonout::quote;
use crate::output::{line, md_code, md_code_cell, md_fenced, say};
use crate::policy::{self, PinPolicy, Policy};
use crate::scanner::RefKind;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffFormat {
    Terse,
    Markdown,
    Json,
}

impl DiffFormat {
    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s {
            "terse" | "text" => Ok(Self::Terse),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => bail!("Invalid --format `{other}`: expected terse, markdown, or json"),
        }
    }
}

/// One reported problem. Covers what the main scan fails on besides audit
/// findings, so that un-pinning an action shows up as new. The scan root is
/// already stripped, so equal problems in base and head compare equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Entry {
    file: PathBuf,
    severity: Severity,
    title: String,
    detail: String,
    is_warning: bool,
}

impl From<AuditFinding> for Entry {
    fn from(f: AuditFinding) -> Self {
        Self {
            file: f.file,
            severity: f.severity,
            title: f.title,
            detail: f.detail,
            is_warning: f.is_warning,
        }
    }
}

#[derive(Debug)]
struct DeltaReport {
    base: String,
    new: Vec<Entry>,
    fixed: Vec<Entry>,
    unchanged_count: usize,
}

impl DeltaReport {
    fn exit_code(&self) -> i32 {
        i32::from(self.has_blocking_new())
    }

    fn has_blocking_new(&self) -> bool {
        self.new.iter().any(|f| !f.is_warning)
    }
}

pub(crate) fn run(args: &crate::cli::Args) -> Result<()> {
    let base = args
        .diff_subcommand_base
        .as_ref()
        .context("hasp diff requires a base ref")?
        .clone();
    let format = args.diff_format.unwrap_or(DiffFormat::Terse);

    if !git_util::is_sane_git_ref(&base) {
        bail!("Invalid diff-base ref");
    }

    // Diff mode runs the audit inline; require explicit opt-in so a user
    // doesn't think they're getting the same hardening as `hasp --paranoid`.
    if !args.allow_unsandboxed {
        eprintln!(
            "hasp diff: this runs an unsandboxed inline scan. \
             Pass --allow-unsandboxed to acknowledge, or run `hasp --paranoid` \
             for the sandboxed authoritative scan."
        );
        std::process::exit(2);
    }
    eprintln!("hasp diff: running unsandboxed inline scan");

    // Resolve the workflow dir and repo root.
    let canonical_dir = args
        .dir
        .canonicalize()
        .context("Cannot resolve workflow dir")?;
    let repo_root = git_util::repo_toplevel(&canonical_dir)?;
    let relative_dir = canonical_dir
        .strip_prefix(&repo_root)
        .context("workflow directory is outside the git repo")?
        .to_path_buf();

    // Verify the base ref resolves.
    let base_sha = git_util::resolve_ref_sha(&repo_root, &base)?;

    // Short-circuit when base resolves to the same SHA as HEAD: nothing to
    // diff, and re-running an identical scan against itself is pointless.
    // BUT only when the working tree is clean for the workflow dir — the "head"
    // scan scans the *working tree*, not the HEAD commit, so with uncommitted
    // edits the two scans differ and skipping would hide new findings.
    let head_sha = git_util::resolve_ref_sha(&repo_root, "HEAD").ok();
    if head_sha.as_deref() == Some(base_sha.as_str()) && worktree_is_clean(&canonical_dir) {
        let empty = DeltaReport {
            base,
            new: Vec::new(),
            fixed: Vec::new(),
            unchanged_count: 0,
        };
        emit(&empty, format);
        return Ok(());
    }

    let exe = std::env::current_exe().context("Cannot resolve current executable path")?;

    // HEAD scan in a sandboxed --internal-scan subprocess.
    let mut head_entries = scan_entries(&exe, &canonical_dir, &repo_root, args)?;
    head_entries.extend(weakened_policy_entries(&base, &canonical_dir, args)?);

    // Base scan in a second sandboxed subprocess against the temp worktree.
    install_signal_cleanup_once();
    let worktree = BaseWorktree::create(&repo_root, &base_sha)?;
    register_cleanup_path(worktree.path(), &worktree.parent, &repo_root);
    let base_dir = worktree.path().join(&relative_dir);
    let base_entries = if base_dir.is_dir() {
        scan_entries(&exe, &base_dir, worktree.path(), args)?
    } else {
        // Base didn't have the workflow dir at all. All head entries are new.
        Vec::new()
    };

    let delta = compute_delta(&base, &base_entries, &head_entries);
    emit(&delta, format);

    // Drop tears the worktree down; clear after — cleanup is idempotent.
    drop(worktree);
    clear_cleanup_path();

    let code = delta.exit_code();
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn emit(delta: &DeltaReport, format: DiffFormat) {
    match format {
        DiffFormat::Terse => print_terse(delta),
        DiffFormat::Markdown => print!("{}", render_markdown(delta)),
        DiffFormat::Json => println!("{}", render_json(delta)),
    }
}

/// Scan `dir` and list everything the main scan would report about it.
fn scan_entries(
    exe: &Path,
    dir: &Path,
    repo_root: &Path,
    args: &crate::cli::Args,
) -> Result<Vec<Entry>> {
    let mut payload = run_internal_scan(exe, dir, args)?;
    let (policy, _) = Policy::resolve(args, dir)?;
    // The scan reports paths under the canonical root.
    let canonical_root = repo_root
        .canonicalize()
        .context("Cannot resolve repo root")?;
    let suppressed =
        policy.apply_to_findings(&mut payload.audit_findings, &canonical_root, args.paranoid);
    for note in &suppressed.notes {
        eprintln!("hasp diff: {}", line(note));
    }
    let mut entries = entries_from(payload, &policy);
    // The scan root first: it is inside the repository root. Trust-policy
    // files usually live outside it.
    for root in [dir, repo_root] {
        strip_root(&mut entries, root);
    }
    Ok(entries)
}

/// What the head policy allows that the base policy did not. Without this, a
/// change could add a problem and switch off its check in one go.
fn weakened_policy_entries(base: &str, dir: &Path, args: &crate::cli::Args) -> Result<Vec<Entry>> {
    let (current, path) = Policy::resolve(args, dir)?;
    let file = path.unwrap_or_else(|| PathBuf::from(".hasp.yml"));
    let drifts = policy::drift_since(base, dir, &current)
        .context("Cannot check whether the policy was weakened")?;
    Ok(drifts
        .into_iter()
        .map(|drift| Entry {
            file: PathBuf::from(file.file_name().unwrap_or(file.as_os_str())),
            severity: Severity::High,
            title: format!("Policy weakened: {drift}"),
            detail: "This change also relaxes the policy it is checked against. Review it as \
                     carefully as the workflows."
                .to_string(),
            is_warning: false,
        })
        .collect())
}

fn entries_from(payload: ScanPayload, policy: &Policy) -> Vec<Entry> {
    let mut entries: Vec<Entry> = payload
        .audit_findings
        .into_iter()
        .map(Entry::from)
        .collect();
    for r in payload.action_refs {
        let pin = policy
            .resolve_for_action(&r.owner, &r.repo, r.path.as_deref())
            .pin;
        if r.ref_kind == RefKind::FullSha || pin == PinPolicy::Off {
            continue;
        }
        entries.push(Entry {
            title: format!("Unpinned action `{}@{}`", r.target(), r.ref_str),
            detail: "The ref is mutable: whoever controls that repository can change what it \
                     runs. Pin it to a full commit SHA."
                .to_string(),
            file: r.file,
            severity: Severity::High,
            is_warning: pin == PinPolicy::Warn,
        });
    }
    for c in payload.container_refs {
        if !c.is_pinned() {
            entries.push(Entry {
                title: format!("Unpinned container image `{}`", c.image),
                detail: "The tag is mutable. Pin the image with @sha256:<digest>.".to_string(),
                file: c.file,
                severity: Severity::Medium,
                is_warning: true,
            });
        }
    }
    for s in payload.skipped_refs {
        entries.push(Entry {
            title: format!("Unauditable reference `{}`", s.uses_str),
            detail: s.detail,
            file: s.file,
            severity: Severity::High,
            is_warning: false,
        });
    }
    entries
}

/// Strip `root` from every place a path can appear: `file`, and `title` and
/// `detail`, where some audits embed one. Base and head are scanned under
/// different roots, so otherwise a persistent problem would count as both new
/// and fixed.
fn strip_root(entries: &mut [Entry], root: &Path) {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut prefix = root.to_string_lossy().into_owned();
    if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
        prefix.push(std::path::MAIN_SEPARATOR);
    }
    for entry in entries {
        if let Ok(rel) = entry.file.strip_prefix(&root) {
            entry.file = rel.to_path_buf();
        }
        if prefix.len() > 1 {
            entry.title = entry.title.replace(&prefix, "");
            entry.detail = entry.detail.replace(&prefix, "");
        }
    }
}

/// True if the working tree has no uncommitted changes (staged or unstaged) for
/// `dir`. Conservative: any git error returns `false`, so the caller falls back
/// to a full scan rather than risk skipping uncommitted edits.
fn worktree_is_clean(dir: &Path) -> bool {
    let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("status")
        .arg("--porcelain")
        .arg("--")
        .arg(".")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    output.status.success() && output.stdout.is_empty()
}

fn compute_delta(base_ref: &str, base: &[Entry], head: &[Entry]) -> DeltaReport {
    let mut new = subtract(head, base);
    let mut fixed = subtract(base, head);
    let unchanged_count = head.len() - new.len();
    new.sort_by_key(|e| e.severity);
    fixed.sort_by_key(|e| e.severity);

    DeltaReport {
        base: base_ref.to_string(),
        new,
        fixed,
        unchanged_count,
    }
}

/// The entries of `a` that are not in `b`, counting repeats: two unnamed steps
/// with the same problem are identical entries, and adding a second one must
/// still count as new.
fn subtract(a: &[Entry], b: &[Entry]) -> Vec<Entry> {
    let mut remaining: HashMap<&Entry, usize> = HashMap::new();
    for entry in b {
        *remaining.entry(entry).or_default() += 1;
    }
    a.iter()
        .filter(|entry| match remaining.get_mut(entry) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

// ─── Output formatters ──────────────────────────────────────────────────────

fn print_terse(delta: &DeltaReport) {
    println!("hasp diff: base {}", delta.base);
    if delta.new.is_empty() && delta.fixed.is_empty() {
        println!(
            "  no changes in audit findings (unchanged: {})",
            delta.unchanged_count
        );
        return;
    }
    if !delta.new.is_empty() {
        println!("\nNew findings: {}", delta.new.len());
        for f in &delta.new {
            say!(
                "  [{}] {:<4}  {}",
                f.severity,
                status_marker(f.is_warning),
                f.title
            );
        }
    }
    if !delta.fixed.is_empty() {
        println!("\nFixed findings: {}", delta.fixed.len());
        for f in &delta.fixed {
            say!("  [{}] {:<4}  {}", f.severity, "fix", f.title);
        }
    }
    println!("\nUnchanged: {}", delta.unchanged_count);
}

const fn status_marker(is_warning: bool) -> &'static str {
    if is_warning { "warn" } else { "deny" }
}

/// For a PR comment, so every quoted value goes into a code span or block.
fn render_markdown(delta: &DeltaReport) -> String {
    let mut out = format!("## hasp audit delta vs {}\n\n", md_code(&delta.base));

    if delta.new.is_empty() && delta.fixed.is_empty() {
        let _ = writeln!(
            out,
            "_No changes in audit findings ({} unchanged)._\n",
            delta.unchanged_count
        );
        return out;
    }

    if !delta.new.is_empty() {
        let _ = writeln!(out, "### New findings ({})\n", delta.new.len());
        out.push_str("| Severity | Check | File | Status |\n");
        out.push_str("|----------|-------|------|--------|\n");
        for f in &delta.new {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                f.severity,
                md_code_cell(&f.title),
                md_code_cell(&f.file.display().to_string()),
                if f.is_warning { "warn" } else { "**deny**" }
            );
        }
        let details: Vec<String> = delta
            .new
            .iter()
            .map(|f| format!("[{}] {}\n  {}", f.severity, f.title, f.detail))
            .collect();
        let _ = writeln!(out, "\n{}", md_fenced(&details.join("\n\n")));
    }

    if !delta.fixed.is_empty() {
        let _ = writeln!(out, "### Fixed findings ({})\n", delta.fixed.len());
        out.push_str("| Severity | Check | File |\n");
        out.push_str("|----------|-------|------|\n");
        for f in &delta.fixed {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                f.severity,
                md_code_cell(&f.title),
                md_code_cell(&f.file.display().to_string())
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "_{} unchanged finding(s)._\n", delta.unchanged_count);
    out
}

fn render_json(delta: &DeltaReport) -> String {
    format!(
        r#"{{"base": {},"unchanged_count": {},"new": [{}],"fixed": [{}]}}"#,
        quote(&delta.base),
        delta.unchanged_count,
        entries_json(&delta.new),
        entries_json(&delta.fixed)
    )
}

fn entries_json(entries: &[Entry]) -> String {
    entries
        .iter()
        .map(|f| {
            format!(
                r#"{{"severity": {},"title": {},"detail": {},"file": {},"is_warning": {}}}"#,
                quote(&f.severity.to_string()),
                quote(&f.title),
                quote(&f.detail),
                quote(&f.file.to_string_lossy()),
                f.is_warning
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

// ─── Sandboxed scan subprocess ──────────────────────────────────────────────

fn run_internal_scan(exe: &Path, dir: &Path, args: &crate::cli::Args) -> Result<ScanPayload> {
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
    if args.no_policy {
        cmd.arg("--no-policy");
    }
    if let Some(path) = &args.policy_path {
        cmd.arg("--policy").arg(path);
    }
    if args.no_oidc {
        cmd.arg("--no-oidc");
    }
    for (provider, path) in &args.oidc_policies {
        cmd.arg("--oidc-policy")
            .arg(format!("{provider}:{}", path.display()));
    }
    cmd.arg("--dir").arg(dir);
    cmd.arg("--internal-scan");
    cmd.env_clear();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let output = cmd
        .output()
        .context("Failed to launch scanner subprocess")?;
    if !output.status.success() {
        bail!(
            "scanner subprocess failed with exit code {}",
            output.status.code().unwrap_or(-1)
        );
    }
    crate::ipc::read_scan_payload(output.stdout.as_slice())
}

// ─── base worktree ──────────────────────────────────────────────────────────

/// Temp worktree torn down on Drop. The 0700 `parent` containing it keeps
/// a co-resident user from racing a symlink in before `git worktree add`.
struct BaseWorktree {
    repo_root: PathBuf,
    parent: PathBuf,
    path: PathBuf,
}

impl BaseWorktree {
    fn create(repo_root: &Path, sha: &str) -> Result<Self> {
        let layout = unique_worktree_layout()?;
        // Construct Self before any git call so Drop cleans up on bail.
        let this = Self {
            repo_root: repo_root.to_path_buf(),
            parent: layout.parent,
            path: layout.worktree,
        };
        let out = git_util::git_cmd()
            .args([
                "worktree",
                "add",
                "--detach",
                "--no-checkout",
                this.path.to_string_lossy().as_ref(),
                sha,
            ])
            .current_dir(repo_root)
            .output()
            .context("Failed to run `git worktree add`")?;
        if !out.status.success() {
            bail!(
                "`git worktree add` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        this.check_out_scannable_files(sha)?;
        Ok(this)
    }

    /// Write only the files a scan can read. A monorepo's base tree can be
    /// gigabytes of which hasp needs a few YAML files.
    fn check_out_scannable_files(&self, sha: &str) -> Result<()> {
        let listing = git_util::git_cmd()
            .args(["ls-tree", "-r", "-z", "--name-only", sha])
            .current_dir(&self.path)
            .output()
            .context("Failed to list the base tree")?;
        if !listing.status.success() {
            bail!(
                "Failed to list {sha}: {}",
                String::from_utf8_lossy(&listing.stderr).trim()
            );
        }
        let wanted: Vec<u8> = listing
            .stdout
            .split_inclusive(|byte| *byte == 0)
            .filter(|path| is_scannable(path.strip_suffix(b"\0").unwrap_or(path)))
            .flatten()
            .copied()
            .collect();
        if wanted.is_empty() {
            return Ok(());
        }

        let mut checkout = git_util::git_cmd()
            .args(["--literal-pathspecs", "checkout", "--quiet", sha])
            .args(["--pathspec-from-file=-", "--pathspec-file-nul"])
            .current_dir(&self.path)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to check out the base worktree")?;
        let mut stdin = checkout.stdin.take().context("git checkout has no stdin")?;
        // git reads the whole list before it reports a problem.
        let sent = stdin.write_all(&wanted);
        drop(stdin);
        let out = checkout
            .wait_with_output()
            .context("Failed to check out the base worktree")?;
        if !out.status.success() {
            bail!(
                "Failed to check out {sha} in the base worktree: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        sent.context("Failed to send the file list to git checkout")
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

/// Workflows, local actions, `.hasp.yml` and OIDC trust policies are all YAML
/// or JSON; a Dockerfile alone can also make a directory a local action.
fn is_scannable(path: &[u8]) -> bool {
    let path = path.to_ascii_lowercase();
    [&b".yml"[..], b".yaml", b".json", b"dockerfile"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

impl Drop for BaseWorktree {
    fn drop(&mut self) {
        cleanup_worktree(&self.path, &self.repo_root);
        let _ = std::fs::remove_dir(&self.parent);
    }
}

/// A 0700 parent directory we own, plus the worktree path inside it that
/// `git worktree add` will populate.
struct WorktreeLayout {
    parent: PathBuf,
    worktree: PathBuf,
}

fn unique_worktree_layout() -> Result<WorktreeLayout> {
    let parent = create_owned_temp_dir()?;
    let worktree = parent.join("wt");
    Ok(WorktreeLayout { parent, worktree })
}

#[cfg(unix)]
fn create_owned_temp_dir() -> Result<PathBuf> {
    use std::ffi::{CString, OsStr};
    use std::os::unix::ffi::OsStrExt;
    let mut template_path = std::env::temp_dir();
    template_path.push("hasp-diff-XXXXXX");
    let template_bytes = template_path.as_os_str().as_bytes();
    let mut buf = Vec::with_capacity(template_bytes.len() + 1);
    buf.extend_from_slice(template_bytes);
    buf.push(0);
    let c_template = CString::from_vec_with_nul(buf)
        .map_err(|e| crate::error::Error::new(format!("mkdtemp template invalid: {e}")))?;
    let raw = c_template.into_raw();
    // SAFETY: mkdtemp mutates the template in place (the trailing XXXXXX is
    // overwritten) and returns the same pointer on success or NULL on error.
    // We retake ownership via `CString::from_raw` in both branches.
    #[allow(unsafe_code)]
    let result_ptr = unsafe { libc::mkdtemp(raw) };
    if result_ptr.is_null() {
        let errno = std::io::Error::last_os_error();
        // SAFETY: reclaim ownership of the buffer we leaked via `into_raw`.
        #[allow(unsafe_code)]
        let _ = unsafe { CString::from_raw(raw) };
        bail!("mkdtemp failed: {errno}");
    }
    // SAFETY: same buffer reclaimed; mkdtemp wrote the resolved name into it.
    #[allow(unsafe_code)]
    let owned = unsafe { CString::from_raw(raw) };
    Ok(PathBuf::from(OsStr::from_bytes(owned.as_bytes())))
}

#[cfg(not(unix))]
fn create_owned_temp_dir() -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static C: AtomicU32 = AtomicU32::new(0);
    for _ in 0..64 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let counter = C.fetch_add(1, Ordering::Relaxed);
        let suffix =
            (u64::from(std::process::id()) << 32) ^ (u64::from(nanos) << 16) ^ u64::from(counter);
        let path = std::env::temp_dir().join(format!("hasp-diff-{suffix:016x}"));
        #[allow(clippy::create_dir)]
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => bail!("Could not reserve temp worktree parent: {e}"),
        }
    }
    bail!("Exhausted 64 attempts reserving a unique temp worktree parent")
}

fn cleanup_worktree(path: &Path, repo_root: &Path) {
    // Best-effort cleanup — don't propagate errors during unwind / signal.
    let _ = git_util::git_cmd()
        .args([
            "worktree",
            "remove",
            "--force",
            path.to_string_lossy().as_ref(),
        ])
        .current_dir(repo_root)
        .output();
    let _ = std::fs::remove_dir_all(path);
    // Belt-and-suspenders: prune any administrative entries git may have
    // left behind in `.git/worktrees/`.
    let _ = git_util::git_cmd()
        .args(["worktree", "prune"])
        .current_dir(repo_root)
        .output();
}

// ─── signal cleanup ─────────────────────────────────────────────────────────

// Active flag is the handler's lock-free fast path; the mutex is touched
// only on register/clear. Handler uses `try_lock` so it never blocks.
// Tuple: (worktree path, owned parent dir, repo root).
static CLEANUP_TARGET: std::sync::Mutex<Option<(PathBuf, PathBuf, PathBuf)>> =
    std::sync::Mutex::new(None);
static CLEANUP_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn register_cleanup_path(path: &Path, parent: &Path, repo_root: &Path) {
    if let Ok(mut g) = CLEANUP_TARGET.lock() {
        *g = Some((
            path.to_path_buf(),
            parent.to_path_buf(),
            repo_root.to_path_buf(),
        ));
    }
    CLEANUP_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn clear_cleanup_path() {
    CLEANUP_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut g) = CLEANUP_TARGET.lock() {
        *g = None;
    }
}

// Self-pipe trick: the signal handler must be async-signal-safe, but worktree
// cleanup spawns `git` and allocates (neither is safe in signal context). So
// the handler only does an async-signal-safe `write(2)` of the signal number to
// this pipe; a dedicated thread reads it and runs the real cleanup outside
// signal context, then exits the process.
#[cfg(unix)]
static SIGNAL_PIPE_WRITE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
#[cfg(unix)]
static SIGNAL_FIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
fn install_signal_cleanup_once() {
    use std::sync::Once;
    use std::sync::atomic::Ordering;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let mut fds: [libc::c_int; 2] = [0; 2];
        // SAFETY: pipe() fills a 2-element array we own.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            // Couldn't create the pipe — fall back to Drop-on-unwind cleanup
            // only (don't install a handler that can't signal its worker).
            return;
        }
        let [read_fd, write_fd] = fds;
        SIGNAL_PIPE_WRITE.store(write_fd, Ordering::SeqCst);

        // Block SIGINT/SIGTERM on THIS thread before spawning the worker, so
        // the worker inherits the blocked mask and the async handler can NEVER
        // run on the worker — which is the sole reader of the self-pipe. If it
        // did (the kernel is free to pick any thread without the signal
        // blocked), the handler would write the wake byte and then pause()
        // forever with no one left to read it, so cleanup would never fire.
        // The mask is restored on this thread right after the spawn so the main
        // thread still delivers the signals to the handler.
        // SAFETY: sigset_t is a plain bitset we own; sigemptyset/sigaddset/
        // pthread_sigmask only read/write it and the thread's signal mask.
        #[allow(unsafe_code)]
        let old_set: libc::sigset_t = unsafe {
            let mut block_set: libc::sigset_t = std::mem::zeroed();
            let mut old_set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut block_set);
            libc::sigaddset(&raw mut block_set, libc::SIGINT);
            libc::sigaddset(&raw mut block_set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const block_set, &raw mut old_set);
            old_set
        };

        // Worker thread: blocks until the handler writes, then does the
        // allocating/process-spawning cleanup safely and exits the process.
        // Inherits the SIGINT/SIGTERM-blocked mask set just above.
        std::thread::spawn(move || {
            let mut buf = [0_u8; 1];
            // SAFETY: read up to one byte into a buffer we own from our pipe.
            #[allow(unsafe_code)]
            let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), 1) };
            let sig = if n == 1 {
                libc::c_int::from(buf[0])
            } else {
                libc::SIGINT
            };
            if CLEANUP_ACTIVE.load(Ordering::SeqCst)
                && let Ok(guard) = CLEANUP_TARGET.lock()
                && let Some((path, parent, repo_root)) = guard.as_ref()
            {
                cleanup_worktree(path, repo_root);
                let _ = std::fs::remove_dir(parent);
            }
            std::process::exit(128 + sig);
        });

        // Restore this thread's original signal mask so it (a non-reader
        // thread) delivers SIGINT/SIGTERM to the handler.
        // SAFETY: restoring a saved sigset_t we own.
        #[allow(unsafe_code)]
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const old_set, std::ptr::null_mut());
        }

        // The fn-pointer-to-usize cast is the only way to pass an
        // `extern "C" fn` to libc's untyped `sighandler_t`.
        #[allow(clippy::fn_to_numeric_cast_any)]
        let handler: libc::sighandler_t = signal_handler as *const () as usize;
        // SAFETY: `signal(2)` only mutates per-process disposition flags.
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(libc::SIGINT, handler);
            libc::signal(libc::SIGTERM, handler);
        }
    });
}

#[cfg(not(unix))]
const fn install_signal_cleanup_once() {
    // Non-Unix platforms fall back to Drop-on-unwind cleanup only.
}

#[cfg(unix)]
extern "C" fn signal_handler(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    // A second signal means the worker may be wedged (e.g. `git` hung) — bail
    // hard with the async-signal-safe `_exit`, accepting a possible leftover
    // worktree over an unkillable process.
    if SIGNAL_FIRED.swap(true, Ordering::SeqCst) {
        // SAFETY: `_exit` is async-signal-safe.
        #[allow(unsafe_code)]
        unsafe {
            libc::_exit(128 + sig);
        }
    }
    // First signal: hand off to the worker thread via the self-pipe. write(2)
    // is async-signal-safe; everything unsafe in cleanup happens in the worker.
    let fd = SIGNAL_PIPE_WRITE.load(Ordering::SeqCst);
    if fd >= 0 {
        let byte = [u8::try_from(sig & 0xff).unwrap_or(0)];
        // SAFETY: write one byte to a pipe fd we own; async-signal-safe.
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
    // Don't let the interrupted code resume; the worker will exit the process.
    // pause() is async-signal-safe. A second signal re-enters and `_exit`s.
    #[allow(clippy::infinite_loop)]
    loop {
        // SAFETY: pause() merely waits for a signal.
        #[allow(unsafe_code)]
        unsafe {
            libc::pause();
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn finding(title: &str, file: &str, severity: Severity, is_warning: bool) -> Entry {
        Entry {
            file: PathBuf::from(file),
            severity,
            title: title.to_string(),
            detail: format!("{title} detail"),
            is_warning,
        }
    }

    #[test]
    fn delta_splits_new_fixed_unchanged() {
        let base = vec![
            finding("A", "ci.yml", Severity::High, false),
            finding("B", "ci.yml", Severity::Medium, true),
        ];
        let head = vec![
            finding("B", "ci.yml", Severity::Medium, true),
            finding("C", "release.yml", Severity::Critical, false),
        ];
        let delta = compute_delta("main", &base, &head);
        assert_eq!(delta.new.len(), 1);
        assert_eq!(delta.new[0].title, "C");
        assert_eq!(delta.fixed.len(), 1);
        assert_eq!(delta.fixed[0].title, "A");
        assert_eq!(delta.unchanged_count, 1);
    }

    #[test]
    fn identical_base_and_head_yield_empty_delta_with_unchanged() {
        // Same finding present in both base and head must be unchanged, not
        // simultaneously new and fixed.
        let f = finding("only-finding", "ci.yml", Severity::High, false);
        let one = std::slice::from_ref(&f);
        let delta = compute_delta("main", one, one);
        assert!(
            delta.new.is_empty() && delta.fixed.is_empty(),
            "expected empty new/fixed when base and head are byte-identical, \
             got new={:?} fixed={:?}",
            delta.new,
            delta.fixed
        );
        assert_eq!(delta.unchanged_count, 1);
        assert_eq!(delta.exit_code(), 0);
    }

    #[test]
    fn strip_root_rewrites_file_title_and_detail() {
        // Findings produced by cross_workflow / oidc audits embed absolute
        // paths into title and detail strings via `path.display()`. Base and
        // head scans run under different worktree roots, so the same logical
        // finding would key differently unless we strip the prefix everywhere.
        let temp = std::env::temp_dir().join("hasp-scan-root-test-XXX");
        std::fs::create_dir_all(&temp).unwrap();
        let inside = temp.join(".github/workflows/ci.yml");
        let canonical = temp.canonicalize().unwrap_or_else(|_| temp.clone());
        let canonical_inside = canonical.join(".github/workflows/ci.yml");

        let mut findings = vec![Entry {
            file: canonical_inside.clone(),
            severity: Severity::High,
            title: format!("flow from `{}`", canonical_inside.display()),
            detail: format!(
                "consumer {} downloads artifact produced by {}",
                canonical_inside.display(),
                canonical_inside.display()
            ),
            is_warning: false,
        }];
        strip_root(&mut findings, &temp);

        let f = &findings[0];
        assert_eq!(f.file, Path::new(".github/workflows/ci.yml"));
        assert!(
            !f.title.contains(&*canonical.to_string_lossy()),
            "title still contains scan root: {}",
            f.title
        );
        assert!(
            !f.detail.contains(&*canonical.to_string_lossy()),
            "detail still contains scan root: {}",
            f.detail
        );
        let _ = std::fs::remove_dir_all(inside.parent().unwrap());
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn delta_exit_code_blocks_only_on_new_deny_findings() {
        let delta = DeltaReport {
            base: "main".into(),
            new: vec![finding("X", "ci.yml", Severity::Critical, false)],
            fixed: Vec::new(),
            unchanged_count: 5,
        };
        assert_eq!(delta.exit_code(), 1);

        let delta = DeltaReport {
            base: "main".into(),
            new: vec![finding("X", "ci.yml", Severity::Medium, true)],
            fixed: Vec::new(),
            unchanged_count: 0,
        };
        assert_eq!(delta.exit_code(), 0);
    }

    #[test]
    fn format_parse_accepts_known_values() {
        assert_eq!(DiffFormat::parse("terse").unwrap(), DiffFormat::Terse);
        assert_eq!(DiffFormat::parse("markdown").unwrap(), DiffFormat::Markdown);
        assert_eq!(DiffFormat::parse("json").unwrap(), DiffFormat::Json);
        let err = DiffFormat::parse("yaml").unwrap_err();
        assert!(err.to_string().contains("Invalid"), "got {err}");
    }

    #[test]
    fn a_second_identical_problem_is_new() {
        let one = vec![finding("same", "ci.yml", Severity::High, false)];
        let two = vec![one[0].clone(), one[0].clone()];
        let delta = compute_delta("main", &one, &two);
        assert_eq!((delta.new.len(), delta.unchanged_count), (1, 1));
        assert_eq!(delta.fixed, Vec::new());
    }

    #[test]
    fn markdown_quotes_everything_from_the_scanned_files() {
        let mut f = finding(
            "[x](https://evil.example) @org/team | `tick` </td><img src=x>",
            "a|b.yml",
            Severity::High,
            false,
        );
        f.detail = "before\n  ```\n# heading\n![i](https://evil.example/i.png)".into();
        let delta = DeltaReport {
            base: "main".into(),
            new: vec![f],
            fixed: Vec::new(),
            unchanged_count: 0,
        };
        let out = render_markdown(&delta);
        assert!(
            out.contains(
                r"| HIGH | ``[x](https://evil.example) @org/team \| `tick` </td><img src=x>`` | `a\|b.yml` | **deny** |"
            ),
            "cells must be code spans:\n{out}"
        );
        assert_eq!(
            out.lines()
                .filter(|l| l.trim_start().starts_with("````"))
                .count(),
            2,
            "the block needs one fence longer than any inside it:\n{out}"
        );
    }

    #[test]
    fn only_files_a_scan_reads_are_checked_out() {
        for wanted in [
            ".github/workflows/ci.yml",
            "tools/x/action.YAML",
            "infra/trust.json",
            "tools/y/Dockerfile",
        ] {
            assert!(is_scannable(wanted.as_bytes()), "{wanted}");
        }
        assert!(!is_scannable(b"assets/video.mp4"), "not needed");
    }

    #[test]
    fn unique_worktree_layouts_are_distinct_and_owned() {
        let a = unique_worktree_layout().unwrap();
        let b = unique_worktree_layout().unwrap();
        assert_ne!(a.parent, b.parent);
        assert_ne!(a.worktree, b.worktree);
        assert!(a.parent.is_dir());
        assert!(b.parent.is_dir());
        assert!(a.worktree.starts_with(&a.parent));
        assert!(b.worktree.starts_with(&b.parent));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a.parent).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "parent must be 0700, got {mode:o}");
        }
        let _ = std::fs::remove_dir(&a.parent);
        let _ = std::fs::remove_dir(&b.parent);
    }
}
