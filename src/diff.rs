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
use std::collections::HashMap;
use std::fmt::Write as _;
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

#[derive(Debug)]
struct DeltaReport {
    base: String,
    new: Vec<AuditFinding>,
    fixed: Vec<AuditFinding>,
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
    let mut head_findings = run_internal_scan(&exe, &canonical_dir, args)?.audit_findings;
    strip_scan_root(&mut head_findings, &canonical_dir);

    // Base scan in a second sandboxed subprocess against the temp worktree.
    install_signal_cleanup_once();
    let worktree = BaseWorktree::create(&repo_root, &base_sha)?;
    register_cleanup_path(worktree.path(), &worktree.parent, &repo_root);
    let base_dir = worktree.path().join(&relative_dir);
    let base_findings = if base_dir.is_dir() {
        let mut findings = run_internal_scan(&exe, &base_dir, args)?.audit_findings;
        strip_scan_root(&mut findings, &base_dir);
        findings
    } else {
        // Base didn't have the workflow dir at all. All head findings are new.
        Vec::new()
    };

    let delta = compute_delta(&base, &base_findings, &head_findings);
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
        DiffFormat::Markdown => print_markdown(delta),
        DiffFormat::Json => print_json(delta),
    }
}

/// Strip the (canonicalized) scan-root prefix from every place a path can
/// hide in a finding — `file`, plus the user-facing `title` / `detail` strings
/// because some audits (`cross_workflow`, `oidc`) embed `path.display()`
/// directly. Without this rewrite, base and head scans running under different
/// worktree paths produce non-matching `FindingKey` for the same logical issue,
/// and every persistent finding shows up as both `new` and `fixed`.
fn strip_scan_root(findings: &mut [AuditFinding], scan_root: &Path) {
    let canonical_root = scan_root
        .canonicalize()
        .unwrap_or_else(|_| scan_root.to_path_buf());
    let mut prefix = canonical_root.to_string_lossy().into_owned();
    if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
        prefix.push(std::path::MAIN_SEPARATOR);
    }
    let strip_text = prefix.len() > 1;
    for f in findings {
        if let Ok(rel) = f.file.strip_prefix(&canonical_root) {
            f.file = rel.to_path_buf();
        }
        if strip_text {
            if f.title.contains(&prefix) {
                f.title = f.title.replace(&prefix, "");
            }
            if f.detail.contains(&prefix) {
                f.detail = f.detail.replace(&prefix, "");
            }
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

fn compute_delta(
    base_ref: &str,
    base_findings: &[AuditFinding],
    head_findings: &[AuditFinding],
) -> DeltaReport {
    // Multiset diff: identical findings can legitimately recur (e.g. two
    // unnamed steps with the same injectable expression produce byte-identical
    // findings). Set semantics would fold a newly-added duplicate into
    // "unchanged" and never flag it — a fail-open in PR-gating. Count instead.
    let mut base_remaining: HashMap<FindingKey<'_>, usize> = HashMap::new();
    for f in base_findings {
        *base_remaining.entry(FindingKey::from(f)).or_default() += 1;
    }

    let mut new = Vec::new();
    let mut unchanged_count = 0_usize;
    for f in head_findings {
        match base_remaining.get_mut(&FindingKey::from(f)) {
            Some(remaining) if *remaining > 0 => {
                *remaining -= 1;
                unchanged_count += 1;
            }
            _ => new.push(f.clone()),
        }
    }

    let mut head_remaining: HashMap<FindingKey<'_>, usize> = HashMap::new();
    for f in head_findings {
        *head_remaining.entry(FindingKey::from(f)).or_default() += 1;
    }

    let mut fixed = Vec::new();
    for f in base_findings {
        match head_remaining.get_mut(&FindingKey::from(f)) {
            Some(remaining) if *remaining > 0 => *remaining -= 1,
            _ => fixed.push(f.clone()),
        }
    }

    new.sort_by_key(|f| f.severity);
    fixed.sort_by_key(|f| f.severity);

    DeltaReport {
        base: base_ref.to_string(),
        new,
        fixed,
        unchanged_count,
    }
}

#[derive(Debug, Hash, PartialEq, Eq)]
struct FindingKey<'a> {
    file: &'a Path,
    severity: Severity,
    title: &'a str,
    detail: &'a str,
    is_warning: bool,
}

impl<'a> From<&'a AuditFinding> for FindingKey<'a> {
    fn from(f: &'a AuditFinding) -> Self {
        Self {
            file: &f.file,
            severity: f.severity,
            title: &f.title,
            detail: &f.detail,
            is_warning: f.is_warning,
        }
    }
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
            println!(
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
            println!("  [{}] {:<4}  {}", f.severity, "fix", f.title);
        }
    }
    println!("\nUnchanged: {}", delta.unchanged_count);
}

const fn status_marker(is_warning: bool) -> &'static str {
    if is_warning { "warn" } else { "deny" }
}

fn print_markdown(delta: &DeltaReport) {
    // Buffer the whole report and emit in one write so partial reports
    // can't end up interleaved with anything else on stdout.
    let mut out = String::new();
    let _ = writeln!(out, "## hasp audit delta vs `{}`\n", md_inline(&delta.base));

    if delta.new.is_empty() && delta.fixed.is_empty() {
        let _ = writeln!(
            out,
            "_No changes in audit findings ({} unchanged)._\n",
            delta.unchanged_count
        );
        print!("{out}");
        return;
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
                md_inline(&f.title),
                md_code_cell(&f.file.display().to_string()),
                if f.is_warning { "warn" } else { "**deny**" }
            );
        }
        out.push('\n');
        // Code-fence the detail block instead of raw HTML <details> so
        // attacker-controlled YAML strings can't break out of the wrapper.
        out.push_str("```text\n");
        for f in &delta.new {
            let _ = writeln!(out, "[{}] {}", f.severity, f.title);
            let detail = sanitize_for_codeblock(&f.detail);
            let _ = writeln!(out, "  {detail}");
            out.push('\n');
        }
        out.push_str("```\n\n");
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
                md_inline(&f.title),
                md_code_cell(&f.file.display().to_string())
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "_{} unchanged finding(s)._\n", delta.unchanged_count);
    print!("{out}");
}

/// Escape a string for use inside a markdown table cell (i.e. inline text).
/// Newlines collapse to spaces (tables can't span rows); table separators
/// and the characters that drive markdown/HTML interpretation are
/// backslash-escaped.
fn md_inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            '|' => out.push_str(r"\|"),
            '`' => out.push_str(r"\`"),
            '<' => out.push_str(r"\<"),
            '>' => out.push_str(r"\>"),
            '\\' => out.push_str(r"\\"),
            c => out.push(c),
        }
    }
    out
}

/// Render a file path inside a backtick-wrapped markdown cell. Any embedded
/// backticks are doubled in line with `CommonMark`'s code-span rules so the
/// wrapping backticks can't be terminated by user content.
fn md_code_cell(path: &str) -> String {
    let mut sanitized = String::with_capacity(path.len());
    for c in path.chars() {
        match c {
            '\n' | '\r' => sanitized.push(' '),
            '|' => sanitized.push('_'),
            c => sanitized.push(c),
        }
    }
    if sanitized.contains('`') {
        format!("``{}``", sanitized.replace('`', "` `"))
    } else {
        format!("`{sanitized}`")
    }
}

/// Make `s` safe to drop into a ```text``` fenced block: replace any line
/// that consists of backticks (which could close the fence) with an
/// indented version, and strip carriage returns.
fn sanitize_for_codeblock(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for line in s.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("```") {
            out.push(' ');
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    // Trim trailing newline we always appended above.
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn print_json(delta: &DeltaReport) {
    // Minimal JSON emitter; hasp intentionally has no serde_json dep.
    let mut out = String::from("{");
    let _ = write!(out, r#""base": {},"#, json_string(&delta.base));
    let _ = write!(out, r#""unchanged_count": {},"#, delta.unchanged_count);
    out.push_str(r#""new": "#);
    emit_findings_json(&mut out, &delta.new);
    out.push(',');
    out.push_str(r#""fixed": "#);
    emit_findings_json(&mut out, &delta.fixed);
    out.push('}');
    println!("{out}");
}

fn emit_findings_json(out: &mut String, findings: &[AuditFinding]) {
    out.push('[');
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        let _ = write!(
            out,
            r#""severity": {},"#,
            json_string(&f.severity.to_string())
        );
        let _ = write!(out, r#""title": {},"#, json_string(&f.title));
        let _ = write!(out, r#""detail": {},"#, json_string(&f.detail));
        let _ = write!(
            out,
            r#""file": {},"#,
            json_string(&f.file.to_string_lossy())
        );
        let _ = write!(out, r#""is_warning": {}"#, f.is_warning);
        out.push('}');
    }
    out.push(']');
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ─── Sandboxed scan subprocess ──────────────────────────────────────────────

fn run_internal_scan(
    exe: &Path,
    dir: &Path,
    args: &crate::cli::Args,
) -> Result<crate::ipc::ScanPayload> {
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
        let checkout = git_util::git_cmd()
            .args(["checkout", sha])
            .current_dir(&this.path)
            .output()
            .context("Failed to checkout base worktree")?;
        if !checkout.status.success() {
            bail!(
                "Failed to checkout {sha} in base worktree: {}",
                String::from_utf8_lossy(&checkout.stderr).trim()
            );
        }
        Ok(this)
    }

    fn path(&self) -> &Path {
        &self.path
    }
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

    fn finding(title: &str, file: &str, severity: Severity, is_warning: bool) -> AuditFinding {
        AuditFinding {
            check: crate::audit::Check::Permissions,
            target: None,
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
    fn strip_scan_root_rewrites_file_title_and_detail() {
        // Findings produced by cross_workflow / oidc audits embed absolute
        // paths into title and detail strings via `path.display()`. Base and
        // head scans run under different worktree roots, so the same logical
        // finding would key differently unless we strip the prefix everywhere.
        let temp = std::env::temp_dir().join("hasp-scan-root-test-XXX");
        std::fs::create_dir_all(&temp).unwrap();
        let inside = temp.join(".github/workflows/ci.yml");
        let canonical = temp.canonicalize().unwrap_or_else(|_| temp.clone());
        let canonical_inside = canonical.join(".github/workflows/ci.yml");

        let mut findings = vec![AuditFinding {
            check: crate::audit::Check::Permissions,
            target: None,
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
        strip_scan_root(&mut findings, &temp);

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
    fn json_escapes_control_characters() {
        let s = json_string("hello\n\"world\"");
        assert_eq!(s, r#""hello\n\"world\"""#);
    }

    #[test]
    fn markdown_does_not_expose_attacker_html_tags() {
        // A finding title/detail crafted to break out of a raw `<details>`
        // wrapper must not appear as literal HTML in the rendered output.
        let mut f = finding(
            "step name with </details><img src=x onerror=alert(1)>",
            "ci.yml",
            Severity::High,
            false,
        );
        f.detail = "evil </details> body\n```\nfence-out\n```".into();
        let delta = DeltaReport {
            base: "main".into(),
            new: vec![f],
            fixed: Vec::new(),
            unchanged_count: 0,
        };

        let mut buf = String::new();
        let _ = writeln!(buf, "## hasp audit delta vs `{}`\n", md_inline(&delta.base));
        let _ = writeln!(buf, "### New findings ({})\n", delta.new.len());
        buf.push_str("| Severity | Check | File | Status |\n");
        buf.push_str("|----------|-------|------|--------|\n");
        for ff in &delta.new {
            let _ = writeln!(
                buf,
                "| {} | {} | {} | {} |",
                ff.severity,
                md_inline(&ff.title),
                md_code_cell(&ff.file.display().to_string()),
                if ff.is_warning { "warn" } else { "**deny**" }
            );
        }
        buf.push_str("\n```text\n");
        for ff in &delta.new {
            let _ = writeln!(buf, "[{}] {}", ff.severity, ff.title);
            let detail = sanitize_for_codeblock(&ff.detail);
            let _ = writeln!(buf, "  {detail}");
        }
        buf.push_str("```\n");

        // The title in the table cell must have its `<` / `>` backslash-
        // escaped so GFM doesn't parse it as raw HTML.
        let table_line = buf
            .lines()
            .find(|l| l.starts_with("| HIGH |"))
            .expect("table row not found");
        // Any `<` or `>` in the cell must be preceded by a backslash.
        for (idx, ch) in table_line.char_indices() {
            if ch == '<' || ch == '>' {
                let prev = idx
                    .checked_sub(1)
                    .and_then(|i| table_line.as_bytes().get(i).copied());
                assert_eq!(
                    prev,
                    Some(b'\\'),
                    "unescaped {ch} at byte {idx} in table cell: {table_line}"
                );
            }
        }
        assert!(
            table_line.contains(r"\</details\>") && table_line.contains(r"\<img"),
            "expected backslash-escaped tags in table cell: {table_line}"
        );

        // The detail block must be wrapped in exactly one code fence pair
        // so that ANY raw HTML inside it renders as literal text, not HTML.
        let fence_count = buf.matches("\n```").count();
        assert_eq!(
            fence_count, 2,
            "expected exactly one open and one close code fence, got {fence_count} in:\n{buf}"
        );

        // The body of the fenced block must not contain a literal "```"
        // line that would terminate the fence early (sanitize_for_codeblock
        // is supposed to neutralize those).
        let mut in_fence = false;
        for line in buf.lines() {
            if line == "```text" {
                in_fence = true;
                continue;
            }
            if in_fence && line == "```" {
                in_fence = false;
                continue;
            }
            assert!(
                !in_fence || !line.starts_with("```"),
                "fence-closing line ``` leaked into the body: {line}"
            );
        }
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
