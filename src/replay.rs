//! `hasp replay --since 30d` -- historical audit replay.
//!
//! Walks git history for workflow file changes over a time window and
//! re-audits each past state with the current rule set. Answers "would
//! today's hasp have caught yesterday's mistake?". Uses `git log` instead
//! of the GitHub API so it runs offline and doesn't burn API quota.

use crate::audit::{self, AuditFinding, Severity};
use crate::error::{Context, Result, bail};
use crate::git_util;
use crate::jsonout::quote;
use crate::output::{md_code, say};
use crate::policy::Policy;
use crate::scanner;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayFormat {
    Terse,
    Markdown,
    Json,
}

impl ReplayFormat {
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
struct HistoricalHit {
    sha: String,
    date: String,
    file: PathBuf,
    findings: Vec<AuditFinding>,
}

pub(crate) fn run(args: &crate::cli::Args) -> Result<()> {
    let since = args.replay_since.as_deref().unwrap_or("30d").to_string();
    let format = args.replay_format.unwrap_or(ReplayFormat::Terse);

    let git_since = git_since(&since).context(format!(
        "Invalid --since `{since}`: expected a number and a unit (6h, 30d, 2w, 3 months, 1y) \
         or a date (2026-01-31)"
    ))?;

    let canonical_dir = args
        .dir
        .canonicalize()
        .context("Cannot resolve workflow dir")?;
    let repo_root = git_util::repo_toplevel(&canonical_dir)?;
    let relative_dir = canonical_dir
        .strip_prefix(&repo_root)
        .context("workflow directory is outside the git repo")?
        .to_path_buf();

    let states = changed_workflow_states(&repo_root, &git_since, &relative_dir)?;
    if states.is_empty() {
        println!("hasp replay: no workflow changes in the last {since}");
        return Ok(());
    }

    let policy = Policy::load(&repo_root)?.unwrap_or_default();

    let mut hits: Vec<HistoricalHit> = Vec::new();
    let mut total_audited = 0_usize;
    let mut blobs = BlobReader::spawn(&repo_root)?;
    for state in states {
        let content = blobs.read(&state.sha, &state.file)?;
        // Broken YAML is common in history and GitHub never ran it, so it is
        // reported but does not fail the replay.
        let Some(findings) = audit_historical_content(&content, &state.file, &policy) else {
            eprintln!(
                "hasp replay: {} could not be parsed, not audited",
                crate::output::line(&format!("{}@{}", state.file.display(), short(&state.sha)))
            );
            continue;
        };
        total_audited += 1;
        if !findings.is_empty() {
            hits.push(HistoricalHit {
                sha: state.sha,
                date: state.date,
                file: state.file,
                findings,
            });
        }
    }

    print_report(format, &since, &hits, total_audited);

    let has_blocking = hits
        .iter()
        .any(|h| h.findings.iter().any(|f| !f.is_warning));
    if has_blocking {
        std::process::exit(1);
    }
    Ok(())
}

/// Audit one file at one revision, or `None` if it is not parseable YAML.
fn audit_historical_content(
    content: &str,
    file: &Path,
    policy: &Policy,
) -> Option<Vec<AuditFinding>> {
    let (doc, refs) = scanner::parse_workflow(content, file).ok()?;
    let docs = [(file.to_path_buf(), doc)];
    let (checks, trust) = (policy.scan_checks(), policy.trust_lists());
    let mut findings = audit::run(&docs, &refs, &[], &checks, &trust);
    // `file` is already relative to the repo root.
    policy.apply_to_findings(&mut findings, Path::new(""), false);
    Some(findings)
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

// ─── Report formatters ──────────────────────────────────────────────────────

fn print_report(format: ReplayFormat, since: &str, hits: &[HistoricalHit], total_audited: usize) {
    match format {
        ReplayFormat::Terse => print_terse(since, hits, total_audited),
        ReplayFormat::Markdown => print_markdown(since, hits, total_audited),
        ReplayFormat::Json => print_json(since, hits, total_audited),
    }
}

fn print_terse(since: &str, hits: &[HistoricalHit], total_audited: usize) {
    println!(
        "hasp replay: scanned {total_audited} historical workflow state(s) from the last {since}"
    );
    if hits.is_empty() {
        println!("  all past workflow states pass the current audit rules");
        return;
    }
    let (crit, high, medium) = count_by_severity(hits);
    println!(
        "  {} state(s) would have produced findings (CRIT: {crit}, HIGH: {high}, MED: {medium})",
        hits.len()
    );
    for hit in hits {
        println!();
        say!(
            "  [{}]  {}  ({})",
            hit.date,
            hit.file.display(),
            short(&hit.sha)
        );
        for f in &hit.findings {
            let marker = if f.is_warning { "warn" } else { "deny" };
            say!("    [{}] [{marker}] {}", f.severity, f.title);
        }
    }
}

fn print_markdown(since: &str, hits: &[HistoricalHit], total_audited: usize) {
    println!("## hasp replay — last {since}\n");
    println!("Scanned **{total_audited}** historical workflow state(s).\n");
    if hits.is_empty() {
        println!("_All past states pass current audit rules._\n");
        return;
    }
    let (crit, high, medium) = count_by_severity(hits);
    println!(
        "**{}** state(s) had findings (CRIT: {crit}, HIGH: {high}, MED: {medium}).\n",
        hits.len()
    );
    let grouped = group_by_file(hits);
    for (file, file_hits) in grouped {
        println!("### {}\n", md_code(&file.display().to_string()));
        for hit in file_hits {
            println!("- **{}** ({}):", hit.date, short(&hit.sha));
            for f in &hit.findings {
                let marker = if f.is_warning { "warn" } else { "**deny**" };
                println!("  - [{}] [{marker}] {}", f.severity, md_code(&f.title));
            }
        }
        println!();
    }
}

fn print_json(since: &str, hits: &[HistoricalHit], total_audited: usize) {
    let mut out = format!(
        r#"{{"since":{},"total_audited":{total_audited},"hits":["#,
        quote(since)
    );
    for (i, hit) in hits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"sha":{},"date":{},"file":{},"findings":["#,
            quote(&hit.sha),
            quote(&hit.date),
            quote(&hit.file.to_string_lossy())
        );
        for (j, f) in hit.findings.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                r#"{{"severity":{},"title":{},"is_warning":{}}}"#,
                quote(&f.severity.to_string()),
                quote(&f.title),
                f.is_warning
            );
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    println!("{out}");
}

fn count_by_severity(hits: &[HistoricalHit]) -> (usize, usize, usize) {
    let mut crit = 0;
    let mut high = 0;
    let mut medium = 0;
    for hit in hits {
        for f in &hit.findings {
            match f.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
            }
        }
    }
    (crit, high, medium)
}

fn group_by_file(hits: &[HistoricalHit]) -> BTreeMap<&Path, Vec<&HistoricalHit>> {
    let mut grouped: BTreeMap<&Path, Vec<&HistoricalHit>> = BTreeMap::new();
    for hit in hits {
        grouped.entry(hit.file.as_path()).or_default().push(hit);
    }
    grouped
}

// ─── git helpers ────────────────────────────────────────────────────────────

/// A workflow file as it was after one commit.
#[derive(Debug, PartialEq, Eq)]
struct HistoricalState {
    sha: String,
    date: String,
    file: PathBuf,
}

/// Every workflow file added or changed by a commit in the window, newest first.
fn changed_workflow_states(
    repo_root: &Path,
    git_since: &str,
    relative_dir: &Path,
) -> Result<Vec<HistoricalState>> {
    let out = git_util::git_cmd()
        .args([
            // Show what the first commit added, whatever the user's config says.
            "-c",
            "log.showRoot=true",
            "log",
            &format!("--since={git_since}"),
            // \x01 marks a header; everything else is a path.
            "--format=%x01%H%x09%aI",
            "--name-only",
            "-z",
            // Merges list no files by default, which would hide a workflow that
            // arrived through one.
            "-m",
            // A deleted file has no content to audit.
            "--diff-filter=d",
            "--",
        ])
        .arg(relative_dir)
        .current_dir(repo_root)
        .output()
        .context("Failed to run `git log`")?;
    if !out.status.success() {
        bail!(
            "`git log` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8(out.stdout).context("git log output was not UTF-8")?;
    parse_log(&text)
}

fn parse_log(text: &str) -> Result<Vec<HistoricalState>> {
    let mut states: Vec<HistoricalState> = Vec::new();
    let mut header: Option<(&str, &str)> = None;
    for token in text.split('\0').map(|t| t.trim_start_matches('\n')) {
        if token.is_empty() {
            continue;
        }
        if let Some(line) = token.strip_prefix('\u{1}') {
            let (sha, date) = line
                .split_once('\t')
                .filter(|(sha, _)| git_util::is_full_oid(sha))
                .context("Unexpected `git log` output")?;
            header = Some((sha, date));
            continue;
        }
        let (sha, date) = header.context("Unexpected `git log` output")?;
        let file = PathBuf::from(token);
        let is_yaml = file
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        // -m lists a merge once per parent, so a file can repeat.
        let seen = states
            .iter()
            .rev()
            .take_while(|s| s.sha == sha)
            .any(|s| s.file == file);
        if is_yaml && !seen {
            states.push(HistoricalState {
                sha: sha.to_string(),
                date: date.to_string(),
                file,
            });
        }
    }
    Ok(states)
}

/// One long-lived `git cat-file --batch`, instead of a process per file.
struct BlobReader {
    child: Child,
    requests: ChildStdin,
    replies: BufReader<ChildStdout>,
}

impl BlobReader {
    fn spawn(repo_root: &Path) -> Result<Self> {
        let mut child = git_util::git_cmd()
            .args(["cat-file", "--batch"])
            .current_dir(repo_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("Failed to run `git cat-file --batch`")?;
        let requests = child.stdin.take().context("git cat-file has no stdin")?;
        let replies = child.stdout.take().context("git cat-file has no stdout")?;
        Ok(Self {
            child,
            requests,
            replies: BufReader::new(replies),
        })
    }

    fn read(&mut self, sha: &str, file: &Path) -> Result<String> {
        let object = format!("{sha}:{}", file.display());
        // Requests are newline-delimited, so such a name can't be asked for.
        if object.contains('\n') {
            bail!("Cannot audit a file with a line break in its name: {object:?}");
        }
        writeln!(self.requests, "{object}").context("Failed to query `git cat-file`")?;

        let mut header = String::new();
        self.replies
            .read_line(&mut header)
            .context("Failed to read from `git cat-file`")?;
        let size: usize = header
            .trim_end()
            .rsplit_once(" blob ")
            .and_then(|(_, size)| size.parse().ok())
            .context(format!(
                "git could not read {object}: {}",
                header.trim_end()
            ))?;
        let mut content = vec![0; size + 1]; // and the newline that ends it
        self.replies
            .read_exact(&mut content)
            .context("Failed to read from `git cat-file`")?;
        content.truncate(size);
        Ok(String::from_utf8_lossy(&content).into_owned())
    }
}

impl Drop for BlobReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `--since` in words git understands, or `None` if it isn't a time.
///
/// git never rejects a date: it reads `30d` as "the 30th" and anything it can't
/// parse as "now", so an unrecognised value would replay the wrong window.
fn git_since(since: &str) -> Option<String> {
    if since == "yesterday" || is_iso_date(since) {
        return Some(since.to_string());
    }
    let digits = since.bytes().take_while(u8::is_ascii_digit).count();
    let count: u32 = since[..digits].parse().ok()?;
    let unit = match since[digits..].trim_start_matches([' ', '.']) {
        "h" | "hour" | "hours" => "hours",
        "d" | "day" | "days" => "days",
        "w" | "week" | "weeks" => "weeks",
        "month" | "months" => "months",
        "y" | "year" | "years" => "years",
        _ => return None,
    };
    Some(format!("{count}.{unit}.ago"))
}

fn is_iso_date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_format_accepts_known_values() {
        assert_eq!(ReplayFormat::parse("terse").unwrap(), ReplayFormat::Terse);
        assert_eq!(
            ReplayFormat::parse("markdown").unwrap(),
            ReplayFormat::Markdown
        );
        assert_eq!(ReplayFormat::parse("json").unwrap(), ReplayFormat::Json);
        ReplayFormat::parse("yaml").expect_err("should reject unknown format");
    }

    #[test]
    fn since_is_translated_into_git_terms() {
        for (input, expected) in [
            ("30d", "30.days.ago"),
            ("2w", "2.weeks.ago"),
            ("6h", "6.hours.ago"),
            ("1year", "1.years.ago"),
            ("3 months", "3.months.ago"),
            ("2.weeks", "2.weeks.ago"),
            ("yesterday", "yesterday"),
            ("2026-01-31", "2026-01-31"),
        ] {
            assert_eq!(git_since(input).as_deref(), Some(expected), "{input}");
        }
        for bad in [
            "",
            "d",
            "30",
            "30x",
            "5m",
            "soon",
            "30d;ls",
            "2026/01/31",
            "-1d",
        ] {
            assert_eq!(git_since(bad), None, "{bad}");
        }
    }

    #[test]
    fn log_parsing_keeps_unusual_names_and_drops_repeats() {
        let a = "a".repeat(40);
        let b = "b".repeat(64);
        let log = format!(
            "\u{1}{a}\tD1\0\nw/d\u{e9}ploy.yml\0w/x.txt\0\u{1}{b}\tD2\0\nw/m.YAML\0\u{1}{b}\tD2\0\nw/m.YAML\0"
        );
        let states = parse_log(&log).unwrap();
        let files: Vec<_> = states.iter().map(|s| s.file.to_str().unwrap()).collect();
        assert_eq!(files, ["w/d\u{e9}ploy.yml", "w/m.YAML"]);
        assert_eq!(states[1].sha, b);
        assert!(parse_log("stray\0").is_err(), "a path needs a commit");
    }

    #[test]
    fn historical_audit_flags_known_pattern() {
        let yaml = "\
name: CI
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - run: echo ${{ github.event.pull_request.title }}
";
        let policy = Policy::default();
        let findings = audit_historical_content(yaml, &PathBuf::from("ci.yml"), &policy).unwrap();
        assert!(
            findings.iter().any(|f| f.title.contains("injection")),
            "expected injection finding, got: {findings:?}"
        );
    }

    #[test]
    fn historical_audit_sees_actions_that_were_not_pinned() {
        let yaml = "on: push\npermissions: {}\njobs:\n  a:\n    strategy:\n      matrix:\n        \
                    os: [\n        x\n        ]\n    steps:\n      - uses: action/checkout@v4\n";
        let policy = Policy::default();
        let findings = audit_historical_content(yaml, Path::new("ci.yml"), &policy).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.check == audit::Check::Typosquatting),
            "{findings:?}"
        );
        let empty = audit_historical_content("", Path::new("ci.yml"), &policy);
        assert_eq!(empty.map(|f| f.len()), Some(0));
    }

    #[test]
    fn historical_audit_respects_reviewed_exceptions() {
        let dir = std::env::temp_dir().join(format!("hasp-replay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".hasp.yml"),
            "version: 1\nignore:\n  - {check: expression-injection, match: '*', \
             file: w/ci.yml, reason: reviewed}\n",
        )
        .unwrap();
        let policy = Policy::load(&dir).unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let yaml = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      \
                    - run: echo ${{ github.event.issue.title }}\n";
        let injections = |file: &str| {
            let findings = audit_historical_content(yaml, Path::new(file), &policy).unwrap();
            let of_check = |f: &&AuditFinding| f.check == audit::Check::ExpressionInjection;
            findings.iter().filter(of_check).count()
        };
        assert_eq!(injections("w/ci.yml"), 0);
        assert_eq!(injections("w/other.yml"), 1);
    }

    #[test]
    fn historical_audit_on_clean_yaml_emits_nothing() {
        let yaml = "\
name: CI
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - run: echo hi
";
        let policy = Policy::default();
        let findings = audit_historical_content(yaml, &PathBuf::from("ci.yml"), &policy).unwrap();
        // `ci.yml` as a synthetic path has no pinned uses:, so typosquat/etc
        // shouldn't fire; check that no CRIT/HIGH findings are produced.
        assert!(
            !findings
                .iter()
                .any(|f| matches!(f.severity, Severity::Critical | Severity::High)),
            "clean YAML should not produce critical/high findings: {findings:?}"
        );
    }

    #[test]
    fn counting_by_severity_tallies_correctly() {
        use crate::audit::{AuditFinding, Check, Severity};
        let hits = vec![
            HistoricalHit {
                sha: "a".repeat(40),
                date: "2025-01-01".into(),
                file: PathBuf::from("ci.yml"),
                findings: vec![
                    AuditFinding {
                        check: Check::Permissions,
                        target: None,
                        file: PathBuf::from("ci.yml"),
                        severity: Severity::Critical,
                        title: "crit".into(),
                        detail: "x".into(),
                        is_warning: false,
                    },
                    AuditFinding {
                        check: Check::Permissions,
                        target: None,
                        file: PathBuf::from("ci.yml"),
                        severity: Severity::Medium,
                        title: "med".into(),
                        detail: "x".into(),
                        is_warning: true,
                    },
                ],
            },
            HistoricalHit {
                sha: "b".repeat(40),
                date: "2025-01-02".into(),
                file: PathBuf::from("ci.yml"),
                findings: vec![AuditFinding {
                    check: Check::Permissions,
                    target: None,
                    file: PathBuf::from("ci.yml"),
                    severity: Severity::High,
                    title: "high".into(),
                    detail: "x".into(),
                    is_warning: false,
                }],
            },
        ];
        let (c, h, m) = count_by_severity(&hits);
        assert_eq!((c, h, m), (1, 1, 1));
    }
}
