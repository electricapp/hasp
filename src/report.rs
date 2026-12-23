use crate::audit::AuditFinding;
use crate::github::{
    COMPARE_FILE_LIMIT, CompareResult, CompareStatus, VerificationResult, VerificationStatus,
};
use crate::output::say;
use crate::policy::{self, Policy};
use crate::scanner::{ActionRefChange, ContainerRef, ContainerRefKind, SkippedRef, SkippedRefKind};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) fn print_skipped_refs(skipped: &[SkippedRef]) -> bool {
    if skipped.is_empty() {
        return false;
    }

    let mut by_file: BTreeMap<&Path, Vec<&SkippedRef>> = BTreeMap::new();
    for s in skipped {
        by_file.entry(s.file.as_path()).or_default().push(s);
    }

    println!();
    say!("{}", "=".repeat(72));
    say!("Unauditable references: {} finding(s)", skipped.len());
    println!();

    for (file, refs) in &by_file {
        say!("{}", file.display());
        for r in refs {
            let kind = match r.kind {
                SkippedRefKind::RemoteReusableWorkflow => "remote reusable workflow",
                SkippedRefKind::UnresolvedLocalPath | SkippedRefKind::UnsupportedLocalRef => {
                    "local ref"
                }
                SkippedRefKind::UnrecognizedUses => "unrecognized uses",
                SkippedRefKind::UnscannedFile => "unscanned file",
            };
            say!("  FAIL  {kind} `{}`  ({})", r.uses_str, r.detail);
        }
    }

    true
}

pub(crate) fn print_container_refs(refs: &[ContainerRef], strict: bool) -> bool {
    if refs.is_empty() {
        return false;
    }

    let mut by_file: BTreeMap<&Path, Vec<&ContainerRef>> = BTreeMap::new();
    for r in refs {
        by_file.entry(r.file.as_path()).or_default().push(r);
    }

    let mut n_pass = 0_usize;
    let mut n_warn = 0_usize;
    let mut n_fail = 0_usize;

    for (file, file_refs) in &by_file {
        println!();
        say!("{}", file.display());

        for r in file_refs {
            let (tag, detail, is_failure) = format_container_ref(r, strict);
            say!("  {:<4}  {}  ({})", tag, r.image, detail);

            if r.is_pinned() {
                n_pass += 1;
            } else if is_failure {
                n_fail += 1;
            } else {
                n_warn += 1;
            }
        }
    }

    println!();
    say!("{}", "=".repeat(72));
    say!("Container check: {n_pass} passed, {n_warn} warned, {n_fail} failed");

    n_fail > 0
}

pub(crate) fn print_results(results: &[VerificationResult], strict: bool, policy: &Policy) -> bool {
    if results.is_empty() {
        return false;
    }

    let mut by_file: BTreeMap<&Path, Vec<&VerificationResult>> = BTreeMap::new();
    for r in results {
        by_file
            .entry(r.action_ref.file.as_path())
            .or_default()
            .push(r);
    }

    let mut n_pass = 0_usize;
    let mut n_warn = 0_usize;
    let mut n_fail = 0_usize;
    let mut n_skip = 0_usize;
    let mut suggestions: Vec<String> = Vec::new();

    for (file, file_results) in &by_file {
        println!();
        say!("{}", file.display());

        for r in file_results {
            // Resolve per-action pin policy
            let resolved = policy.resolve_for_action(
                &r.action_ref.owner,
                &r.action_ref.repo,
                r.action_ref.path.as_deref(),
            );
            let (tag, detail, is_failure) = format_result(r, strict, resolved.pin);
            let target = r.action_ref.target();

            // PinPolicy::Off means skip the mutable ref entirely
            if matches!(&r.status, VerificationStatus::MutableRef { .. })
                && matches!(resolved.pin, policy::PinPolicy::Off)
                && !strict
            {
                n_skip += 1;
                continue;
            }

            say!(
                "  {:<4}  {}@{}  ({})",
                tag,
                target,
                r.action_ref.short_ref(),
                detail
            );

            match &r.status {
                VerificationStatus::Verified => n_pass += 1,
                VerificationStatus::Skipped => n_skip += 1,
                VerificationStatus::NotFound
                | VerificationStatus::CommentMismatch { .. }
                | VerificationStatus::Unchecked { .. } => {
                    n_fail += 1;
                }
                VerificationStatus::MutableRef { resolved } => {
                    if is_failure {
                        n_fail += 1;
                    } else {
                        n_warn += 1;
                    }
                    if let Some(sha) = resolved {
                        suggestions.push(format!(
                            "  {target}@{ref_str}  ->  {target}@{sha}",
                            target = r.action_ref.target(),
                            ref_str = r.action_ref.ref_str,
                        ));
                    }
                }
            }
        }
    }

    println!();
    say!("{}", "=".repeat(72));
    say!("Pin check: {n_pass} passed, {n_warn} warned, {n_fail} failed, {n_skip} skipped");

    if !suggestions.is_empty() {
        println!();
        say!("Suggested pins:");
        suggestions.sort();
        suggestions.dedup();
        for s in &suggestions {
            say!("{s}");
        }
    }

    n_fail > 0
}

pub(crate) fn print_audit_findings(findings: &[AuditFinding], suppressed_count: usize) -> bool {
    if findings.is_empty() && suppressed_count == 0 {
        println!();
        say!("Paranoid audit: 0 findings");
        return false;
    }

    println!();
    say!("{}", "=".repeat(72));
    say!("Paranoid audit: {} finding(s)", findings.len());
    println!();

    let mut n_deny = 0_usize;
    let mut n_warn = 0_usize;

    for f in findings {
        let tag = if f.is_warning { "WARN" } else { "DENY" };
        if f.is_warning {
            n_warn += 1;
        } else {
            n_deny += 1;
        }
        say!("  [{:<4}]  [{:<4}]  {}", f.severity, tag, f.title);
        say!("                 File: {}", f.file.display());
        for line in textwrap(&f.detail, 57) {
            say!("                 {line}");
        }
        println!();
    }

    if suppressed_count > 0 {
        say!("  ({suppressed_count} finding(s) suppressed by policy)");
        println!();
    }

    say!("Audit totals: {n_deny} denied, {n_warn} warned, {suppressed_count} suppressed");
    // Only denied findings (non-warning) cause exit code 1
    n_deny > 0
}

fn format_result(
    r: &VerificationResult,
    strict: bool,
    pin_policy: policy::PinPolicy,
) -> (&'static str, String, bool) {
    match &r.status {
        VerificationStatus::Verified => ("PASS", "commit verified".into(), false),
        VerificationStatus::NotFound => (
            "FAIL",
            "SHA not found — phantom or typo'd commit".into(),
            true,
        ),
        VerificationStatus::CommentMismatch {
            comment_version,
            tag_resolves_to,
            pinned_version,
        } => {
            let pinned = &r.action_ref.ref_str;
            let short_pin = &pinned[..pinned.len().min(12)];
            let pin_label = pinned_version
                .as_ref()
                .map_or_else(|| short_pin.to_string(), |v| format!("{short_pin} ({v})"));
            let detail = tag_resolves_to.as_ref().map_or_else(
                || format!("comment says {comment_version} but that tag does not exist; pinned to {pin_label}"),
                |sha| format!(
                    "comment says {comment_version} (→ {}) but pinned to {pin_label}",
                    &sha[..sha.len().min(12)]
                ),
            );
            ("FAIL", detail, true)
        }
        VerificationStatus::MutableRef { resolved } => {
            // Global strict flag is a floor: if strict, always FAIL regardless
            // of per-action policy. Otherwise, per-action PinPolicy applies.
            let is_fail = strict || matches!(pin_policy, policy::PinPolicy::Deny);
            let tag = if is_fail { "FAIL" } else { "WARN" };
            let detail = resolved.as_ref().map_or_else(
                || "mutable ref — pin to a SHA instead".into(),
                |sha| {
                    // Safely display first 12 chars of SHA, or full SHA if shorter
                    let short = if sha.len() >= 12 {
                        &sha[..12]
                    } else {
                        sha.as_str()
                    };
                    format!("mutable ref — pin to SHA {short}")
                },
            );
            (tag, detail, is_fail)
        }
        VerificationStatus::Skipped => ("SKIP", "no token — SHA not verified".into(), false),
        VerificationStatus::Unchecked { reason } => {
            ("FAIL", format!("could not be checked — {reason}"), true)
        }
    }
}

fn format_container_ref(r: &ContainerRef, strict: bool) -> (&'static str, String, bool) {
    let source = match r.kind {
        ContainerRefKind::StepDockerUses => "step docker image",
        ContainerRefKind::JobContainer => "job container image",
        ContainerRefKind::ServiceContainer => "service container image",
    };

    if r.is_pinned() {
        ("PASS", format!("{source} pinned by digest"), false)
    } else {
        let is_failure = strict;
        let tag = if is_failure { "FAIL" } else { "WARN" };
        (
            tag,
            format!("{source} uses a mutable tag; pin with @sha256:<digest>"),
            is_failure,
        )
    }
}

/// Direction and size of an update. A move to an older or unrelated commit must
/// not read like an update with nothing in it.
fn describe_comparison(cr: &CompareResult) -> String {
    let (ahead, behind) = (cr.ahead_by, cr.behind_by);
    let more = if cr.files_changed >= COMPARE_FILE_LIMIT {
        "+"
    } else {
        ""
    };
    let files = format!("{}{more} files", cr.files_changed);
    match cr.status {
        CompareStatus::Ahead => format!("{ahead} commits, {files}"),
        CompareStatus::Behind => format!("DOWNGRADE: {behind} commits older"),
        CompareStatus::Diverged => {
            format!("DIVERGED: adds {ahead} commits, drops {behind}, {files}")
        }
        CompareStatus::Identical => "same commit".to_string(),
    }
}

pub(crate) fn print_upstream_changes(results: &[CompareResult]) {
    if results.is_empty() {
        return;
    }

    println!();
    say!("{}", "=".repeat(72));
    say!("Upstream changes: {} action(s) updated", results.len());
    println!();

    for cr in results {
        let old_short = &cr.old_sha[..cr.old_sha.len().min(12)];
        let new_short = &cr.new_sha[..cr.new_sha.len().min(12)];
        say!(
            "  {}/{}  {} \u{2192} {}  ({})",
            cr.owner,
            cr.repo,
            old_short,
            new_short,
            describe_comparison(cr),
        );

        let max_summaries = 5;
        for summary in cr.commit_summaries.iter().take(max_summaries) {
            let truncated: std::borrow::Cow<'_, str> = if summary.len() > 72 {
                let end = summary
                    .char_indices()
                    .map(|(i, _)| i)
                    .take_while(|&i| i <= 69)
                    .last()
                    .unwrap_or(0);
                format!("{}...", &summary[..end]).into()
            } else {
                summary.as_str().into()
            };
            say!("    - {truncated}");
        }
        let shown = cr.commit_summaries.len().min(max_summaries);
        let remaining = (cr.ahead_by as usize).saturating_sub(shown);
        if remaining > 0 {
            say!("    ... and {remaining} more");
        }

        if !cr.html_url.is_empty() {
            say!("    {}", cr.html_url);
        }
        println!();
    }
}

pub(crate) fn print_upstream_changes_no_detail(changes: &[ActionRefChange]) {
    if changes.is_empty() {
        return;
    }

    println!();
    say!("{}", "=".repeat(72));
    say!(
        "Upstream changes: {} action SHA(s) changed (no API detail — no token or --no-verify)",
        changes.len()
    );
    println!();

    for change in changes {
        let old_short = &change.old_sha[..change.old_sha.len().min(12)];
        let new_short = &change.new_sha[..change.new_sha.len().min(12)];
        let target = change.path.as_ref().map_or_else(
            || format!("{}/{}", change.owner, change.repo),
            |path| format!("{}/{}/{}", change.owner, change.repo, path),
        );
        say!("  {target}  {old_short} \u{2192} {new_short}");
    }
    println!();
}

/// Lowercase JSON status string for a `format_result` / `format_container_ref`
/// tag.
fn tag_to_status(tag: &str) -> &'static str {
    match tag {
        "PASS" => "pass",
        "FAIL" => "fail",
        "WARN" => "warn",
        _ => "skip",
    }
}

/// Render the full scan result as a JSON document and return it together with
/// the overall failure flag (whether exit code 1 is warranted). The failure
/// flag is computed from the SAME pure classifiers (`format_result`,
/// `format_container_ref`) the human report uses, so the two output modes can
/// never disagree on exit code.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn scan_json(
    results: &[VerificationResult],
    container_refs: &[ContainerRef],
    skipped_refs: &[SkippedRef],
    findings: &[AuditFinding],
    strict: bool,
    policy: &Policy,
    suppressed_count: usize,
    upstream_changes: &[CompareResult],
) -> (String, bool) {
    use crate::jsonout::quote;
    use std::fmt::Write as _;

    let mut failed = false;
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"version\": {},", quote(env!("CARGO_PKG_VERSION")));

    // ── action references ──
    let _ = writeln!(out, "  \"action_refs\": [");
    for (i, r) in results.iter().enumerate() {
        let resolved = policy.resolve_for_action(
            &r.action_ref.owner,
            &r.action_ref.repo,
            r.action_ref.path.as_deref(),
        );
        let policy_skip = matches!(&r.status, VerificationStatus::MutableRef { .. })
            && matches!(resolved.pin, policy::PinPolicy::Off)
            && !strict;
        let (tag, detail, is_failure) = format_result(r, strict, resolved.pin);
        if is_failure && !policy_skip {
            failed = true;
        }
        let status = if policy_skip {
            "skip"
        } else {
            tag_to_status(tag)
        };
        let comma = if i + 1 < results.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"action\": {}, \"ref\": {}, \"file\": {}, \"status\": {}, \"detail\": {}}}{comma}",
            quote(&r.action_ref.target()),
            quote(r.action_ref.short_ref()),
            quote(&r.action_ref.file.display().to_string()),
            quote(status),
            quote(&detail),
        );
    }
    let _ = writeln!(out, "  ],");

    // ── container references ──
    let _ = writeln!(out, "  \"container_refs\": [");
    for (i, r) in container_refs.iter().enumerate() {
        let (tag, detail, is_failure) = format_container_ref(r, strict);
        if is_failure {
            failed = true;
        }
        let comma = if i + 1 < container_refs.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    {{\"image\": {}, \"file\": {}, \"status\": {}, \"detail\": {}}}{comma}",
            quote(&r.image),
            quote(&r.file.display().to_string()),
            quote(tag_to_status(tag)),
            quote(&detail),
        );
    }
    let _ = writeln!(out, "  ],");

    // ── unauditable references (always blocking) ──
    if !skipped_refs.is_empty() {
        failed = true;
    }
    let _ = writeln!(out, "  \"unauditable_refs\": [");
    for (i, s) in skipped_refs.iter().enumerate() {
        let comma = if i + 1 < skipped_refs.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"uses\": {}, \"file\": {}, \"detail\": {}}}{comma}",
            quote(&s.uses_str),
            quote(&s.file.display().to_string()),
            quote(&s.detail),
        );
    }
    let _ = writeln!(out, "  ],");

    // ── audit findings ──
    let _ = writeln!(out, "  \"findings\": [");
    for (i, f) in findings.iter().enumerate() {
        if !f.is_warning {
            failed = true;
        }
        let level = if f.is_warning { "warn" } else { "deny" };
        let comma = if i + 1 < findings.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"severity\": {}, \"level\": {}, \"title\": {}, \"file\": {}, \"detail\": {}}}{comma}",
            quote(&format!("{}", f.severity)),
            quote(level),
            quote(&f.title),
            quote(&f.file.display().to_string()),
            quote(&f.detail),
        );
    }
    let _ = writeln!(out, "  ],");

    // ── upstream changes (informational; from --diff-base, never affects ok) ──
    let _ = writeln!(out, "  \"upstream_changes\": [");
    for (i, c) in upstream_changes.iter().enumerate() {
        let comma = if i + 1 < upstream_changes.len() {
            ","
        } else {
            ""
        };
        let summaries = c
            .commit_summaries
            .iter()
            .map(|s| quote(s))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "    {{\"action\": {}, \"old_sha\": {}, \"new_sha\": {}, \"status\": {}, \
             \"ahead_by\": {}, \"behind_by\": {}, \"files_changed\": {}, \"files_truncated\": {}, \"html_url\": {}, \"commits\": [{summaries}]}}{comma}",
            quote(&format!("{}/{}", c.owner, c.repo)),
            quote(&c.old_sha),
            quote(&c.new_sha),
            quote(c.status.name()),
            c.ahead_by,
            c.behind_by,
            c.files_changed,
            c.files_changed >= COMPARE_FILE_LIMIT,
            quote(&c.html_url),
        );
    }
    let _ = writeln!(out, "  ],");

    let _ = writeln!(out, "  \"suppressed\": {suppressed_count},");
    let _ = writeln!(out, "  \"ok\": {}", !failed);
    let _ = writeln!(out, "}}");

    (out, failed)
}

fn textwrap(s: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in s.split_whitespace() {
        if current.is_empty() {
            current = word.to_string();
        } else if current.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut current));
            current = word.to_string();
        } else {
            current.push(' ');
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::testing::pinned;

    #[test]
    fn an_unchecked_pin_fails_under_every_policy() {
        let result = VerificationResult {
            action_ref: pinned("a/b", "0123456789012345678901234567890123456789", None),
            status: VerificationStatus::Unchecked {
                reason: "GitHub is down".into(),
            },
        };
        for pin in [
            policy::PinPolicy::Deny,
            policy::PinPolicy::Warn,
            policy::PinPolicy::Off,
        ] {
            let (tag, detail, failed) = format_result(&result, false, pin);
            assert_eq!(
                (tag, detail.as_str(), failed),
                ("FAIL", "could not be checked — GitHub is down", true)
            );
        }
    }

    #[test]
    fn comparisons_say_which_way_they_go() {
        for (status, files_changed, expected) in [
            (CompareStatus::Ahead, 2, "3 commits, 2 files"),
            (
                CompareStatus::Ahead,
                COMPARE_FILE_LIMIT,
                "3 commits, 300+ files",
            ),
            (CompareStatus::Behind, 0, "DOWNGRADE: 7 commits older"),
            (
                CompareStatus::Diverged,
                2,
                "DIVERGED: adds 3 commits, drops 7, 2 files",
            ),
            (CompareStatus::Identical, 0, "same commit"),
        ] {
            let result = CompareResult {
                owner: "a".into(),
                repo: "b".into(),
                old_sha: String::new(),
                new_sha: String::new(),
                status,
                ahead_by: 3,
                behind_by: 7,
                files_changed,
                commit_summaries: Vec::new(),
                html_url: String::new(),
            };
            assert_eq!(describe_comparison(&result), expected);
        }
    }
}
