//! `ignore:` entries: findings the policy author has reviewed and accepted.

use super::{covers, glob_match_inner, is_match_all};
use crate::audit::{AuditFinding, Check};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const DAY_SECONDS: i64 = 86_400;

#[derive(Debug, Clone)]
pub(super) struct Suppression {
    pub(super) check: Check,
    /// Lowercase action pattern.
    pub(super) pattern: String,
    /// Lowercase file name, or path from the repo root if it contains a `/`.
    pub(super) file: Option<String>,
    pub(super) reason: String,
    /// Last day (UTC, `YYYY-MM-DD`) the entry applies.
    pub(super) expires: Option<String>,
}

impl Suppression {
    /// True if the entry hides a whole check: it names neither an action nor a
    /// file. `*.yml` names no file.
    pub(super) fn is_broad(&self) -> bool {
        is_match_all(&self.pattern)
            && self.file.as_deref().is_none_or(|file| {
                let name = file.rsplit('/').next().unwrap_or(file);
                let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
                stem.bytes().all(|byte| matches!(byte, b'*' | b'.'))
            })
    }

    fn is_expired(&self, now_seconds: i64) -> bool {
        self.expires.as_deref().is_some_and(|date| {
            crate::github::parse_iso8601_utc(&format!("{date}T00:00:00Z"))
                .is_none_or(|start| now_seconds >= start + DAY_SECONDS)
        })
    }

    fn hides(&self, finding: &AuditFinding, place: &Place) -> bool {
        self.check == finding.check
            && finding.target.as_deref().map_or_else(
                || is_match_all(&self.pattern),
                |target| covers(&self.pattern, target),
            )
            && self.file.as_deref().is_none_or(|file| {
                let place = if file.contains('/') {
                    &place.path
                } else {
                    &place.name
                };
                glob_match_inner(file.as_bytes(), place.as_bytes())
            })
    }

    /// The entry as the user wrote it, for messages.
    pub(super) fn describe(&self) -> String {
        let mut text = format!("`{}` for `{}`", self.check.name(), self.pattern);
        if let Some(file) = &self.file {
            text.push_str(" in `");
            text.push_str(file);
            text.push('`');
        }
        text
    }
}

/// Where a finding is, lowercase, in the two forms `file:` can be written.
struct Place {
    path: String,
    name: String,
}

impl Place {
    fn new(file: &Path, repo_root: &Path) -> Self {
        let relative = file.strip_prefix(repo_root).unwrap_or(file);
        let name = file.file_name().unwrap_or_default();
        Self {
            path: relative.to_string_lossy().to_lowercase(),
            name: name.to_string_lossy().to_lowercase(),
        }
    }
}

/// What [`super::Policy::apply_to_findings`] hid.
#[derive(Debug, Default)]
pub(crate) struct Suppressed {
    pub(crate) count: usize,
    /// Lines the caller should show the user.
    pub(crate) notes: Vec<String>,
}

pub(super) fn apply(
    entries: &[Suppression],
    findings: &mut Vec<AuditFinding>,
    repo_root: &Path,
    paranoid: bool,
) -> Suppressed {
    // A clock before 1970 cannot be trusted, so treat every dated entry as expired.
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| i64::try_from(now.as_secs()).ok())
        .unwrap_or(i64::MAX);
    apply_at(entries, findings, repo_root, paranoid, now_seconds)
}

fn apply_at(
    entries: &[Suppression],
    findings: &mut Vec<AuditFinding>,
    repo_root: &Path,
    paranoid: bool,
    now_seconds: i64,
) -> Suppressed {
    let mut notes = Vec::new();
    let mut active: Vec<(&Suppression, usize)> = Vec::new();
    for entry in entries {
        if entry.is_expired(now_seconds) {
            notes.push(format!(
                "suppression of {} expired on {} and no longer applies",
                entry.describe(),
                entry.expires.as_deref().unwrap_or_default()
            ));
        } else if paranoid && entry.is_broad() {
            notes.push(format!(
                "--paranoid refuses the suppression of {}: it would hide every finding of that \
                 check. Name an action in `match:` or one file in `file:`",
                entry.describe()
            ));
        } else {
            active.push((entry, 0));
        }
    }

    let before = findings.len();
    if !active.is_empty() {
        findings.retain(|finding| {
            let place = Place::new(&finding.file, repo_root);
            let entry = active
                .iter_mut()
                .find(|(entry, _)| entry.hides(finding, &place));
            entry.map(|(_, used)| *used += 1).is_none()
        });
    }

    if paranoid {
        for (entry, used) in active.iter().filter(|(_, used)| *used > 0) {
            let reason: Vec<&str> = entry.reason.split_whitespace().collect();
            notes.push(format!(
                "suppressed {used} finding(s) of {}: {}",
                entry.describe(),
                reason.join(" ")
            ));
        }
    }
    Suppressed {
        count: before - findings.len(),
        notes,
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Severity;
    use crate::policy::Policy;

    const ROOT: &str = "/repo";

    fn policy(ignore: &str) -> Policy {
        Policy::parse(
            &format!("version: 1\nignore:\n{ignore}"),
            Path::new("test.yml"),
        )
        .expect("test policy")
    }

    fn finding(check: Check, target: Option<&str>, file: &str) -> AuditFinding {
        AuditFinding {
            check,
            target: target.map(str::to_string),
            file: Path::new(ROOT).join(file),
            severity: Severity::High,
            title: "title".to_string(),
            detail: String::new(),
            is_warning: false,
        }
    }

    const CI: &str = ".github/workflows/ci.yml";

    fn hidden(ignore: &str, finding: &AuditFinding) -> bool {
        let mut findings = vec![finding.clone()];
        policy(ignore)
            .apply_to_findings(&mut findings, Path::new(ROOT), false)
            .count
            == 1
    }

    #[test]
    fn action_pattern_covers_the_repo_and_its_subdirectories() {
        let entry = "  - {check: persist-credentials, match: actions/checkout, reason: r}\n";
        let check = Check::PersistCredentials;
        assert!(hidden(entry, &finding(check, Some("actions/checkout"), CI)));
        assert!(hidden(
            entry,
            &finding(check, Some("Actions/Checkout/sub"), CI)
        ));
        assert!(!hidden(entry, &finding(check, Some("actions/cache"), CI)));
        assert!(!hidden(entry, &finding(check, None, CI)));
        assert!(!hidden(
            entry,
            &finding(Check::SecretExposure, Some("actions/checkout"), CI)
        ));
    }

    #[test]
    fn file_matches_by_name_or_by_path_from_the_repo_root() {
        let found = finding(Check::Permissions, None, CI);
        for (file, expected) in [
            ("ci.yml", true),
            ("CI.yml", true),
            (".github/workflows/ci.yml", true),
            (".github/workflows/*.yml", true),
            ("workflows/ci.yml", false),
            ("other.yml", false),
        ] {
            let entry =
                format!("  - {{check: permissions, match: '*', file: '{file}', reason: r}}\n");
            assert_eq!(hidden(&entry, &found), expected, "file: {file}");
        }
    }

    #[test]
    fn broad_entries_name_neither_action_nor_file() {
        for (entry, broad) in [
            ("match: '*'", true),
            ("match: '*/*'", true),
            ("match: '*', file: '*'", true),
            ("match: '*', file: '*.yml'", true),
            ("match: '*', file: '.github/workflows/*.yml'", true),
            ("match: '*', file: 'release.yml'", false),
            ("match: '*', file: 'release-*.yml'", false),
            ("match: 'actions/checkout'", false),
            ("match: 'my-org/*'", false),
        ] {
            let policy = policy(&format!("  - {{check: permissions, {entry}, reason: r}}\n"));
            assert_eq!(policy.has_broad_suppressions(), broad, "{entry}");
        }
    }

    #[test]
    fn paranoid_refuses_broad_entries_and_reports_narrow_ones() {
        let policy = policy(
            "  - {check: expression-injection, match: '*', reason: hide it all}\n  \
             - {check: permissions, match: '*', file: ci.yml, reason: reviewed by sec}\n",
        );
        let all = [
            finding(Check::ExpressionInjection, None, CI),
            finding(Check::Permissions, None, CI),
            finding(Check::Permissions, None, CI),
        ];

        let mut findings = all.to_vec();
        let normal = policy.apply_to_findings(&mut findings, Path::new(ROOT), false);
        assert_eq!((normal.count, findings.len()), (3, 0));
        assert!(normal.notes.is_empty(), "{:?}", normal.notes);

        let mut findings = all.to_vec();
        let strict = policy.apply_to_findings(&mut findings, Path::new(ROOT), true);
        assert_eq!(strict.count, 2);
        assert_eq!(findings, all[..1]);
        assert_eq!(strict.notes.len(), 2, "{:?}", strict.notes);
        assert!(
            strict.notes[0].contains("refuses") && strict.notes[0].contains("expression-injection"),
            "{:?}",
            strict.notes
        );
        assert!(
            strict.notes[1].contains("suppressed 2")
                && strict.notes[1].contains("`ci.yml`")
                && strict.notes[1].contains("reviewed by sec"),
            "{:?}",
            strict.notes
        );
    }

    #[test]
    fn entry_applies_through_its_last_day_and_then_is_reported() {
        let policy = policy(
            "  - {check: permissions, match: '*', reason: temporary, expires: 2026-01-31}\n",
        );
        let last_second = crate::github::parse_iso8601_utc("2026-01-31T23:59:59Z").expect("date");
        for (now, count) in [(last_second, 1), (last_second + 1, 0)] {
            let mut findings = vec![finding(Check::Permissions, None, CI)];
            let result = apply_at(
                &policy.suppressions,
                &mut findings,
                Path::new(ROOT),
                false,
                now,
            );
            assert_eq!(result.count, count);
            assert_eq!(result.notes.is_empty(), count == 1, "{:?}", result.notes);
        }
    }
}
