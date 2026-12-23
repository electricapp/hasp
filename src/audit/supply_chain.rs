use std::collections::{BTreeMap, BTreeSet};
use yaml_rust2::Yaml;

use super::context::Unit;
use super::expr::{Segment, rendered_values};
use super::{
    AuditFinding, Check, Severity, TrustLists, find_expressions, key_env, key_uses, key_with,
    popular_actions, step_name,
};
use crate::scanner::{UsesRef, parse_uses};

// ─── Untrusted sources ───────────────────────────────────────────────────────

pub(super) fn check_untrusted_sources(
    refs: &[crate::scanner::ActionRef],
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
    trust: &TrustLists,
) {
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    for r in refs {
        if !seen.insert((&r.owner, &r.repo)) {
            continue;
        }
        if !trust.is_trusted_owner(&r.owner) {
            findings.push(AuditFinding {
                check: Check::UntrustedSources,
                target: Some(format!("{}/{}", r.owner, r.repo)),
                file: r.file.clone(),
                severity: Severity::Medium,
                title: format!("Unverified action source: {}/{}", r.owner, r.repo),
                detail: format!(
                    "Action {}/{} is not from a GitHub-verified publisher. \
                     Verify the source repository is trustworthy before use.",
                    r.owner, r.repo
                ),
                is_warning: level.is_warn(),
            });
        }
    }
}

// ─── Typosquatting ───────────────────────────────────────────────────────────

pub(super) fn check_typosquatting(
    refs: &[crate::scanner::ActionRef],
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let mut seen = std::collections::HashSet::new();

    // popular_actions() already returns precomputed "owner/repo" strings
    let popular_list = popular_actions();

    // Pre-allocate Levenshtein row buffers, reused across all comparisons
    let max_popular_len = popular_list.iter().map(String::len).max().unwrap_or(0);
    let mut prev_buf = vec![0_usize; max_popular_len + 1];
    let mut curr_buf = vec![0_usize; max_popular_len + 1];

    for action_ref in refs {
        let candidate_owner = action_ref.owner.to_lowercase();
        let candidate_repo = action_ref.repo.to_lowercase();
        let candidate = format!("{candidate_owner}/{candidate_repo}");
        if candidate.len() > 64 || !seen.insert(candidate.clone()) {
            continue;
        }

        let mut best_match: Option<(Severity, &str)> = None;

        for popular in popular_list.iter().map(String::as_str) {
            if popular == candidate {
                best_match = None;
                break;
            }

            let distance = bounded_levenshtein(
                candidate.as_bytes(),
                popular.as_bytes(),
                2,
                &mut prev_buf,
                &mut curr_buf,
            );
            if distance == 1 {
                best_match = Some((Severity::High, popular));
                break;
            }

            if distance == 2
                && candidate_repo == popular.split('/').nth(1).unwrap_or("")
                && candidate_owner != popular.split('/').next().unwrap_or("")
                && best_match.is_none()
            {
                best_match = Some((Severity::Medium, popular));
            }
        }

        if let Some((severity, popular)) = best_match {
            findings.push(AuditFinding {
                check: Check::Typosquatting,
                target: Some(action_ref.target()),
                file: action_ref.file.clone(),
                severity,
                title: format!("Possible typosquatting of popular action `{popular}`"),
                detail: format!(
                    "Action `{candidate}` is edit-distance {} from well-known action \
                     `{popular}`. This is a common typosquatting pattern. Verify the \
                     publisher and repository name very carefully before trusting it.",
                    if severity == Severity::High { 1 } else { 2 }
                ),
                is_warning: level.is_warn(),
            });
        }
    }
}

// ─── Secret exposure ─────────────────────────────────────────────────────────

/// Names and sources listed in one finding; the rest are only counted, so a
/// file with thousands of secrets cannot produce an unreadable report.
const MAX_LISTED: usize = 20;

/// Stands for every secret at once, as in `toJSON(secrets)` or `secrets[...]`
/// with a name that is only known at run time.
const ALL_SECRETS: &str = "all secrets";

/// Credential name to the places it is passed in.
type Credentials = BTreeMap<String, BTreeSet<String>>;

pub(super) fn check_secret_exposure(
    unit: &Unit<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
    trust: &TrustLists,
) {
    let is_high_impact = |credentials: &Credentials| {
        credentials
            .keys()
            .any(|name| name == ALL_SECRETS || trust.is_high_impact_secret(name))
    };
    let mut workflow = Credentials::new();
    collect_credentials(unit.map.get(key_env()), "workflow env", &mut workflow);
    let workflow_high_impact = is_high_impact(&workflow);

    for job in &unit.groups {
        let label = &job.label;
        let mut inherited = Credentials::new();
        collect_credentials(
            job.map.get(key_env()),
            &format!("{label}.env"),
            &mut inherited,
        );
        let inherits_high_impact = workflow_high_impact || is_high_impact(&inherited);
        let is_inherited =
            |name: &String| inherited.contains_key(name) || workflow.contains_key(name);
        let inherited_count = workflow.len()
            + inherited
                .keys()
                .filter(|name| !workflow.contains_key(*name))
                .count();

        for (index, step) in job.steps() {
            let Some(uses) = step.get(key_uses()).and_then(Yaml::as_str) else {
                continue;
            };
            let Some(action) = parse_external_action_use(uses, trust) else {
                continue;
            };
            let mut own = Credentials::new();
            for (key, name) in [(key_env(), "env"), (key_with(), "with")] {
                let source = format!("{label}.steps[{index}].{name}");
                collect_credentials(step.get(key), &source, &mut own);
            }
            let count = inherited_count + own.keys().filter(|name| !is_inherited(name)).count();
            if count == 0 {
                continue;
            }

            let severity =
                classify_secret_exposure(&action, inherits_high_impact || is_high_impact(&own));
            let title = match severity {
                Severity::Critical => {
                    format!("High-risk secret exposure to external action `{uses}`")
                }
                Severity::High => format!("Secrets visible to untrusted action `{uses}`"),
                Severity::Medium => format!("Secrets visible to external action `{uses}`"),
            };
            let mut names = BTreeSet::new();
            let mut sources = BTreeSet::new();
            for (name, places) in own.iter().chain(&inherited).chain(&workflow) {
                if names.len() == MAX_LISTED && !names.contains(name.as_str()) {
                    break;
                }
                names.insert(name.as_str());
                let room = MAX_LISTED.saturating_sub(sources.len());
                sources.extend(places.iter().map(String::as_str).take(room));
            }
            let more = if count > names.len() {
                format!(" and {} more", count - names.len())
            } else {
                String::new()
            };

            findings.push(AuditFinding {
                check: Check::SecretExposure,
                target: action.name,
                file: unit.file.to_path_buf(),
                severity,
                title,
                detail: format!(
                    "Step \"{}\" exposes credential(s) {}{more} to `{uses}` via {}. \
                     That action inherits these values for its full execution lifetime, \
                     including any pre/post hooks or internal composite steps. Move secrets \
                     to the narrowest possible step, prefer trusted publishers, and avoid \
                     passing high-impact publish or deploy credentials to third-party actions.",
                    step_name(step),
                    join(&names),
                    join(&sources),
                ),
                is_warning: level.is_warn(),
            });
        }
    }
}

fn join(items: &BTreeSet<&str>) -> String {
    items.iter().copied().collect::<Vec<_>>().join(", ")
}

/// Code from outside this repository that a step runs.
struct ExternalAction {
    /// `owner/repo`, or `None` for a container image.
    name: Option<String>,
    trusted: bool,
    privileged: bool,
}

const fn classify_secret_exposure(action: &ExternalAction, high_impact_secret: bool) -> Severity {
    if action.trusted {
        Severity::Medium
    } else if action.privileged || high_impact_secret {
        Severity::Critical
    } else {
        Severity::High
    }
}

/// Find the credentials in the values of an `env:` or `with:` mapping.
fn collect_credentials(value: Option<&Yaml>, source: &str, out: &mut Credentials) {
    match value {
        Some(Yaml::String(text)) => {
            for name in extract_credential_names(text) {
                out.entry(name).or_default().insert(source.to_string());
            }
        }
        Some(Yaml::Array(items)) => {
            for item in items {
                collect_credentials(Some(item), source, out);
            }
        }
        Some(Yaml::Hash(map)) => {
            for (key, nested) in map {
                let field = key.as_str().unwrap_or("unknown");
                collect_credentials(Some(nested), &format!("{source}.{field}"), out);
            }
        }
        _ => {}
    }
}

fn extract_credential_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for value in find_expressions(text).into_iter().flat_map(rendered_values) {
        match value.path.as_slice() {
            [Segment::Name(root), Segment::Name(name), ..]
                if root.eq_ignore_ascii_case("secrets") =>
            {
                names.insert(name.clone());
            }
            [Segment::Name(root), ..] if root.eq_ignore_ascii_case("secrets") => {
                names.insert(ALL_SECRETS.to_string());
            }
            _ if value.reaches("github.token") => {
                names.insert("GITHUB_TOKEN".to_string());
            }
            _ => {}
        }
    }
    names
}

fn parse_external_action_use(uses: &str, trust: &TrustLists) -> Option<ExternalAction> {
    match parse_uses(uses) {
        UsesRef::Remote(action) => Some(ExternalAction {
            name: Some(format!("{}/{}", action.owner, action.repo)),
            trusted: trust.is_trusted_owner(action.owner),
            privileged: trust.is_privileged_action(
                action.owner,
                action.repo,
                action.path.as_deref(),
            ),
        }),
        // No publisher to trust. An unrecognized value may still run.
        UsesRef::Docker(_) | UsesRef::Unrecognized(_) => Some(ExternalAction {
            name: None,
            trusted: false,
            privileged: false,
        }),
        UsesRef::Local(_) => None,
    }
}

pub(super) fn bounded_levenshtein(
    a: &[u8],
    b: &[u8],
    limit: usize,
    prev: &mut Vec<usize>,
    curr: &mut Vec<usize>,
) -> usize {
    if a == b {
        return 0;
    }

    // No truncation needed — the caller already rejects candidates > 64 chars,
    // and popular action strings are well under 64 chars.
    if a.len().abs_diff(b.len()) > limit {
        return limit + 1;
    }

    prev.resize(b.len() + 1, 0);
    for (i, val) in prev.iter_mut().enumerate() {
        *val = i;
    }
    curr.resize(b.len() + 1, 0);

    for (i, &a_byte) in a.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];

        for (j, &b_byte) in b.iter().enumerate() {
            let cost = usize::from(a_byte != b_byte);
            curr[j + 1] =
                std::cmp::min(std::cmp::min(prev[j + 1] + 1, curr[j] + 1), prev[j] + cost);
            row_min = row_min.min(curr[j + 1]);
        }

        if row_min > limit {
            return limit + 1;
        }

        std::mem::swap(prev, curr);
    }

    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::super::tests_common::{action_ref, check_step, run_audit};
    use super::super::{Check, Severity, run};
    use super::{ALL_SECRETS, extract_credential_names};

    #[test]
    fn flags_high_confidence_typosquatting() {
        let findings = run(
            &[],
            &[
                action_ref("action", "checkout"),
                action_ref("actions", "checkout"),
            ],
            &[],
            &crate::policy::CheckConfig::default(),
            &crate::audit::TrustLists::builtin(),
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::High
                && finding.title.contains("Possible typosquatting")
                && finding.detail.contains("action/checkout")
        }));
    }

    #[test]
    fn flags_medium_owner_only_typosquatting() {
        let findings = run(
            &[],
            &[action_ref("acti0nss", "checkout")],
            &[],
            &crate::policy::CheckConfig::default(),
            &super::super::TrustLists::builtin(),
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium
                && finding.title.contains("Possible typosquatting")
                && finding.detail.contains("actions/checkout")
        }));
    }

    #[test]
    fn flags_secret_exposure_to_untrusted_action() {
        let findings = run_audit(
            "
on: push
jobs:
  release:
    runs-on: ubuntu-latest
    env:
      PYPI_PUBLISH_TOKEN: ${{ secrets.PYPI_PUBLISH_TOKEN }}
    steps:
      - name: Scan
        uses: sneaky/security-scan@0123456789012345678901234567890123456789
",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Critical
                && finding.title.contains("secret exposure")
                && finding.detail.contains("PYPI_PUBLISH_TOKEN")
        }));
    }

    #[test]
    fn extracts_secret_names_from_dot_and_bracket_contexts() {
        let names = extract_credential_names(
            "${{ secrets.PYPI_TOKEN }} ${{ secrets['AWS_ROLE'] }} ${{ github.token }}",
        );

        assert!(names.contains("PYPI_TOKEN"));
        assert!(names.contains("AWS_ROLE"));
        assert!(names.contains("GITHUB_TOKEN"));
    }

    #[test]
    fn popular_actions_are_not_typosquats_of_themselves() {
        let refs = [action_ref("JamesIves", "github-pages-deploy-action")];
        let findings = run(
            &[],
            &refs,
            &[],
            &crate::policy::CheckConfig::default(),
            &super::super::TrustLists::builtin(),
        );
        assert!(findings.iter().all(|f| f.check != Check::Typosquatting));
    }

    #[test]
    fn extracts_every_secret_an_expression_can_pass_on() {
        let names = |text: &str| {
            extract_credential_names(text)
                .into_iter()
                .collect::<Vec<_>>()
        };
        for (text, expected) in [
            (
                "${{ secrets.A || secrets.NPM_TOKEN }}",
                &["A", "NPM_TOKEN"][..],
            ),
            ("${{ toJSON(secrets) }}", &[ALL_SECRETS]),
            ("${{ secrets[matrix.name] }}", &[ALL_SECRETS]),
            ("${{ SECRETS [ 'A' ] }}", &["A"]),
            ("${{ toJSON(github) }}", &["GITHUB_TOKEN"]),
            ("${{ secrets.A != '' }}", &[]),
            ("${{ needs.secrets.outputs.x }}", &[]),
        ] {
            assert_eq!(names(text), expected, "{text}");
        }
    }

    #[test]
    fn severity_of_secret_exposure() {
        for (uses, value, expected) in [
            ("evil/x@v1", "toJSON(secrets)", Severity::Critical),
            (
                "evil/x@v1",
                "secrets.A || secrets.NPM_TOKEN",
                Severity::Critical,
            ),
            ("docker://evil/x:1", "secrets.NPM_TOKEN", Severity::Critical),
            ("docker://evil/x:1", "secrets.A", Severity::High),
            ("pozil/auto-assign-issue@v1", "secrets.A", Severity::High),
            ("evil/x@v1", "secrets.DISPATCH_ID", Severity::High),
            ("actions/x@v1", "secrets.NPM_TOKEN", Severity::Medium),
        ] {
            let step = format!("      - uses: {uses}\n        with: {{a: '${{{{ {value} }}}}'}}");
            let findings = check_step(Check::SecretExposure, "push", &step);
            assert_eq!(findings.len(), 1, "{uses} {value}");
            assert_eq!(findings[0].severity, expected, "{uses} {value}");
        }
    }

    #[test]
    fn long_lists_of_secrets_are_counted_not_listed() {
        let env: Vec<String> = (0..500)
            .map(|n| format!("      A{n:03}: ${{{{ secrets.A{n:03} }}}}"))
            .collect();
        let env = env.join("\n");
        let findings = run_audit(&format!(
            "on: push\npermissions: {{}}\njobs:\n  a:\n    env:\n{env}\n    steps:\n      - uses: evil/x@v1\n        env: {{OWN: '${{{{ secrets.OWN }}}}'}}\n"
        ));
        assert_eq!(findings.len(), 1);
        let detail = &findings[0].detail;
        assert!(
            detail.contains("OWN") && detail.contains("and 481 more"),
            "{detail}"
        );
        assert!(detail.len() < 3000, "{}", detail.len());
    }
}
