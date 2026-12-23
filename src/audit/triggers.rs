use std::path::Path;
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

use super::context::{TriggerKind, Unit};
use super::expr::{EnvScope, Expr, Value, rendered_values};
use super::{
    AuditFinding, Check, Severity, attacker_ref_patterns, attacker_repository_patterns,
    find_expressions, key_if, key_ref, key_repository, key_uses, key_with,
};

// ─── Privileged trigger + checkout detection ─────────────────────────────

pub(super) fn check_privileged_checkout(
    unit: &Unit<'_>,
    step: &Hash,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let trigger_name = if unit.triggers.contains(&TriggerKind::PullRequestTarget) {
        "pull_request_target"
    } else if unit.triggers.contains(&TriggerKind::WorkflowRun) {
        "workflow_run"
    } else {
        return;
    };
    let Some(uses) = step.get(key_uses()).and_then(Yaml::as_str) else {
        return;
    };
    let Some(with) = step.get(key_with()).and_then(Yaml::as_hash) else {
        return;
    };
    if !super::is_checkout_action(uses) {
        return;
    }

    let inputs = [
        ("ref", with.get(key_ref()), attacker_ref_patterns()),
        (
            "repository",
            with.get(key_repository()),
            attacker_repository_patterns(),
        ),
    ];
    let flagged = inputs.into_iter().find_map(|(name, value, patterns)| {
        let value = value?.as_str()?;
        // `refs/pull/<number>/...` is the contributor's code whichever way the
        // number is filled in.
        let is_attacker_code = (name == "ref" && value.contains("refs/pull/"))
            || find_expressions(value)
                .into_iter()
                .flat_map(|expr| env.contexts(expr))
                .any(|context| patterns.contains(&context));
        is_attacker_code.then_some((name, value.trim()))
    });
    let Some((input_name, value)) = flagged else {
        return;
    };
    findings.push(AuditFinding {
        check: Check::PrivilegedTriggers,
        target: None,
        file: unit.file.to_path_buf(),
        severity: Severity::Critical,
        title: format!("Privileged checkout of attacker code in {trigger_name} workflow"),
        detail: format!(
            "`{uses}` uses attacker-controlled `with.{input_name}` value \
             `{value}` in a `{trigger_name}` \
             workflow. This can check out attacker code with write access \
             to the repo and secrets. Keep untrusted code in a separate \
             unprivileged workflow and use only fixed, trusted checkout \
             inputs here."
        ),
        is_warning: level.is_warn(),
    });
}

// ─── Unsound contains() in conditions ────────────────────────────────────────

pub(super) const ATTACKER_CONTROLLED_CONTAINS_CONTEXTS: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.label.name",
    "github.head_ref",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
];

/// Check the `if:` of a job or step.
pub(super) fn check_unsound_contains(
    file: &Path,
    holder: &Hash,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let Some(condition) = holder.get(key_if()).and_then(Yaml::as_str) else {
        return;
    };
    let expressions = if condition.contains("${{") {
        find_expressions(condition)
    } else {
        vec![condition]
    };
    let bypassable = expressions
        .into_iter()
        .find_map(|expression| bypassable_contains(expression, env));
    if let Some(context) = bypassable {
        findings.push(AuditFinding {
            check: Check::ContainsBypass,
            target: None,
            file: file.to_path_buf(),
            severity: Severity::High,
            title: "Bypassable `contains()` check on attacker-controlled input".to_string(),
            detail: format!(
                "Condition uses `contains()` with attacker-controlled context `{context}`. \
                 `contains()` matches substrings, so an attacker can craft input that \
                 includes the expected value as a substring to bypass the check. Use \
                 exact equality (`==`) instead."
            ),
            is_warning: level.is_warn(),
        });
    }
}

/// The attacker-controlled context in a `contains()` call that compares
/// substrings. Looking a value up in a list is exact, so that is fine.
fn bypassable_contains(expression: &str, env: &EnvScope<'_>) -> Option<&'static str> {
    let first = |values: Vec<Value>| {
        env.resolve(values)
            .into_iter()
            .find(|context| ATTACKER_CONTROLLED_CONTAINS_CONTEXTS.contains(context))
    };
    let Some(parsed) = Expr::parse(expression) else {
        return expression
            .to_ascii_lowercase()
            .contains("contains")
            .then(|| first(rendered_values(expression)))
            .flatten();
    };
    let mut found = None;
    parsed.visit(&mut |inner| {
        if let Expr::Call(name, args) = inner
            && name == "contains"
            && let [text, item, ..] = args.as_slice()
            && found.is_none()
        {
            found = first(text.rendered_values());
            if found.is_none() && matches!(text, Expr::Text(_)) {
                found = first(item.rendered_values());
            }
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::super::tests_common::{check_step, run_audit, run_files};
    use super::super::{Check, Severity};

    #[test]
    fn flags_attacker_controlled_checkout_repository() {
        let findings = run_audit(
            "
on: pull_request_target
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: ${{ github.event.pull_request.head.repo.full_name }}
",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Critical
                && finding
                    .title
                    .contains("Privileged checkout of attacker code")
        }));
    }

    #[test]
    fn flags_unsound_contains() {
        let findings = run_audit(
            "
on: pull_request
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    if: contains(github.event.label.name, 'deploy')
    steps:
      - run: echo deploy
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("contains()"))
        );
    }

    #[test]
    fn no_finding_for_safe_contains() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    if: contains(github.ref, 'refs/tags/')
    steps:
      - run: echo tag
",
        );
        assert!(!findings.iter().any(|f| f.title.contains("contains()")));
    }

    #[test]
    fn flags_every_way_to_check_out_pull_request_code() {
        for value in [
            "refs/pull/${{ github.event.number }}/merge",
            "refs/pull/${{ github.event.pull_request.number }}/head",
            "${{ format('refs/pull/{0}/head', github.event.pull_request.number) }}",
            "${{ github.event.pull_request.merge_commit_sha }}",
            "${{ github.event.pull_request.head['sha'] }}",
            "${{ github.event.pull_request.head.SHA }}",
            "${{ github.event.pull_request.head.sha || github.sha }}",
            "${{ github.head_ref }}",
            "${{ env.PR }}",
        ] {
            let step = format!(
                "      - uses: actions//checkout@v4\n        env: {{PR: '${{{{ github.head_ref }}}}'}}\n        with: {{ref: \"{value}\"}}"
            );
            let on = |trigger| check_step(Check::PrivilegedTriggers, trigger, &step).len();
            assert_eq!(on("pull_request_target"), 1, "{value}");
            assert_eq!(on("pull_request"), 0, "{value}");
        }
        for value in [
            "main",
            "${{ github.event.pull_request.base.sha }}",
            "${{ github.sha }}",
        ] {
            let step =
                format!("      - uses: actions/checkout@v4\n        with: {{ref: \"{value}\"}}");
            let findings = check_step(Check::PrivilegedTriggers, "pull_request_target", &step);
            assert_eq!(findings, Vec::new(), "{value}");
        }
    }

    #[test]
    fn reusable_workflows_inherit_the_callers_trigger() {
        let findings = run_files(&[
            (
                "/r/.github/workflows/top.yml",
                "on: pull_request_target\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/build.yml\n",
            ),
            (
                "/r/.github/workflows/build.yml",
                "on: workflow_call\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n",
            ),
        ]);
        assert!(
            findings
                .iter()
                .any(|f| f.check == Check::PrivilegedTriggers && f.file.ends_with("build.yml"))
        );
    }

    #[test]
    fn contains_is_only_flagged_when_it_matches_attacker_text() {
        let count = |condition: &str| {
            let step = format!("      - if: \"{condition}\"\n        run: echo");
            check_step(Check::ContainsBypass, "issue_comment", &step).len()
        };
        for condition in [
            "contains(github.event.comment.body, '/deploy')",
            "contains (github.event.comment['body'], '/deploy')",
            "${{ !contains(github.head_ref, 'x') }}",
            "github.ref == 'x' && contains(format('{0}', github.head_ref), 'x')",
            "contains('main release', github.head_ref)",
            // Not an expression GitHub accepts, so nothing can be ruled out.
            "contains(github.head_ref, 'x'",
        ] {
            assert_eq!(count(condition), 1, "{condition}");
        }
        for condition in [
            "contains(github.ref, 'refs/heads') && github.event.label.name == 'deploy'",
            "contains(fromJSON('[1]'), github.event.label.name)",
            "contains(github.event.pull_request.labels.*.name, 'x')",
            "startsWith(github.head_ref, 'x')",
        ] {
            assert_eq!(count(condition), 0, "{condition}");
        }
    }
}
