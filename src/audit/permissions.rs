use std::path::Path;
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

use super::context::Unit;
use super::{
    AuditFinding, Check, Severity, key_permissions, key_persist_credentials, key_secrets, key_uses,
    key_with,
};

// ─── Permissions audit ───────────────────────────────────────────────────────

pub(super) fn check_permissions(
    unit: &Unit<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let file = unit.file;
    let top = unit.map.get(key_permissions());
    let has_top = check_permissions_value(file, top, "top-level", findings, level);
    check_top_level_scopes(file, top, findings, level);

    let saw_job = !unit.groups.is_empty();
    let mut missing_job_permissions = false;
    for job in &unit.groups {
        let value = job.map.get(key_permissions());
        if !check_permissions_value(file, value, &job.label, findings, level) {
            missing_job_permissions = true;
        }
    }

    if !has_top && (!saw_job || missing_job_permissions) {
        findings.push(AuditFinding {
            check: Check::Permissions,
            target: None,
            file: file.to_path_buf(),
            severity: Severity::Medium,
            title: "Missing top-level permissions block".to_string(),
            detail: "No explicit top-level permissions block found, and one or more jobs \
                     also rely on inherited defaults. Depending on org/repo policy and \
                     trigger type, those jobs may receive broader GITHUB_TOKEN access \
                     than intended. Add `permissions: {}` at the workflow root or set \
                     explicit job-level permissions everywhere."
                .to_string(),
            is_warning: level.is_warn(),
        });
    }
}

/// Scopes that are fine for the job that needs them but should not be handed to
/// every job in the file.
fn check_top_level_scopes(
    file: &Path,
    value: Option<&Yaml>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let Some(scopes) = value.and_then(Yaml::as_hash) else {
        return;
    };
    for scope in [
        "attestations",
        "checks",
        "issues",
        "pages",
        "pull-requests",
        "statuses",
    ] {
        let granted = scopes.get(&Yaml::String(scope.to_string()));
        if granted.and_then(Yaml::as_str) == Some("write") {
            findings.push(AuditFinding {
                check: Check::Permissions,
                target: None,
                file: file.to_path_buf(),
                severity: Severity::Medium,
                title: format!("top-level: {scope}: write"),
                detail: format!(
                    "`{scope}: write` at the top level gives every job in the workflow \
                     that access. Move it to the `permissions:` of the job that needs it."
                ),
                is_warning: level.is_warn(),
            });
        }
    }
}

/// Report broad grants. Returns whether there is an explicit value at all; an
/// empty `permissions:` key is not one.
fn check_permissions_value(
    file: &Path,
    value: Option<&Yaml>,
    context: &str,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) -> bool {
    let Some(val) = value.filter(|value| !value.is_null()) else {
        return false;
    };

    if let Some(s) = val.as_str()
        && s == "write-all"
    {
        findings.push(AuditFinding {
            check: Check::Permissions,
            target: None,
            file: file.to_path_buf(),
            severity: Severity::Critical,
            title: format!("write-all permissions at {context}"),
            detail: format!(
                "{context} has `permissions: write-all`. Grants the GITHUB_TOKEN \
                 write access to ALL scopes. Restrict to only needed scopes."
            ),
            is_warning: level.is_warn(),
        });
    }

    if let Some(perm_map) = val.as_hash() {
        let dangerous = [
            (
                "contents",
                "write",
                "push code, create releases, and modify repo contents",
            ),
            ("actions", "write", "approve/cancel other workflow runs"),
            (
                "packages",
                "write",
                "publish packages under your org's name",
            ),
            (
                "id-token",
                "write",
                "mint OIDC tokens to assume cloud (AWS/GCP/Azure) roles",
            ),
            (
                "security-events",
                "write",
                "write code-scanning results, masking real vulnerabilities",
            ),
            (
                "deployments",
                "write",
                "create deployments and deployment statuses",
            ),
        ];
        for (scope, bad_level, desc) in &dangerous {
            let key = Yaml::String(scope.to_string());
            if let Some(perm_val) = perm_map.get(&key)
                && perm_val.as_str() == Some(bad_level)
            {
                findings.push(AuditFinding {
                    check: Check::Permissions,
                    target: None,
                    file: file.to_path_buf(),
                    severity: Severity::High,
                    title: format!("{context}: {scope}: {bad_level}"),
                    detail: format!(
                        "`{scope}: write` at {context} allows the GITHUB_TOKEN to {desc}. \
                         Only grant if genuinely needed."
                    ),
                    is_warning: level.is_warn(),
                });
            }
        }
    }

    true
}

// ─── secrets: inherit detection ──────────────────────────────────────────────

pub(super) fn check_secrets_inherit(
    unit: &Unit<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    for job in &unit.groups {
        if job.map.get(key_secrets()).and_then(Yaml::as_str) == Some("inherit") {
            let job_label = job.id;
            findings.push(AuditFinding {
                check: Check::SecretsInherit,
                target: None,
                file: unit.file.to_path_buf(),
                severity: Severity::High,
                title: format!(
                    "Reusable workflow call uses `secrets: inherit` in job `{job_label}`"
                ),
                detail: format!(
                    "Job `{job_label}` passes all secrets to a reusable workflow via \
                     `secrets: inherit`. This exposes every repository secret to the called \
                     workflow. Pass only the specific secrets needed instead."
                ),
                is_warning: level.is_warn(),
            });
        }
    }
}

// ─── Checkout persist-credentials detection ──────────────────────────────────

pub(super) fn check_checkout_persist_credentials(
    file: &Path,
    step: &Hash,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let Some(uses) = step.get(key_uses()).and_then(Yaml::as_str) else {
        return;
    };
    if !super::is_checkout_action(uses) {
        return;
    }
    let persist = step
        .get(key_with())
        .and_then(Yaml::as_hash)
        .and_then(|with| with.get(key_persist_credentials()));
    if persist.is_some_and(|v| v.as_bool() == Some(false) || v.as_str() == Some("false")) {
        return;
    }
    findings.push(AuditFinding {
        check: Check::PersistCredentials,
        target: Some("actions/checkout".to_string()),
        file: file.to_path_buf(),
        severity: Severity::Medium,
        title: "actions/checkout persists credentials on disk".to_string(),
        detail: format!(
            "`{uses}` does not set `persist-credentials: false`. The \
             GITHUB_TOKEN is written to `.git/config` and remains accessible to \
             all subsequent steps. Set `persist-credentials: false` to remove it \
             after checkout."
        ),
        is_warning: level.is_warn(),
    });
}

#[cfg(test)]
mod tests {
    use super::super::Severity;
    use super::super::tests_common::run_audit;

    #[test]
    fn does_not_flag_missing_top_level_permissions_when_all_jobs_are_explicit() {
        let findings = run_audit(
            "
on: push
jobs:
  build:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  test:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
",
        );

        assert!(
            !findings
                .iter()
                .any(|finding| finding.title == "Missing top-level permissions block")
        );
    }

    #[test]
    fn flags_missing_top_level_permissions_when_jobs_inherit_defaults() {
        let findings = run_audit(
            "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
",
        );

        assert!(
            findings
                .iter()
                .any(|finding| finding.title == "Missing top-level permissions block")
        );
    }

    #[test]
    fn flags_secrets_inherit() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  deploy:
    uses: org/repo/.github/workflows/deploy.yml@main
    secrets: inherit
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("secrets: inherit"))
        );
    }

    #[test]
    fn no_finding_for_explicit_secrets() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  deploy:
    uses: org/repo/.github/workflows/deploy.yml@main
    secrets:
      TOKEN: ${{ secrets.DEPLOY_TOKEN }}
",
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.title.contains("secrets: inherit"))
        );
    }

    #[test]
    fn flags_checkout_without_persist_credentials_false() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Medium && f.title.contains("persist"))
        );
    }

    #[test]
    fn no_finding_for_checkout_with_persist_false() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
",
        );
        assert!(!findings.iter().any(|f| f.title.contains("persist")));
    }

    #[test]
    fn scopes_a_job_may_need_are_only_reported_at_the_top_level() {
        for scope in [
            "attestations",
            "checks",
            "issues",
            "pages",
            "pull-requests",
            "statuses",
        ] {
            let grant = format!("permissions: {{{scope}: write}}");
            let top = run_audit(&format!("on: push\n{grant}\njobs: {{a: {{steps: []}}}}\n"));
            assert_eq!(top.len(), 1, "{scope}: {top:?}");
            assert_eq!(top[0].severity, Severity::Medium, "{scope}");
            let job = run_audit(&format!(
                "on: push\npermissions: {{}}\njobs:\n  a:\n    {grant}\n    steps: []\n"
            ));
            assert_eq!(job, Vec::new(), "{scope}");
        }
    }

    #[test]
    fn an_empty_permissions_key_counts_as_missing() {
        let findings = run_audit("on: push\npermissions:\njobs: {a: {steps: []}}\n");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].title.contains("Missing top-level permissions"));
    }
}
