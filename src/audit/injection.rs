use std::path::Path;
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

use super::context::Group;
use super::expr::{EnvScope, rendered_values};
use super::{
    AuditFinding, Check, Severity, find_expressions, injectable_contexts, key_run, key_uses,
    key_with, step_name,
};

// ─── Expression injection ────────────────────────────────────────────────────

pub(super) fn check_step(
    file: &Path,
    step: &Hash,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let place = format!("Step \"{}\"", step_name(step));
    if let Some(script) = step.get(key_run()).and_then(Yaml::as_str) {
        check_text(
            file,
            &place,
            script,
            Severity::Critical,
            env,
            findings,
            level,
        );
    }
    check_inputs(file, &place, step, env, findings, level);
}

/// Check the `with:` of a job that calls a reusable workflow, which can expand
/// the inputs inside a script of its own.
pub(super) fn check_job_inputs(
    file: &Path,
    job: &Group<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    if job.map.contains_key(key_uses()) {
        let place = format!("Job \"{}\"", job.id);
        // The `env` context does not exist here.
        check_inputs(file, &place, job.map, &EnvScope::default(), findings, level);
    }
}

fn check_inputs(
    file: &Path,
    place: &str,
    holder: &Hash,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let inputs = holder.get(key_with()).and_then(Yaml::as_hash);
    for value in inputs.into_iter().flat_map(|inputs| inputs.values()) {
        if let Some(text) = value.as_str() {
            check_text(file, place, text, Severity::High, env, findings, level);
        }
    }
}

/// The first context in `expression` whose text an attacker can choose.
fn injectable_context(expression: &str, env: &EnvScope<'_>) -> Option<&'static str> {
    env.contexts(expression)
        .into_iter()
        .find(|context| injectable_contexts().contains(context))
}

fn check_text(
    file: &Path,
    place: &str,
    text: &str,
    severity: Severity,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    for expr in find_expressions(text) {
        let Some(context) = injectable_context(expr, env) else {
            continue;
        };
        let trimmed = expr.trim();
        let kind = if severity == Severity::Critical {
            "Script injection"
        } else {
            "Potential injection in action input"
        };
        findings.push(AuditFinding {
            check: Check::ExpressionInjection,
            target: None,
            file: file.to_path_buf(),
            severity,
            title: format!("{kind} via ${{{{ {trimmed} }}}}"),
            detail: format!(
                "{place} uses user-controlled input `${{{{ {trimmed} }}}}`, which \
                 carries `{context}`. Fix: assign it to an env var and \
                 reference as $ENV_VAR instead of ${{{{ }}}} interpolation."
            ),
            is_warning: level.is_warn(),
        });
    }
}

// ─── GITHUB_ENV / GITHUB_PATH write detection ────────────────────────────────

pub(super) fn check_github_env_writes(
    file: &Path,
    step: &Hash,
    env: &EnvScope<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let Some(script) = step.get(key_run()).and_then(Yaml::as_str) else {
        return;
    };
    let targets = [("GITHUB_ENV", "github.env"), ("GITHUB_PATH", "github.path")];
    let Some((target, _)) = targets.into_iter().find(|(variable, context)| {
        reads_variable(script, variable)
            || find_expressions(script)
                .into_iter()
                .flat_map(rendered_values)
                .any(|value| value.is(context))
    }) else {
        return;
    };

    // Check if the write includes attacker-controlled expressions
    let has_injection = find_expressions(script)
        .into_iter()
        .any(|expr| injectable_context(expr, env).is_some());
    let step_name = step_name(step);
    let (severity, detail) = if has_injection {
        (
            Severity::Critical,
            format!(
                "Step \"{step_name}\" writes to `${target}` using attacker-controlled \
                 input. An attacker can inject arbitrary environment variables or PATH \
                 entries, leading to code execution in subsequent steps."
            ),
        )
    } else {
        (
            Severity::Medium,
            format!(
                "Step \"{step_name}\" writes to `${target}`. Writes to GITHUB_ENV \
                 and GITHUB_PATH modify the environment for all subsequent steps in \
                 the job. Ensure no untrusted data flows into these writes."
            ),
        )
    };

    findings.push(AuditFinding {
        check: Check::GithubEnvWrites,
        target: None,
        file: file.to_path_buf(),
        severity,
        title: format!("Dangerous write to ${target}"),
        detail,
        is_warning: level.is_warn(),
    });
}

/// True when a script reads an environment variable, in the syntax of any
/// runner shell: `$X`, `${X}`, `$env:X`, `%X%`, `environ["X"]`, `env.X`. The
/// name alone, as in a sentence, does not count. PowerShell and `cmd` ignore
/// its case.
fn reads_variable(script: &str, name: &str) -> bool {
    let upper = script.to_ascii_uppercase();
    upper.match_indices(name).any(|(start, _)| {
        let next = upper[start + name.len()..].chars().next();
        upper[..start].ends_with(['$', '{', ':', '%', '.', '"', '\''])
            && !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests_common::{check_step, run_audit};
    use super::super::{Check, Severity};

    #[test]
    fn flags_github_env_write_with_injection() {
        let findings = run_audit(
            "
on: pull_request
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - run: echo \"FOO=${{ github.event.pull_request.title }}\" >> $GITHUB_ENV
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Critical && f.title.contains("GITHUB_ENV"))
        );
    }

    #[test]
    fn flags_bracket_index_injection_evasion() {
        // `github.event.issue['title']` is equivalent to the dotted form and
        // must not slip past the substring check via index syntax.
        let findings = run_audit(
            "
on: issues
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo \"${{ github.event.issue['title'] }}\"
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Critical && f.title.contains("Script injection")),
            "bracket-index injection should be flagged: {findings:?}"
        );
    }

    #[test]
    fn flags_uppercase_context_injection_evasion() {
        // GitHub contexts are case-insensitive; `.TITLE` must still be flagged.
        let findings = run_audit(
            "
on: issues
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo \"${{ github.event.issue.TITLE }}\"
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Critical && f.title.contains("Script injection")),
            "uppercase-context injection should be flagged: {findings:?}"
        );
    }

    #[test]
    fn flags_github_env_write_without_injection_as_medium() {
        let findings = run_audit(
            "
on: push
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - run: echo \"FOO=bar\" >> $GITHUB_ENV
",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Medium && f.title.contains("GITHUB_ENV"))
        );
    }

    #[test]
    fn whole_payloads_and_indirect_values_are_injections() {
        for step in [
            "      - run: echo '${{ toJSON(github.event) }}'",
            "      - run: echo '${{ toJSON(github) }}'",
            "      - run: echo '${{ join(github.event.issue.*, 1) }}'",
            "      - env: {T: '${{ github.event.issue.title }}'}\n        run: echo ${{ env.T }}",
        ] {
            let findings = check_step(Check::ExpressionInjection, "issues", step);
            assert_eq!(findings.len(), 1, "{step}");
            assert_eq!(findings[0].severity, Severity::Critical, "{step}");
        }
    }

    #[test]
    fn values_that_cannot_carry_text_are_not_injections() {
        for step in [
            "      - run: echo ${{ contains(github.event.issue.title, 'x') }}",
            "      - run: echo ${{ startsWith(github.head_ref, 'x') && 'a' || 'b' }}",
            "      - run: echo ${{ github.event.issue.title == 'x' }}",
            "      - env: {T: '${{ github.event.issue.title }}'}\n        run: echo \"$T\"",
        ] {
            let findings = check_step(Check::ExpressionInjection, "issues", step);
            assert_eq!(findings, Vec::new(), "{step}");
        }
    }

    #[test]
    fn flags_inputs_of_a_reusable_workflow_call() {
        let findings = run_audit(
            "
on: issues
permissions: {}
jobs:
  call:
    uses: ./.github/workflows/r.yml
    with:
      title: ${{ github.event.issue.title }}
",
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].detail.contains("Job \"call\""));
    }

    #[test]
    #[allow(clippy::literal_string_with_formatting_args)] // PowerShell's `${env:X}`
    fn github_env_is_recognised_in_every_shell() {
        for script in [
            "echo A=b >> \"${GITHUB_ENV}\"",
            "echo A=b >> $GITHUB_ENV",
            "echo b >> ${GITHUB_PATH}",
            "echo A=b >> ${{ github.env }}",
            "'A=b' >> $env:GITHUB_ENV",
            "\"A=b\" | Out-File ${env:github_path} -Append",
            "echo A=b>> %GITHUB_ENV%",
            "open(os.environ['GITHUB_ENV'], 'a')",
        ] {
            let step = format!("      - run: |\n          {script}");
            let findings = check_step(Check::GithubEnvWrites, "push", &step);
            assert_eq!(findings.len(), 1, "{script}");
        }
        for script in [
            "echo the GITHUB_ENV file",
            "echo $GITHUB_ENVIRONMENT",
            "echo '${{ toJSON(github) }}'",
        ] {
            let step = format!("      - run: |\n          {script}");
            let findings = check_step(Check::GithubEnvWrites, "push", &step);
            assert_eq!(findings, Vec::new(), "{script}");
        }
    }
}
