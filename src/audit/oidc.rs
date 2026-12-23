//! OIDC trust-policy audit.
//!
//! Given the configured AWS/GCP/Azure trust policies and the workflows in the
//! repository, flag trust policies that accept more identities than the
//! workflows produce.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use yaml_rust2::Yaml;

use crate::oidc::{OidcAcceptance, Survey, Text, TrustPolicies};

use super::{
    AuditFinding, Check, Severity, key_jobs, key_on, key_permissions, key_run, key_steps, key_uses,
};

// ─── Workflow facts ──────────────────────────────────────────────────────────

/// Per-workflow facts relevant to OIDC audit.
#[allow(clippy::struct_excessive_bools)] // trigger/permission flags are inherently boolean
#[derive(Debug, Default)]
struct OidcWorkflowFacts {
    file: PathBuf,
    /// Some job can mint an OIDC token.
    uses_oidc: bool,
    /// Some job mints a token for anything other than Sigstore signing.
    needs_trust_policy: bool,
    /// Triggered by `pull_request` OR `pull_request_target`.
    pr_triggered: bool,
    /// Triggered specifically by `pull_request_target` — the most dangerous
    /// GitHub trigger because it runs in the context of the base repository
    /// with access to secrets, while checking out attacker-controlled code by
    /// default. Tracked separately so we can fire an independent finding
    /// regardless of trust-policy contents.
    pr_target_triggered: bool,
    /// Refs the workflow runs on.
    refs: Vec<RefFilter>,
    /// `environment:` names of the jobs that can mint a token.
    environments: BTreeSet<String>,
}

/// Refs a trigger lets through.
#[derive(Debug, PartialEq, Eq)]
enum RefFilter {
    Exact(String),
    /// Everything that starts with this. A filter such as `v[0-9]+.*` counts as
    /// its literal start, because no cloud provider can express the rest.
    Prefix(String),
}

impl RefFilter {
    fn new(namespace: &str, pattern: &str) -> Self {
        pattern.find(['*', '?', '+', '[']).map_or_else(
            || Self::Exact(format!("{namespace}{pattern}")),
            |end| Self::Prefix(format!("{namespace}{}", &pattern[..end])),
        )
    }

    fn covers(&self, git_ref: &Text) -> bool {
        git_ref.matches(|git_ref| match self {
            Self::Exact(name) => name == git_ref,
            Self::Prefix(prefix) => git_ref.starts_with(prefix),
        })
    }
}

const BRANCHES: &str = "refs/heads/";
const TAGS: &str = "refs/tags/";

/// Action `uses:` references that consume `id-token` for Sigstore Fulcio
/// signing or SLSA provenance attestation, without the version pin.
const SIGSTORE_ACTIONS: &[&str] = &[
    "sigstore/cosign-installer",
    "sigstore/gh-action-sigstore-python",
    "sigstore/sigstore-python",
    "actions/attest",
    "actions/attest-build-provenance",
    "actions/attest-sbom",
];

/// Actions that exchange the `id-token` for credentials of another service.
const FEDERATION_ACTIONS: &[&str] = &[
    "aws-actions/configure-aws-credentials",
    "azure/login",
    "google-github-actions/auth",
    "hashicorp/vault-action",
    "pypa/gh-action-pypi-publish",
    "rust-lang/crates-io-auth-action",
    "rubygems/configure-rubygems-credentials",
];

fn uses_any(uses: &str, actions: &[&str]) -> bool {
    // `owner/repo@ref` → `owner/repo`; also handles `owner/repo/path@ref`.
    let bare = uses.split_once('@').map_or(uses, |(bare, _)| bare);
    actions
        .iter()
        .any(|action| action.eq_ignore_ascii_case(bare))
}

fn extract_facts(file: &Path, doc: &Yaml) -> OidcWorkflowFacts {
    let mut facts = OidcWorkflowFacts {
        file: file.to_path_buf(),
        ..OidcWorkflowFacts::default()
    };
    let Some(map) = doc.as_hash() else {
        return facts;
    };
    if let Some(on) = map.get(key_on()) {
        extract_triggers(on, &mut facts);
    }

    let workflow_grants = permissions_grant_id_token(map.get(key_permissions()));
    let Some(Yaml::Hash(jobs)) = map.get(key_jobs()) else {
        return facts;
    };
    for job in jobs.values().filter_map(Yaml::as_hash) {
        // Job-level permissions replace the workflow's, they do not add to them.
        let grants = job.get(key_permissions()).map_or(workflow_grants, |value| {
            permissions_grant_id_token(Some(value))
        });
        if !grants {
            continue;
        }
        facts.uses_oidc = true;
        facts.needs_trust_policy |= !only_signs_with_sigstore(job);
        let environment = job
            .get(&Yaml::String("environment".to_string()))
            .and_then(|value| value.as_str().or_else(|| value["name"].as_str()));
        facts.environments.extend(environment.map(str::to_string));
    }
    facts
}

/// True if the job's token goes to Sigstore (Fulcio signing, SLSA provenance)
/// and nowhere else. Sigstore has no cloud-side trust policy to audit.
fn only_signs_with_sigstore(job: &yaml_rust2::yaml::Hash) -> bool {
    let steps = job
        .get(key_steps())
        .and_then(Yaml::as_vec)
        .map_or_default(Vec::as_slice);
    let step_uses = |actions: &[&str]| {
        steps
            .iter()
            .filter_map(|step| step.as_hash()?.get(key_uses())?.as_str())
            .any(|uses| uses_any(uses, actions))
    };
    let runs: Vec<&str> = steps
        .iter()
        .filter_map(|step| step.as_hash()?.get(key_run())?.as_str())
        .collect();
    let runs_any = |command: &str| runs.iter().any(|run| run.contains(command));
    (step_uses(SIGSTORE_ACTIONS) || runs_any("cosign "))
        && !step_uses(FEDERATION_ACTIONS)
        && !runs_any("ACTIONS_ID_TOKEN_REQUEST")
}

fn permissions_grant_id_token(value: Option<&Yaml>) -> bool {
    let Some(value) = value else {
        return false;
    };
    value.as_str() == Some("write-all") || value["id-token"].as_str() == Some("write")
}

fn extract_triggers(on: &Yaml, facts: &mut OidcWorkflowFacts) {
    #[allow(clippy::wildcard_enum_match_arm)] // Yaml has many non-string/array/hash variants
    let triggers: Vec<(&str, &Yaml)> = match on {
        Yaml::String(name) => vec![(name, &Yaml::Null)],
        Yaml::Array(names) => names
            .iter()
            .filter_map(|name| Some((name.as_str()?, &Yaml::Null)))
            .collect(),
        Yaml::Hash(map) => map
            .iter()
            .filter_map(|(name, options)| Some((name.as_str()?, options)))
            .collect(),
        _ => Vec::new(),
    };

    let any = |namespace| RefFilter::new(namespace, "*");
    for (name, options) in &triggers {
        match *name {
            "pull_request" => facts.pr_triggered = true,
            "pull_request_target" => {
                facts.pr_triggered = true;
                facts.pr_target_triggered = true;
            }
            "push" => facts.refs.extend(push_refs(options)),
            "release" => facts.refs.push(any(TAGS)),
            "merge_group" => facts
                .refs
                .push(RefFilter::new(BRANCHES, "gh-readonly-queue/*")),
            // The caller decides the ref.
            "workflow_call" | "create" => facts.refs.extend([any(BRANCHES), any(TAGS)]),
            // Scheduled and issue-like events run on the default branch.
            _ => {}
        }
    }
    // A manual run can pick any ref. Next to a filtered `push`, it is a rerun
    // button, not a reason to trust every branch.
    if triggers
        .iter()
        .any(|(name, _)| *name == "workflow_dispatch")
        && !triggers.iter().any(|(name, _)| *name == "push")
    {
        facts.refs.extend([any(BRANCHES), any(TAGS)]);
    }
}

/// Refs a `push` trigger runs on, given its filters.
fn push_refs(options: &Yaml) -> Vec<RefFilter> {
    let patterns = |key: &str| -> Option<Vec<&str>> {
        let value = &options[key];
        value
            .as_vec()
            .map(|list| list.iter().filter_map(Yaml::as_str).collect())
            .or_else(|| value.as_str().map(|single| vec![single]))
    };
    let mut refs = Vec::new();
    let mut filtered = false;
    for (namespace, only, except) in [
        (BRANCHES, "branches", "branches-ignore"),
        (TAGS, "tags", "tags-ignore"),
    ] {
        if let Some(patterns) = patterns(only) {
            filtered = true;
            refs.extend(
                patterns
                    .iter()
                    .filter(|pattern| !pattern.starts_with('!'))
                    .map(|pattern| RefFilter::new(namespace, pattern)),
            );
        } else if patterns(except).is_some() {
            filtered = true;
            refs.push(RefFilter::new(namespace, "*"));
        }
    }
    if !filtered {
        refs.extend([RefFilter::new(BRANCHES, "*"), RefFilter::new(TAGS, "*")]);
    }
    refs
}

// ─── Checks ──────────────────────────────────────────────────────────────────

/// Collects the findings about one trust statement.
struct Reporter<'a> {
    acceptance: &'a OidcAcceptance,
    findings: &'a mut Vec<AuditFinding>,
    is_warning: bool,
}

impl Reporter<'_> {
    fn report(&mut self, severity: Severity, title: &str, detail: &str) {
        let OidcAcceptance {
            provider,
            file,
            location,
            ..
        } = self.acceptance;
        self.findings.push(AuditFinding {
            check: Check::Oidc,
            target: None,
            file: file.clone(),
            severity,
            title: format!("OIDC trust policy ({provider}) {title}"),
            detail: format!(
                "The trust policy at {} ({location}) {detail}",
                file.display()
            ),
            is_warning: self.is_warning,
        });
    }
}

fn check_acceptance(
    acceptance: &OidcAcceptance,
    facts: &[OidcWorkflowFacts],
    findings: &mut Vec<AuditFinding>,
    is_warning: bool,
) {
    let survey = acceptance.survey();
    let mut reporter = Reporter {
        acceptance,
        findings,
        is_warning,
    };
    if survey.any_audience {
        reporter.report(
            Severity::Medium,
            "accepts any audience",
            "does not meaningfully constrain the `aud` claim of GitHub OIDC tokens. Any GitHub \
             Actions workflow that declares `id-token: write` can mint a matching token. Pin `aud` \
             to an exact provider-specific audience string.",
        );
    }
    if let Some(sub) = &survey.any_repo {
        reporter.report(
            Severity::High,
            "accepts any GitHub repository",
            &format!(
                "accepts GitHub OIDC tokens from repositories it does not name, such as one with \
                 `sub` `{sub}`. This grants access to workflows in any repository hosted on \
                 GitHub. Pin `sub` to `repo:your-org/your-repo:...`."
            ),
        );
        return; // every narrower question has the same answer
    }
    if let Some(why) = &survey.not_understood {
        reporter.report(
            Severity::Medium,
            "condition not understood",
            &format!(
                "depends on {why}, which hasp cannot evaluate. The other findings about this \
                 policy may be incomplete. Check by hand which repositories and refs it accepts."
            ),
        );
    }
    if let Some(sub) = &survey.wildcard_repo {
        reporter.report(
            Severity::High,
            "accepts a wildcard repository",
            &format!(
                "accepts OIDC tokens from repositories it does not name, such as one with `sub` \
                 `{sub}`. Any workflow in a matching repository can assume the federated \
                 identity. Pin to a specific `owner/repo`."
            ),
        );
    }
    check_pull_request(&survey, facts, &mut reporter);
    check_refs(&survey, facts, &mut reporter);
    check_environments(&survey, facts, &mut reporter);
}

/// Check: trust policy accepts pull-request tokens.
///
/// * If NO PR-triggered workflow can mint a token, this is a dead entry at
///   best, latent exploit path at worst — flag it.
/// * If a PR-triggered workflow can ALSO mint a token, the situation is
///   materially worse: a PR event can mint a federated identity. Flag it with
///   a louder title.
fn check_pull_request(survey: &Survey, facts: &[OidcWorkflowFacts], reporter: &mut Reporter<'_>) {
    let Some(sub) = &survey.pull_request else {
        return;
    };
    if facts.iter().any(|f| f.uses_oidc && f.pr_triggered) {
        reporter.report(
            Severity::High,
            "accepts PR refs and a PR workflow mints OIDC tokens",
            &format!(
                "accepts `{sub}`, the identity of a pull-request run, AND a \
                 pull-request-triggered workflow in this repository declares `id-token: write`. \
                 This combination lets a pull request assume the federated identity. Exclude \
                 pull requests from the accepted `sub` patterns or remove the PR workflow's \
                 `id-token` permission."
            ),
        );
    } else {
        reporter.report(
            Severity::High,
            "accepts PR refs, but no PR workflow mints OIDC tokens",
            &format!(
                "accepts `{sub}`, the identity of a pull-request run, but no PR-triggered \
                 workflow in this repository declares `id-token: write`. Either this is unused, \
                 or it is an attacker-reachable path waiting to be enabled (most projects don't \
                 want PR events to assume federated identities). Accept only the refs or \
                 environments you deploy from, such as `ref:refs/heads/main`."
            ),
        );
    }
}

/// Check: trust policy accepts refs that no OIDC-minting workflow runs on.
fn check_refs(survey: &Survey, facts: &[OidcWorkflowFacts], reporter: &mut Reporter<'_>) {
    let minting: Vec<_> = facts.iter().filter(|f| f.uses_oidc).collect();
    let unused = survey.wildcard_refs.iter().find(|git_ref| {
        !minting
            .iter()
            .flat_map(|f| &f.refs)
            .any(|filter| filter.covers(git_ref))
    });
    if let Some(git_ref) = unused
        && !minting.is_empty()
    {
        reporter.report(
            Severity::High,
            "accepts refs that no workflow runs on",
            &format!(
                "accepts tokens for refs such as `{git_ref}`, but no OIDC-minting workflow in this \
                 repository runs there. Anyone who can push such a ref can assume the federated \
                 identity. Pin the ref to the branches and tags those workflows run on (e.g. \
                 `ref:refs/heads/main`)."
            ),
        );
    }
}

/// Check: trust policy accepts environments that no workflow uses. A job that
/// names an unknown environment creates it, without any protection rules.
fn check_environments(survey: &Survey, facts: &[OidcWorkflowFacts], reporter: &mut Reporter<'_>) {
    let Some(environment) = survey.wildcard_environments.first() else {
        return;
    };
    // A policy that is open to pull requests and to unnamed refs is not about
    // environments at all.
    if survey.pull_request.is_some() && !survey.wildcard_refs.is_empty() {
        return;
    }
    let declared: BTreeSet<&str> = facts
        .iter()
        .flat_map(|f| &f.environments)
        .map(String::as_str)
        .collect();
    if declared.iter().any(|name| name.contains("${{")) {
        return; // any name may be in use
    }
    if declared.is_empty() {
        reporter.report(
            Severity::Medium,
            "accepts any environment, but no workflow declares one",
            &format!(
                "accepts tokens for environments it does not name, such as `{environment}`, but no \
                 OIDC-minting workflow in this repository uses an `environment:` declaration. The \
                 wildcard expands the exploit surface without a corresponding control. Remove the \
                 environment component or pin to a specific environment name."
            ),
        );
    } else {
        reporter.report(
            Severity::Medium,
            "accepts environments that no workflow uses",
            &format!(
                "accepts tokens for environments it does not name, such as `{environment}`, while \
                 the workflows only use {}. A job can create a new environment, without protection \
                 rules, just by naming it. Name the environments you deploy to.",
                declared
                    .iter()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

/// Check: any workflow with `pull_request_target` AND `id-token: write`.
///
/// This is independent of trust-policy contents — even with a perfectly safe
/// trust policy, the combo is itself a strong red flag because
/// `pull_request_target` runs in the base repo's context (with secrets) while
/// the PR head is attacker-controlled by default.
fn check_pull_request_target_with_oidc(
    facts: &[OidcWorkflowFacts],
    findings: &mut Vec<AuditFinding>,
    is_warning: bool,
) {
    for f in facts {
        if f.pr_target_triggered && f.uses_oidc {
            findings.push(AuditFinding {
                check: Check::Oidc,
                target: None,
                file: f.file.clone(),
                severity: Severity::High,
                title: "pull_request_target with id-token: write".to_string(),
                detail: format!(
                    "Workflow {} is triggered by `pull_request_target` AND grants \
                     `id-token: write`. `pull_request_target` runs with the base \
                     repository's secrets and tokens while the PR head ref is \
                     attacker-controlled, so any code path that checks out or \
                     evaluates the head ref can be made to mint a federated OIDC \
                     token. Either drop `pull_request_target`, drop `id-token: \
                     write`, or guard token issuance behind an explicit \
                     `if:` that excludes fork PRs.",
                    f.file.display(),
                ),
                is_warning,
            });
        }
    }
}

/// Informational: a workflow can mint an OIDC token but no trust policy is
/// configured. We can't audit acceptance breadth without one, so the user
/// should point hasp at the relevant policy files. Always a warning: a service
/// such as `PyPI` has no trust policy file to point at.
fn check_oidc_without_trust_policy(facts: &[OidcWorkflowFacts], findings: &mut Vec<AuditFinding>) {
    let Some(culprit) = facts.iter().find(|f| f.needs_trust_policy) else {
        return;
    };
    findings.push(AuditFinding {
        check: Check::Oidc,
        target: None,
        file: culprit.file.clone(),
        severity: Severity::Medium,
        title: "OIDC trust policy not configured".to_string(),
        detail: "At least one workflow declares `id-token: write` (and does not \
                 appear to use it solely for Sigstore signing or SLSA attestation) \
                 but no OIDC trust policy is configured for hasp to audit. Without \
                 a trust policy hasp cannot detect over-broad acceptance patterns \
                 on the cloud side. Pass `--oidc-policy <provider>:<path>` or add \
                 an `oidc:` section to `.hasp.yml` referencing the AWS/GCP/Azure \
                 trust policy file(s) you deploy to."
            .to_string(),
        is_warning: true,
    });
}

// ─── Entry point ─────────────────────────────────────────────────────────────

pub(crate) fn run(
    docs: &[(PathBuf, Yaml)],
    policies: &TrustPolicies,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    if level.is_off() {
        return;
    }
    let is_warning = level.is_warn();
    let facts: Vec<OidcWorkflowFacts> = docs.iter().map(|(p, d)| extract_facts(p, d)).collect();

    // Fires regardless of whether a trust policy was supplied — the
    // pull_request_target + id-token: write combo is itself dangerous.
    check_pull_request_target_with_oidc(&facts, findings, is_warning);

    // The user asked for these files to be audited, so failing to is a finding.
    for problem in &policies.problems {
        findings.push(AuditFinding {
            check: Check::Oidc,
            target: None,
            file: problem.file.clone(),
            severity: Severity::Medium,
            title: "OIDC trust policy could not be audited".to_string(),
            detail: format!(
                "A configured trust policy was not audited. {}.",
                problem.detail
            ),
            is_warning,
        });
    }
    if policies.acceptances.is_empty() && policies.problems.is_empty() {
        check_oidc_without_trust_policy(&facts, findings);
    }
    for acceptance in &policies.acceptances {
        check_acceptance(acceptance, &facts, findings, is_warning);
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::needless_raw_strings)]
mod tests {
    use super::*;
    use crate::oidc::tests::trust_policies;
    use crate::oidc::{OidcProvider, Problem};
    use crate::policy::CheckLevel;
    use yaml_rust2::YamlLoader;

    fn workflow(name: &str, src: &str) -> (PathBuf, Yaml) {
        let doc = YamlLoader::load_from_str(src).unwrap().remove(0);
        (PathBuf::from(name), doc)
    }

    fn findings_for(docs: &[(PathBuf, Yaml)], policies: &TrustPolicies) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        run(docs, policies, &mut findings, CheckLevel::Deny);
        findings
    }

    /// An AWS policy with a pinned `aud` that accepts this `sub`.
    fn aws(sub: &str) -> TrustPolicies {
        trust_policies(
            OidcProvider::Aws,
            &format!(
                r#"{{"Statement": {{"Effect": "Allow",
                    "Principal": {{"Federated": "token.actions.githubusercontent.com"}},
                    "Condition": {{
                      "StringEquals": {{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}},
                      "StringLike": {{"token.actions.githubusercontent.com:sub": "{sub}"}}}}}}}}"#
            ),
        )
    }

    /// A workflow whose only job can mint a token and has these `steps`.
    fn minting(on: &str, job: &str) -> Vec<(PathBuf, Yaml)> {
        vec![workflow(
            "w.yml",
            &format!("on: {on}\npermissions: {{id-token: write}}\njobs:\n  j: {job}\n"),
        )]
    }

    fn titles(findings: &[AuditFinding]) -> Vec<&str> {
        findings.iter().map(|f| f.title.as_str()).collect()
    }

    #[test]
    fn refs_are_compared_with_the_workflow_triggers() {
        const TITLE: &str = "OIDC trust policy (aws) accepts refs that no workflow runs on";
        for (on, git_ref, flagged) in [
            ("{push: {tags: ['v*']}}", "refs/tags/v*", false),
            ("{push: {tags: ['v[0-9]+.[0-9]+']}}", "refs/tags/v*", false),
            (
                "{push: {branches: ['release/*']}}",
                "refs/heads/release/*",
                false,
            ),
            ("{push: {branches: main}}", "refs/heads/main", false),
            ("push", "refs/heads/*", false),
            ("{push: {paths: [src]}}", "refs/tags/*", false),
            ("workflow_dispatch", "refs/heads/*", false),
            ("[release]", "refs/tags/*", false),
            ("{push: {branches: [main]}}", "*", true),
            ("{push: {branches: main}}", "refs/heads/main*", true),
            (
                "{push: {branches: [main]}, workflow_dispatch: }",
                "refs/heads/*",
                true,
            ),
            ("{push: {tags: ['v*']}}", "refs/tags/*", true),
            ("{push: {tags: ['v*']}}", "refs/heads/v*", true),
            ("{push: {branches: ['a*']}}", "refs/heads/*", true),
            ("[release]", "refs/heads/*", true),
            ("schedule", "refs/heads/*", true),
        ] {
            let findings = findings_for(
                &minting(on, "{steps: []}"),
                &aws(&format!("repo:o/r:ref:{git_ref}")),
            );
            let expected: &[&str] = if flagged { &[TITLE] } else { &[] };
            assert_eq!(titles(&findings), expected, "{on} with {git_ref}");
        }
    }

    #[test]
    fn whole_repo_sub_is_reported_as_open_to_pull_requests() {
        let policies = aws("repo:o/r:*");
        let steps = "{steps: []}";
        let with_pr = findings_for(&minting("pull_request", steps), &policies);
        assert!(
            titles(&with_pr)[0].ends_with("accepts PR refs and a PR workflow mints OIDC tokens"),
            "{with_pr:?}"
        );
        let without = findings_for(&minting("push", steps), &policies);
        assert!(
            titles(&without)[0].ends_with("accepts PR refs, but no PR workflow mints OIDC tokens"),
            "{without:?}"
        );
    }

    #[test]
    fn environment_wildcard_is_compared_with_declared_environments() {
        let policies = aws("repo:o/r:environment:*");
        for (job, title) in [
            (
                "{environment: production, steps: []}",
                Some("accepts environments that no workflow uses"),
            ),
            (
                "{environment: {name: production}, steps: []}",
                Some("accepts environments that no workflow uses"),
            ),
            (
                "{steps: []}",
                Some("accepts any environment, but no workflow declares one"),
            ),
            ("{environment: '${{ inputs.env }}', steps: []}", None),
        ] {
            let findings = findings_for(&minting("push", job), &policies);
            let expected: Vec<String> = title
                .iter()
                .map(|title| format!("OIDC trust policy (aws) {title}"))
                .collect();
            assert_eq!(titles(&findings), expected, "{job}");
        }
    }

    #[test]
    fn unevaluated_policy_and_unusable_file_are_findings() {
        let findings = findings_for(&[], &aws("custom:*"));
        assert_eq!(
            titles(&findings),
            ["OIDC trust policy (aws) condition not understood"]
        );
        let broken = TrustPolicies {
            problems: vec![Problem {
                file: PathBuf::from("trust.json"),
                detail: "trust.json: it is empty".to_string(),
            }],
            ..TrustPolicies::default()
        };
        let findings = findings_for(&minting("push", "{steps: []}"), &broken);
        assert_eq!(
            titles(&findings),
            ["OIDC trust policy could not be audited"]
        );
        assert!(!findings[0].is_warning, "{findings:?}");
    }

    #[test]
    fn advisory_is_a_warning_and_skips_only_sigstore_jobs() {
        let aws_login = "{uses: 'aws-actions/configure-aws-credentials@v4'}";
        for (steps, advised) in [
            ("{uses: 'sigstore/cosign-installer@v3'}, {run: make}", false),
            ("{uses: 'Actions/Attest-Build-Provenance@v2'}", false),
            ("{run: './cosign sign-blob --yes x'}", false),
            ("{run: make}", true),
            ("{uses: 'pypa/gh-action-pypi-publish@v1'}", true),
            (
                "{uses: 'sigstore/cosign-installer@v3'}, {run: 'curl $ACTIONS_ID_TOKEN_REQUEST_URL'}",
                true,
            ),
            (
                &format!("{{uses: 'sigstore/cosign-installer@v3'}}, {aws_login}"),
                true,
            ),
        ] {
            let docs = minting("push", &format!("{{steps: [{steps}]}}"));
            let findings = findings_for(&docs, &TrustPolicies::default());
            let expected: &[&str] = if advised {
                &["OIDC trust policy not configured"]
            } else {
                &[]
            };
            assert_eq!(titles(&findings), expected, "{steps}");
            assert!(findings.iter().all(|f| f.is_warning), "{steps}");
        }
    }

    #[test]
    fn job_permissions_replace_the_workflow_ones() {
        let docs = minting("push", "{permissions: {contents: read}, steps: []}");
        assert_eq!(findings_for(&docs, &TrustPolicies::default()), []);
    }

    #[test]
    fn missing_audience_flags_medium() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": { "StringLike": { "token.actions.githubusercontent.com:sub": "repo:a/b:*" } }
              }]
            }"#,
        );
        let mut findings = Vec::new();
        run(&[], &acc, &mut findings, CheckLevel::Deny);
        assert!(findings.iter().any(|f| f.title.contains("any audience")));
    }

    #[test]
    fn wildcard_repo_flagged_as_high() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:my-org/*:*" }
                }
              }]
            }"#,
        );
        let mut findings = Vec::new();
        run(&[], &acc, &mut findings, CheckLevel::Deny);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("wildcard repository"))
        );
    }

    #[test]
    fn pr_ref_accepted_without_pr_oidc_workflow() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:a/b:ref:refs/pull/*" }
                }
              }]
            }"#,
        );
        let docs = vec![workflow(
            "push.yml",
            r"
on: push
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo deploy
",
        )];
        let mut findings = Vec::new();
        run(&docs, &acc, &mut findings, CheckLevel::Deny);
        assert!(findings.iter().any(|f| f.title.contains("accepts PR refs")));
    }

    #[test]
    fn universal_sub_flagged() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:*:*" }
                }
              }]
            }"#,
        );
        let mut findings = Vec::new();
        run(&[], &acc, &mut findings, CheckLevel::Deny);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("any GitHub repository"))
        );
    }

    #[test]
    fn safe_policy_no_findings() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:my-org/my-repo:ref:refs/heads/main" }
                }
              }]
            }"#,
        );
        let mut findings = Vec::new();
        run(&[], &acc, &mut findings, CheckLevel::Deny);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn pull_request_target_with_id_token_fires_independent_finding() {
        // Trust policy is perfectly safe; the workflow combo alone is the
        // issue.
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:my-org/my-repo:ref:refs/heads/main" }
                }
              }]
            }"#,
        );
        let docs = vec![workflow(
            "pr.yml",
            r"
on:
  pull_request_target:
permissions:
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(&docs, &acc, &mut findings, CheckLevel::Deny);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("pull_request_target")),
            "expected pull_request_target finding, got: {findings:?}"
        );
    }

    #[test]
    fn pull_request_target_job_level_id_token_also_fires() {
        let docs = vec![workflow(
            "pr.yml",
            r"
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(
            &docs,
            &TrustPolicies::default(),
            &mut findings,
            CheckLevel::Deny,
        );
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("pull_request_target")),
            "expected pull_request_target finding, got: {findings:?}"
        );
    }

    #[test]
    fn plain_pull_request_does_not_fire_pr_target_finding() {
        // `pull_request` is much less dangerous than `pull_request_target`;
        // make sure we don't conflate them.
        let docs = vec![workflow(
            "pr.yml",
            r"
on:
  pull_request:
permissions:
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(
            &docs,
            &TrustPolicies::default(),
            &mut findings,
            CheckLevel::Deny,
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.title.contains("pull_request_target")),
            "pull_request must NOT trigger the pull_request_target finding: {findings:?}"
        );
    }

    #[test]
    fn pr_ref_accepted_with_pr_oidc_workflow_still_fires() {
        // Previously this case was short-circuited away. Reinstating it is
        // the whole point of this fix — it's the highest-risk combination.
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": {
                  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
                  "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:a/b:ref:refs/pull/*" }
                }
              }]
            }"#,
        );
        let docs = vec![workflow(
            "pr.yml",
            r"
on:
  pull_request:
permissions:
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(&docs, &acc, &mut findings, CheckLevel::Deny);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("accepts PR refs")
                    && f.title.contains("PR workflow mints")),
            "expected combined PR-refs + PR OIDC finding, got: {findings:?}"
        );
    }

    #[test]
    fn oidc_without_trust_policy_emits_medium_advisory() {
        let docs = vec![workflow(
            "deploy.yml",
            r"
on: push
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(
            &docs,
            &TrustPolicies::default(),
            &mut findings,
            CheckLevel::Deny,
        );
        let advisories: Vec<_> = findings
            .iter()
            .filter(|f| f.title.contains("trust policy not configured"))
            .collect();
        assert_eq!(
            advisories.len(),
            1,
            "expected exactly one advisory, got: {findings:?}"
        );
        assert_eq!(advisories[0].severity, Severity::Medium);
    }

    #[test]
    fn no_oidc_workflow_means_no_advisory() {
        let docs = vec![workflow(
            "build.yml",
            r"
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        )];
        let mut findings = Vec::new();
        run(
            &docs,
            &TrustPolicies::default(),
            &mut findings,
            CheckLevel::Deny,
        );
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn off_level_emits_nothing() {
        let acc = trust_policies(
            OidcProvider::Aws,
            r#"{
              "Statement": [{
                "Effect": "Allow",
                "Principal": { "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com" },
                "Condition": { "StringLike": { "token.actions.githubusercontent.com:sub": "repo:*:*" } }
              }]
            }"#,
        );
        let mut findings = Vec::new();
        run(&[], &acc, &mut findings, CheckLevel::Off);
        assert_eq!(findings, Vec::new());
    }
}
