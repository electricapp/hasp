//! OIDC trust-policy parsing and evaluation.
//!
//! Reads cloud provider trust policies (AWS IAM, GCP Workload Identity
//! Federation, Azure federated credentials) and works out which GitHub Actions
//! tokens they accept, so the audit layer can compare that with the workflows
//! that mint them.

use crate::error::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use yaml_rust2::Yaml;

mod aws;
mod azure;
mod gcp;
mod identity;

use identity::{Claim, Hints, Token, Verdict, wildcard_match};
pub(crate) use identity::{Reach, Text};

const MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// Most condition checks to spend on one trust statement. Real policies need a
/// few thousand; the cloud providers cap their size well below this.
const MAX_CHECKS: usize = 20_000_000;

/// GitHub's OIDC issuer host. Shared so the per-provider parsers can't drift.
const GH_ISSUER_HOST: &str = "token.actions.githubusercontent.com";

/// True iff `issuer` is GitHub's OIDC issuer, given as `host[/enterprise]`
/// without a scheme. Tight host match — rejects look-alikes like
/// `token.actions.githubusercontent.com.attacker.com`.
fn is_github_issuer_path(issuer: &str) -> bool {
    let host = issuer.split('/').next().unwrap_or_default();
    host.eq_ignore_ascii_case(GH_ISSUER_HOST)
}

/// Like [`is_github_issuer_path`], for an issuer given as a URL.
fn is_github_issuer(issuer: &str) -> bool {
    let after_scheme = issuer
        .strip_prefix("https://")
        .or_else(|| issuer.strip_prefix("http://"))
        .unwrap_or(issuer);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    // Drop a trailing `:port` (only if it's all ASCII digits).
    let host = authority.rsplit_once(':').map_or(authority, |(h, p)| {
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            authority
        }
    });
    is_github_issuer_path(host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OidcProvider {
    Aws,
    Gcp,
    Azure,
}

impl OidcProvider {
    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aws" => Ok(Self::Aws),
            "gcp" | "google" => Ok(Self::Gcp),
            "azure" | "microsoft" => Ok(Self::Azure),
            other => bail!("Unknown OIDC provider `{other}`: expected aws, gcp, or azure"),
        }
    }
}

impl std::fmt::Display for OidcProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aws => write!(f, "aws"),
            Self::Gcp => write!(f, "gcp"),
            Self::Azure => write!(f, "azure"),
        }
    }
}

/// The conditions one trust statement puts on a token.
#[derive(Debug)]
enum Rules {
    Aws(aws::Grant),
    Gcp(gcp::Provider),
    Azure(azure::Credential),
}

/// One statement of a trust policy that lets GitHub Actions tokens in.
#[derive(Debug)]
pub(crate) struct OidcAcceptance {
    pub(crate) provider: OidcProvider,
    pub(crate) file: PathBuf,
    /// Free-text description of where in the policy this acceptance came from
    /// (statement index, etc.), used in findings.
    pub(crate) location: String,
    rules: Rules,
}

/// Which kinds of token a trust statement accepts. Each `Some` holds the `sub`
/// of a token that got in. If any repo is accepted, only that is reported.
#[derive(Debug, Default)]
pub(crate) struct Survey {
    pub(crate) any_repo: Option<Text>,
    pub(crate) wildcard_repo: Option<Text>,
    pub(crate) pull_request: Option<Text>,
    pub(crate) any_audience: bool,
    /// Accepted refs that no condition names in full.
    pub(crate) wildcard_refs: BTreeSet<Text>,
    /// Accepted environments that no condition names in full.
    pub(crate) wildcard_environments: BTreeSet<Text>,
    /// A part of the policy hasp could not evaluate and that matters.
    pub(crate) not_understood: Option<String>,
}

impl OidcAcceptance {
    fn accepts(&self, token: &Token) -> Verdict<'_> {
        match &self.rules {
            Rules::Aws(grant) => grant.accepts(token),
            Rules::Gcp(provider) => provider.accepts(token),
            Rules::Azure(credential) => credential.accepts(token),
        }
    }

    /// Try the statement on every kind of token its conditions could tell apart.
    pub(crate) fn survey(&self) -> Survey {
        let mut hints = Hints::default();
        let conditions = match &self.rules {
            Rules::Aws(grant) => grant.hints(&mut hints),
            Rules::Gcp(provider) => provider.hints(&mut hints),
            Rules::Azure(credential) => credential.hints(&mut hints),
        };
        // Every wildcard must have let some token in. One that did not either has
        // no effect or accepts something hasp did not think to try.
        let mut unseen = match &self.rules {
            Rules::Aws(grant) => grant.open_patterns(),
            Rules::Gcp(provider) => provider.open_patterns(),
            Rules::Azure(credential) => credential.open_patterns(),
        };
        unseen.retain(|(claim, _)| *claim != "aud"); // reported on its own
        let mut survey = Survey::default();
        let audiences = hints.audiences();
        let checks = hints
            .token_count()
            .saturating_mul(conditions.max(1))
            .saturating_mul(audiences.len());
        if checks > MAX_CHECKS {
            survey.not_understood = Some("the policy, which names too many values".to_string());
            return survey;
        }

        for mut token in hints.tokens() {
            let mut verdict = Verdict::No;
            for audience in &audiences {
                if audience.is_wild() && (survey.any_audience || verdict != Verdict::Yes) {
                    continue;
                }
                token.set_audience(audience);
                let accepted = self.accepts(&token);
                if audience.is_wild() {
                    survey.any_audience |= accepted == Verdict::Yes;
                } else {
                    verdict = verdict.or(accepted);
                }
            }
            if verdict != Verdict::No {
                unseen.retain(|(claim, pattern)| {
                    !matches!(token.claim(claim), Claim::Text(value)
                        if value.matches(|value| wildcard_match(pattern, value)))
                });
            }
            match verdict {
                Verdict::Yes if token.reach == Reach::Anyone => {
                    // Everything else follows from this.
                    return Survey {
                        any_repo: Some(token.sub),
                        any_audience: survey.any_audience,
                        ..Survey::default()
                    };
                }
                Verdict::Yes => survey.record(token),
                Verdict::Unknown(why) => {
                    survey.not_understood.get_or_insert_with(|| why.to_string());
                }
                Verdict::No => {}
            }
        }
        if let Some((claim, pattern)) = unseen.first() {
            survey.not_understood.get_or_insert_with(|| {
                format!(
                    "the `{claim}` pattern `{pattern}`, which matches none of the tokens hasp tries"
                )
            });
        }
        survey
    }
}

impl Survey {
    fn record(&mut self, token: Token) {
        if token.reach == Reach::Wildcard {
            self.wildcard_repo.get_or_insert_with(|| token.sub.clone());
        }
        if let Some(environment) = token.environment {
            // With the ref pinned, the environment does not widen anything.
            if token.wild_environment && token.wild_ref {
                self.wildcard_environments.insert(environment);
            }
        } else if token.pull_request {
            self.pull_request.get_or_insert(token.sub);
        } else if token.wild_ref {
            self.wildcard_refs.insert(token.git_ref);
        }
    }
}

// ─── Loading ─────────────────────────────────────────────────────────────────

/// The configured trust policies.
#[derive(Debug, Default)]
pub(crate) struct TrustPolicies {
    pub(crate) acceptances: Vec<OidcAcceptance>,
    pub(crate) problems: Vec<Problem>,
}

/// A trust policy that was configured but could not be audited.
#[derive(Debug)]
pub(crate) struct Problem {
    pub(crate) file: PathBuf,
    /// The configured path and what went wrong.
    pub(crate) detail: String,
}

/// Load the trust policies from CLI-supplied `--oidc-policy` entries plus the
/// `oidc:` block of the resolved policy, with path-traversal containment
/// enforced relative to the repo root. A file that cannot be used becomes a
/// problem to report, so a typo in one path doesn't block the rest of the scan.
///
/// Canonicalization follows symlinks intentionally — an attacker who can plant
/// a `.hasp.yml` referencing `path: ../../../../etc/passwd` (or a symlink
/// pointing outside) must not be able to read arbitrary files.
pub(crate) fn load_trust_policies(
    cli_policies: &[(String, PathBuf)],
    policy_refs: &[crate::policy::OidcPolicyRef],
    workflow_dir: &Path,
) -> TrustPolicies {
    let repo_root = crate::git_util::find_repo_root(workflow_dir);
    let from_file = policy_refs
        .iter()
        .map(|entry| (entry.provider.clone(), repo_root.join(&entry.path)));
    let mut loaded = TrustPolicies::default();
    for (provider, path) in cli_policies.iter().cloned().chain(from_file) {
        match load_trust_policy(&provider, &path, &repo_root) {
            Ok(acceptances) => loaded.acceptances.extend(acceptances),
            Err(e) => {
                // Findings cannot carry a path with `..`; name the repo instead.
                let climbs = path.components().any(|part| part == Component::ParentDir);
                loaded.problems.push(Problem {
                    file: if climbs {
                        repo_root.clone()
                    } else {
                        path.clone()
                    },
                    detail: format!("{}: {e}", path.display()),
                });
            }
        }
    }
    loaded
}

/// Load and parse one trust policy. It must let at least some GitHub Actions
/// tokens in: anything else means the file or the provider is the wrong one.
fn load_trust_policy(provider: &str, path: &Path, repo_root: &Path) -> Result<Vec<OidcAcceptance>> {
    let provider = OidcProvider::parse(provider)?;
    let root = repo_root
        .canonicalize()
        .context("cannot resolve the repo root")?;
    let path = path
        .canonicalize()
        .context("cannot resolve OIDC policy path")?;
    if !path.starts_with(&root) {
        bail!(
            "it resolves to {}, outside repo root {} — refusing to load (path traversal guard)",
            path.display(),
            root.display()
        );
    }
    let size = std::fs::metadata(&path).context("cannot stat it")?.len();
    if size > MAX_POLICY_BYTES {
        bail!("it is too large ({size} bytes, max {MAX_POLICY_BYTES} bytes)");
    }
    let text = std::fs::read_to_string(&path).context("cannot read it")?;

    // yaml-rust2 parses JSON as a degenerate YAML 1.2 flow document. Route
    // through the alias-bomb guard so a "billion laughs" policy file can't
    // OOM/hang the process at parse time (the size cap doesn't help there).
    let docs = crate::scanner::load_yaml_guarded(&text).context("it is not valid JSON or YAML")?;
    let doc = docs.first().context("it is empty")?;
    let statements = parse(provider, doc)?;
    if statements.is_empty() {
        bail!(
            "it has no {provider} trust statement for GitHub Actions ({GH_ISSUER_HOST}); check \
             the file and the provider"
        );
    }
    Ok(statements
        .into_iter()
        .map(|(location, rules)| OidcAcceptance {
            provider,
            file: path.clone(),
            location,
            rules,
        })
        .collect())
}

/// The statements of `doc` that let GitHub Actions tokens in, with their
/// location in the file.
fn parse(provider: OidcProvider, doc: &Yaml) -> Result<Vec<(String, Rules)>> {
    match provider {
        OidcProvider::Aws => Ok(aws::parse(doc)
            .into_iter()
            .map(|(location, grant)| (location, Rules::Aws(grant)))
            .collect()),
        OidcProvider::Gcp => Ok(gcp::parse(doc)?
            .into_iter()
            .map(|(location, provider)| (location, Rules::Gcp(provider)))
            .collect()),
        OidcProvider::Azure => Ok(azure::parse(doc)
            .into_iter()
            .map(|(location, credential)| (location, Rules::Azure(credential)))
            .collect()),
    }
}

/// Value of `key` in a mapping; `Yaml::Null` counts as absent.
fn field<'a>(value: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    value
        .as_hash()?
        .get(&Yaml::String(key.to_string()))
        .filter(|value| !value.is_null())
}

/// The items of a list, or the value itself as the only item.
fn one_or_many(value: &Yaml) -> &[Yaml] {
    value
        .as_vec()
        .map_or_else(|| std::slice::from_ref(value), Vec::as_slice)
}

/// A scalar or a list of scalars, as strings.
fn strings(value: &Yaml) -> Vec<String> {
    #[allow(clippy::wildcard_enum_match_arm)]
    match value {
        Yaml::Array(items) => items.iter().flat_map(strings).collect(),
        Yaml::String(text) | Yaml::Real(text) => vec![text.clone()],
        Yaml::Integer(number) => vec![number.to_string()],
        Yaml::Boolean(flag) => vec![flag.to_string()],
        _ => Vec::new(),
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The trust policies in `text`, as if loaded from `trust.json`.
    pub(crate) fn trust_policies(provider: OidcProvider, text: &str) -> TrustPolicies {
        let docs = crate::scanner::load_yaml_guarded(text).expect("test policy is valid YAML");
        let acceptances = parse(provider, &docs[0])
            .expect("test policy parses")
            .into_iter()
            .map(|(location, rules)| OidcAcceptance {
                provider,
                file: PathBuf::from("trust.json"),
                location,
                rules,
            })
            .collect();
        TrustPolicies {
            acceptances,
            problems: Vec::new(),
        }
    }

    /// Short names for everything the first statement of a policy lets in, or
    /// `None` if it has no statement for GitHub Actions.
    pub(super) fn lets_in(provider: OidcProvider, text: &str) -> Option<Vec<String>> {
        let policies = trust_policies(provider, text);
        let survey = policies.acceptances.first()?.survey();
        let mut found = Vec::new();
        let mut note = |present: bool, name: &str| {
            if present {
                found.push(name.to_string());
            }
        };
        note(survey.any_audience, "any audience");
        note(survey.any_repo.is_some(), "any repo");
        note(survey.wildcard_repo.is_some(), "other repos");
        note(survey.pull_request.is_some(), "pull requests");
        for name in survey
            .wildcard_refs
            .iter()
            .chain(&survey.wildcard_environments)
        {
            note(true, &name.to_string());
        }
        note(survey.not_understood.is_some(), "?");
        Some(found)
    }

    /// Everything an unrestricted statement for one repo lets in.
    pub(super) const WHOLE_REPO: [&str; 4] = [
        "pull requests",
        "refs/heads/any-name",
        "refs/tags/any-name",
        "any-name",
    ];

    #[test]
    fn parse_provider() {
        assert_eq!(OidcProvider::parse("AWS").expect("aws"), OidcProvider::Aws);
        assert_eq!(
            OidcProvider::parse("google").expect("gcp"),
            OidcProvider::Gcp
        );
        assert_eq!(
            OidcProvider::parse("azure").expect("azure"),
            OidcProvider::Azure
        );
        OidcProvider::parse("aliyun").expect_err("unknown provider");
    }

    #[test]
    fn issuer_host_must_match_exactly() {
        for good in [
            "https://token.actions.githubusercontent.com",
            "https://token.actions.githubusercontent.com:443/",
            "https://token.actions.githubusercontent.com/my-enterprise",
        ] {
            assert!(is_github_issuer(good), "{good}");
        }
        for bad in [
            "https://token.actions.githubusercontent.com.attacker.com",
            "https://evil.token.actions.githubusercontent.com",
            "https://gitlab.com/token.actions.githubusercontent.com",
        ] {
            assert!(!is_github_issuer(bad), "{bad}");
        }
    }

    #[test]
    fn oversized_statement_is_not_reported_as_clean() {
        let subs: Vec<String> = (0..20_000)
            .map(|n| format!("\"repo:org/r{n}:ref:refs/heads/b{n}\""))
            .collect();
        let policy = format!(
            "{{\"Statement\": {{\"Effect\": \"Allow\", \"Principal\": {{\"Federated\": \
             \"{GH_ISSUER_HOST}\"}}, \"Condition\": {{\"StringLike\": \
             {{\"{GH_ISSUER_HOST}:sub\": [{}]}}}}}}}}",
            subs.join(",")
        );
        assert_eq!(
            lets_in(OidcProvider::Aws, &policy),
            Some(vec!["?".to_string()])
        );
    }
}
