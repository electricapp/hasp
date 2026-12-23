mod drift;
mod parse;
mod suppress;

pub(crate) use drift::drift_since;
pub(crate) use suppress::Suppressed;

use crate::audit::{AuditFinding, Check, TrustLists};
use crate::error::{Context, Result, bail};
use std::path::{Path, PathBuf};
use suppress::Suppression;

// ─── Check level ─────────────────────────────────────────────────────────────

/// Ordered from strictest to weakest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CheckLevel {
    Deny,
    Warn,
    Off,
}

impl CheckLevel {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "deny" => Ok(Self::Deny),
            "warn" => Ok(Self::Warn),
            "off" => Ok(Self::Off),
            other => bail!("Invalid check level `{other}`: expected deny, warn, or off"),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }

    pub(crate) const fn is_off(self) -> bool {
        matches!(self, Self::Off)
    }

    pub(crate) const fn is_warn(self) -> bool {
        matches!(self, Self::Warn)
    }
}

// ─── Pin policy ──────────────────────────────────────────────────────────────

/// Ordered from strictest to weakest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PinPolicy {
    Deny,
    Warn,
    Off,
}

impl PinPolicy {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "deny" => Ok(Self::Deny),
            "warn" => Ok(Self::Warn),
            "off" => Ok(Self::Off),
            other => bail!("Invalid pin policy `{other}`: expected deny, warn, or off"),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }
}

// ─── Check configuration ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub(crate) struct ProvenanceCheckConfig {
    pub(crate) reachability: CheckLevel,
    pub(crate) signatures: CheckLevel,
    pub(crate) fresh_commit: CheckLevel,
    pub(crate) tag_age_gap: CheckLevel,
    pub(crate) repo_reputation: CheckLevel,
    pub(crate) recent_repo: CheckLevel,
    pub(crate) transitive: CheckLevel,
    pub(crate) hidden_execution: CheckLevel,
    pub(crate) slsa_attestation: CheckLevel,
}

impl Default for ProvenanceCheckConfig {
    fn default() -> Self {
        Self {
            reachability: CheckLevel::Deny,
            signatures: CheckLevel::Warn,
            fresh_commit: CheckLevel::Warn,
            tag_age_gap: CheckLevel::Deny,
            repo_reputation: CheckLevel::Warn,
            recent_repo: CheckLevel::Deny,
            transitive: CheckLevel::Deny,
            hidden_execution: CheckLevel::Deny,
            // Default Warn: when the SLSA audit is enabled, a missing
            // attestation for a known-good action (like actions/checkout)
            // should warn, not block — many actions haven't adopted SLSA yet.
            slsa_attestation: CheckLevel::Warn,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CheckConfig {
    pub(crate) expression_injection: CheckLevel,
    pub(crate) permissions: CheckLevel,
    pub(crate) secret_exposure: CheckLevel,
    pub(crate) privileged_triggers: CheckLevel,
    pub(crate) github_env_writes: CheckLevel,
    pub(crate) secrets_inherit: CheckLevel,
    pub(crate) contains_bypass: CheckLevel,
    pub(crate) persist_credentials: CheckLevel,
    pub(crate) typosquatting: CheckLevel,
    pub(crate) untrusted_sources: CheckLevel,
    pub(crate) cross_workflow: CheckLevel,
    pub(crate) oidc: CheckLevel,
    pub(crate) external_artifacts: CheckLevel,
    pub(crate) provenance: ProvenanceCheckConfig,
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self {
            expression_injection: CheckLevel::Deny,
            permissions: CheckLevel::Deny,
            secret_exposure: CheckLevel::Deny,
            privileged_triggers: CheckLevel::Deny,
            github_env_writes: CheckLevel::Deny,
            secrets_inherit: CheckLevel::Deny,
            contains_bypass: CheckLevel::Deny,
            persist_credentials: CheckLevel::Warn,
            typosquatting: CheckLevel::Deny,
            untrusted_sources: CheckLevel::Warn,
            cross_workflow: CheckLevel::Deny,
            oidc: CheckLevel::Deny,
            external_artifacts: CheckLevel::Deny,
            provenance: ProvenanceCheckConfig::default(),
        }
    }
}

impl CheckConfig {
    const fn slot(&mut self, check: Check) -> &mut CheckLevel {
        match check {
            Check::ExpressionInjection => &mut self.expression_injection,
            Check::Permissions => &mut self.permissions,
            Check::SecretExposure => &mut self.secret_exposure,
            Check::PrivilegedTriggers => &mut self.privileged_triggers,
            Check::GithubEnvWrites => &mut self.github_env_writes,
            Check::SecretsInherit => &mut self.secrets_inherit,
            Check::ContainsBypass => &mut self.contains_bypass,
            Check::PersistCredentials => &mut self.persist_credentials,
            Check::Typosquatting => &mut self.typosquatting,
            Check::UntrustedSources => &mut self.untrusted_sources,
            Check::CrossWorkflow => &mut self.cross_workflow,
            Check::Oidc => &mut self.oidc,
            Check::ExternalArtifacts => &mut self.external_artifacts,
            Check::Reachability => &mut self.provenance.reachability,
            Check::Signatures => &mut self.provenance.signatures,
            Check::FreshCommit => &mut self.provenance.fresh_commit,
            Check::TagAgeGap => &mut self.provenance.tag_age_gap,
            Check::RepoReputation => &mut self.provenance.repo_reputation,
            Check::RecentRepo => &mut self.provenance.recent_repo,
            Check::Transitive => &mut self.provenance.transitive,
            Check::HiddenExecution => &mut self.provenance.hidden_execution,
            Check::SlsaAttestation => &mut self.provenance.slsa_attestation,
        }
    }

    fn level(&self, check: Check) -> CheckLevel {
        *self.clone().slot(check)
    }

    const fn set(&mut self, check: Check, level: CheckLevel) {
        *self.slot(check) = level;
    }
}

/// Checks that live under `checks.provenance` in the policy file.
const fn is_provenance(check: Check) -> bool {
    matches!(
        check,
        Check::Reachability
            | Check::Signatures
            | Check::FreshCommit
            | Check::TagAgeGap
            | Check::RepoReputation
            | Check::RecentRepo
            | Check::Transitive
            | Check::HiddenExecution
            | Check::SlsaAttestation
    )
}

// ─── Trust configuration ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListMode {
    Extend,
    Replace,
}

impl ListMode {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "extend" => Ok(Self::Extend),
            "replace" => Ok(Self::Replace),
            other => bail!("Invalid list mode `{other}`: expected extend or replace"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ListOverride {
    pub(crate) mode: ListMode,
    pub(crate) list: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TrustConfig {
    pub(crate) owners: Option<ListOverride>,
    pub(crate) privileged_actions: Option<ListOverride>,
    pub(crate) high_impact_secrets: Option<ListOverride>,
}

// ─── Per-action rules ────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ActionOverride {
    pattern: String,
    pin: Option<PinPolicy>,
    min_sha_age: Option<i64>,
    checks: Vec<(Check, CheckLevel)>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedPolicy {
    pub(crate) pin: PinPolicy,
    pub(crate) min_sha_age_seconds: Option<i64>,
    pub(crate) security_action_min_sha_age_seconds: Option<i64>,
    /// Level for commits younger than those ages. An age given on the command
    /// line is a requirement, even where the rest of `fresh-commit` only warns.
    pub(crate) min_age_level: CheckLevel,
    pub(crate) checks: CheckConfig,
}

// ─── Policy ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OidcPolicyRef {
    pub(crate) provider: String,
    pub(crate) path: PathBuf,
}

/// What the command line asked for. The policy file can be stricter than this,
/// never weaker.
#[derive(Debug, Clone, Copy, Default)]
struct CliFloor {
    strict: bool,
    paranoid: bool,
    min_sha_age_seconds: Option<i64>,
    security_action_min_sha_age_seconds: Option<i64>,
}

impl CliFloor {
    const fn sets_min_age(self) -> bool {
        self.min_sha_age_seconds.is_some() || self.security_action_min_sha_age_seconds.is_some()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub(crate) pin: PinPolicy,
    pub(crate) min_sha_age_seconds: Option<i64>,
    pub(crate) security_action_min_sha_age_seconds: Option<i64>,
    pub(crate) max_transitive_depth: Option<u8>,
    pub(crate) checks: CheckConfig,
    pub(crate) trust: TrustConfig,
    pub(crate) oidc_policies: Vec<OidcPolicyRef>,
    actions: Vec<ActionOverride>,
    suppressions: Vec<Suppression>,
    cli: CliFloor,
    /// Where the policy file is, or would be if the repo had one. `None` with
    /// `--no-policy`.
    path: Option<PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            pin: PinPolicy::Deny,
            min_sha_age_seconds: None,
            security_action_min_sha_age_seconds: None,
            max_transitive_depth: None,
            checks: CheckConfig::default(),
            trust: TrustConfig::default(),
            oidc_policies: Vec::new(),
            actions: Vec::new(),
            suppressions: Vec::new(),
            cli: CliFloor::default(),
            path: None,
        }
    }
}

impl Policy {
    /// Maximum policy file size (1 MiB).
    const MAX_POLICY_SIZE: u64 = 1024 * 1024;

    /// Try to load `.hasp.yml` from the given directory. Returns `None` if the
    /// file does not exist.
    pub(crate) fn load(dir: &Path) -> Result<Option<Self>> {
        let path = Self::policy_path(dir);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Self::load_from(&path).map(Some),
        }
    }

    /// Load from an explicit path.
    pub(crate) fn load_from(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)
            .context(format!("Failed to read metadata for {}", path.display()))?;
        if meta.len() > Self::MAX_POLICY_SIZE {
            bail!(
                "Policy file {} is too large ({} bytes, max {} bytes)",
                path.display(),
                meta.len(),
                Self::MAX_POLICY_SIZE
            );
        }
        let text =
            std::fs::read_to_string(path).context(format!("Failed to read {}", path.display()))?;
        Self::parse(&text, path)
    }

    fn parse(text: &str, path: &Path) -> Result<Self> {
        let docs = crate::scanner::load_yaml_guarded(text)
            .context(format!("Invalid YAML in {}", path.display()))?;
        let [doc] = docs.as_slice() else {
            bail!(
                "Expected one YAML document in {}, found {}",
                path.display(),
                docs.len()
            );
        };
        parse::parse_policy(doc).context(format!("Invalid policy {}", path.display()))
    }

    /// The first `actions:` rule that covers `target` (`owner/repo[/path]`).
    fn rule_for(&self, target: &str) -> Option<&ActionOverride> {
        self.actions
            .iter()
            .find(|rule| covers(&rule.pattern, target))
    }

    /// Resolve the effective policy for a specific action (owner/repo).
    pub(crate) fn resolve_for_action(
        &self,
        owner: &str,
        repo: &str,
        path: Option<&str>,
    ) -> ResolvedPolicy {
        self.resolve_target(&path.map_or_else(
            || format!("{owner}/{repo}"),
            |p| format!("{owner}/{repo}/{p}"),
        ))
    }

    fn resolve_target(&self, target: &str) -> ResolvedPolicy {
        self.resolve_rule(self.rule_for(target))
    }

    /// The global settings with `rule` applied, as far as the command line lets
    /// a rule lower them.
    fn resolve_rule(&self, rule: Option<&ActionOverride>) -> ResolvedPolicy {
        let mut resolved = ResolvedPolicy {
            pin: self.pin,
            min_sha_age_seconds: self.min_sha_age_seconds,
            security_action_min_sha_age_seconds: self.security_action_min_sha_age_seconds,
            min_age_level: CheckLevel::Deny,
            checks: self.checks.clone(),
        };
        if let Some(rule) = rule {
            self.apply_rule(rule, &mut resolved);
        }
        if !self.cli.paranoid && !self.cli.sets_min_age() {
            resolved.min_age_level = resolved.checks.level(Check::FreshCommit);
        }
        resolved
    }

    fn apply_rule(&self, rule: &ActionOverride, resolved: &mut ResolvedPolicy) {
        let (pin_floor, age_floor) = if self.cli.paranoid {
            (self.pin, self.min_sha_age_seconds)
        } else {
            (PinPolicy::Off, self.cli.min_sha_age_seconds)
        };
        if let Some(pin) = rule.pin {
            resolved.pin = if self.cli.strict {
                PinPolicy::Deny
            } else {
                pin.min(pin_floor)
            };
        }
        if rule.min_sha_age.is_some() {
            resolved.min_sha_age_seconds = rule.min_sha_age.max(age_floor);
        }
        if !self.cli.paranoid {
            for (check, level) in &rule.checks {
                resolved.checks.set(*check, *level);
            }
        }
    }

    /// The levels to run the audits at: the global ones, plus every check that
    /// is off globally but switched on by some `actions:` rule. Findings then
    /// get their real level in [`Policy::apply_to_findings`].
    pub(crate) fn scan_checks(&self) -> CheckConfig {
        let mut checks = self.checks.clone();
        for (check, level) in self.actions.iter().flat_map(|rule| &rule.checks) {
            if !level.is_off() && checks.slot(*check).is_off() {
                checks.set(*check, *level);
            }
        }
        checks
    }

    /// Give each finding the level its action's rule asks for, drop the ones
    /// that are off, then drop the ones an `ignore:` entry covers.
    ///
    /// With `paranoid`, entries that would hide a whole check are refused and
    /// every entry that is used is listed in the notes.
    pub(crate) fn apply_to_findings(
        &self,
        findings: &mut Vec<AuditFinding>,
        repo_root: &Path,
        paranoid: bool,
    ) -> Suppressed {
        findings.retain_mut(|finding| self.apply_action_level(finding));
        suppress::apply(&self.suppressions, findings, repo_root, paranoid)
    }

    /// Returns false if the finding's check is off for its action.
    fn apply_action_level(&self, finding: &mut AuditFinding) -> bool {
        // `min_age_level` has already settled the level of an age finding.
        if self.cli.paranoid || (finding.check == Check::FreshCommit && self.cli.sets_min_age()) {
            return true;
        }
        let rule_level = finding
            .target
            .as_deref()
            .and_then(|target| self.rule_for(target))
            .and_then(|rule| {
                let levels = rule.checks.iter();
                levels
                    .rev()
                    .find_map(|(check, level)| (*check == finding.check).then_some(*level))
            });
        if let Some(level) = rule_level {
            finding.is_warning = level.is_warn();
        }
        !rule_level
            .unwrap_or_else(|| self.checks.level(finding.check))
            .is_off()
    }

    /// What each `actions:` rule lowers below the global settings, one line per
    /// rule that lowers anything.
    pub(crate) fn weakening_rules(&self) -> Vec<String> {
        let global = self.resolve_rule(None);
        self.actions
            .iter()
            .filter_map(|rule| {
                let lowered = drift::weakenings(&global, &self.resolve_rule(Some(rule)));
                (!lowered.is_empty()).then(|| {
                    format!(
                        "policy rule `{}` is weaker than the global settings: {}",
                        rule.pattern,
                        lowered.join(", ")
                    )
                })
            })
            .collect()
    }

    /// Compute effective list by composing policy overrides with built-in values.
    fn effective_list(override_cfg: Option<&ListOverride>, builtin: &[String]) -> Vec<String> {
        override_cfg.map_or_else(
            || builtin.to_vec(),
            |lo| match lo.mode {
                ListMode::Extend => {
                    let mut list: Vec<String> = builtin.to_vec();
                    for item in &lo.list {
                        if !list
                            .iter()
                            .any(|existing| existing.eq_ignore_ascii_case(item))
                        {
                            list.push(item.to_lowercase());
                        }
                    }
                    list
                }
                ListMode::Replace => lo.list.iter().map(|s| s.to_lowercase()).collect(),
            },
        )
    }

    /// The built-in trust lists with this policy's `trust:` section applied.
    pub(crate) fn trust_lists(&self) -> TrustLists {
        let builtin = TrustLists::builtin();
        TrustLists {
            owners: Self::effective_list(self.trust.owners.as_ref(), &builtin.owners),
            privileged_actions: Self::effective_list(
                self.trust.privileged_actions.as_ref(),
                &builtin.privileged_actions,
            ),
            high_impact_secrets: Self::effective_list(
                self.trust.high_impact_secrets.as_ref(),
                &builtin.high_impact_secrets,
            ),
        }
    }

    /// Merge CLI flags into the policy (most restrictive wins).
    pub(crate) fn merge_cli(&mut self, args: &crate::cli::Args) {
        self.apply_floor(CliFloor {
            strict: args.strict,
            paranoid: args.paranoid,
            min_sha_age_seconds: args.min_sha_age_seconds,
            security_action_min_sha_age_seconds: args.security_action_min_sha_age_seconds,
        });
    }

    fn apply_floor(&mut self, cli: CliFloor) {
        self.cli = cli;
        if cli.strict {
            self.pin = PinPolicy::Deny;
        }
        if cli.paranoid {
            for check in Check::ALL {
                self.checks.set(*check, CheckLevel::Deny);
            }
            self.min_sha_age_seconds.get_or_insert(48 * 60 * 60);
            self.security_action_min_sha_age_seconds
                .get_or_insert(30 * 24 * 60 * 60);
        }
        self.min_sha_age_seconds = self.min_sha_age_seconds.max(cli.min_sha_age_seconds);
        self.security_action_min_sha_age_seconds = self
            .security_action_min_sha_age_seconds
            .max(cli.security_action_min_sha_age_seconds);
    }

    /// Returns true if any check is not `Off`, globally or for some action.
    pub(crate) fn has_any_enabled_check(&self) -> bool {
        let checks = self.scan_checks();
        Check::ALL
            .iter()
            .any(|check| !checks.level(*check).is_off())
    }

    /// Returns true if any provenance check is enabled, globally or for some
    /// action.
    pub(crate) fn has_any_provenance_check(&self) -> bool {
        let checks = self.scan_checks();
        Check::ALL
            .iter()
            .any(|check| is_provenance(*check) && !checks.level(*check).is_off())
    }

    /// Returns true if any `ignore:` entry hides a whole check: it names
    /// neither a specific action nor a specific file.
    pub(crate) fn has_broad_suppressions(&self) -> bool {
        self.suppressions.iter().any(Suppression::is_broad)
    }

    /// Path to the policy file of the repo rooted at `dir`.
    pub(crate) fn policy_path(dir: &Path) -> PathBuf {
        dir.join(".hasp.yml")
    }

    /// Resolve the effective policy for a CLI invocation. The policy is the
    /// `--policy` file, or `.hasp.yml` at the root of the repo that contains
    /// `canonical_dir`, or the built-in defaults; the CLI flags are merged in
    /// every case. Returns `(policy, loaded_path)` where `loaded_path` is `None`
    /// when no policy file was used.
    ///
    /// This is the single source of truth for both the launcher (`main`)
    /// and `hasp diff`; the caller decides whether to emit any user-facing
    /// messages about where the policy came from.
    pub(crate) fn resolve(
        args: &crate::cli::Args,
        canonical_dir: &Path,
    ) -> Result<(Self, Option<PathBuf>)> {
        let mut path = None;
        let loaded = if args.no_policy {
            None
        } else if let Some(explicit) = &args.policy_path {
            let canonical = explicit
                .canonicalize()
                .context(format!("Cannot resolve policy path {}", explicit.display()))?;
            let policy = Self::load_from(&canonical)?;
            path = Some(canonical);
            Some(policy)
        } else {
            let root = crate::git_util::find_repo_root(canonical_dir);
            path = Some(Self::policy_path(&root));
            Self::load(&root)?
        };
        let loaded_path = loaded.is_some().then(|| path.clone()).flatten();
        let mut policy = loaded.unwrap_or_default();
        policy.path = path;
        policy.merge_cli(args);
        Ok((policy, loaded_path))
    }

    /// `.hasp.yml` files between `canonical_dir` and the repo root. They are
    /// not read: a rule that protects `/.hasp.yml` would not cover them.
    pub(crate) fn nested_files(canonical_dir: &Path) -> Vec<PathBuf> {
        let root = crate::git_util::find_repo_root(canonical_dir);
        canonical_dir
            .ancestors()
            .take_while(|dir| *dir != root)
            .map(Self::policy_path)
            .filter(|path| path.symlink_metadata().is_ok())
            .collect()
    }
}

// ─── Pattern matching ────────────────────────────────────────────────────────

/// Simple glob matching: `*` matches any characters within a segment (no `/`
/// crossing). The match is case-insensitive. Patterns are expected to be
/// pre-lowercased at parse time; only the target is lowercased here.
fn glob_match(pattern: &str, target: &str) -> bool {
    glob_match_inner(pattern.as_bytes(), target.to_lowercase().as_bytes())
}

const fn glob_match_inner(pattern: &[u8], target: &[u8]) -> bool {
    let mut pat_idx = 0;
    let mut tgt_idx = 0;
    let mut saved_pat = usize::MAX;
    let mut saved_tgt = 0;

    while tgt_idx < target.len() {
        if pat_idx < pattern.len() && pattern[pat_idx] == b'*' {
            saved_pat = pat_idx;
            saved_tgt = tgt_idx;
            pat_idx += 1;
        } else if pat_idx < pattern.len() && pattern[pat_idx] == target[tgt_idx] {
            pat_idx += 1;
            tgt_idx += 1;
        } else if saved_pat != usize::MAX && target[saved_tgt] != b'/' {
            pat_idx = saved_pat + 1;
            saved_tgt += 1;
            tgt_idx = saved_tgt;
        } else {
            return false;
        }
    }

    while pat_idx < pattern.len() && pattern[pat_idx] == b'*' {
        pat_idx += 1;
    }

    pat_idx == pattern.len()
}

/// `*`, `*/*` and the like: every action.
fn is_match_all(pattern: &str) -> bool {
    pattern.bytes().all(|byte| matches!(byte, b'*' | b'/'))
}

/// True if a `match:` pattern covers the action `target`. A pattern for a repo
/// also covers the actions in its subdirectories.
fn covers(pattern: &str, target: &str) -> bool {
    is_match_all(pattern)
        || glob_match(pattern, target)
        || (pattern.matches('/').count() == 1
            && target
                .match_indices('/')
                .nth(1)
                .is_some_and(|(end, _)| glob_match(pattern, &target[..end])))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::parse::parse_duration;
    use super::*;

    #[test]
    fn glob_matches_exact() {
        assert!(glob_match("actions/checkout", "actions/checkout"));
        assert!(!glob_match("actions/checkout", "actions/setup-node"));
    }

    #[test]
    fn glob_matches_wildcard() {
        assert!(glob_match("my-org/*", "my-org/deploy-action"));
        assert!(glob_match("my-org/*", "my-org/anything"));
        assert!(!glob_match("my-org/*", "other-org/deploy-action"));
    }

    #[test]
    fn glob_is_case_insensitive_on_target() {
        // Patterns are expected pre-lowercased; only the target is lowercased.
        assert!(glob_match("actions/checkout", "Actions/Checkout"));
        assert!(glob_match("my-org/*", "MY-ORG/Deploy"));
    }

    #[test]
    fn glob_star_does_not_cross_slash() {
        assert!(!glob_match("*", "anything/here"));
        assert!(glob_match("*/*", "a/b"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("*", "a/b/c"));
    }

    #[test]
    fn parse_minimal_policy() {
        let yaml = "version: 1\npin: warn\n";
        let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse failed");
        assert_eq!(policy.pin, PinPolicy::Warn);
    }

    #[test]
    fn parse_full_policy() {
        let yaml = r#"
version: 1
pin: deny
min-sha-age: 48h
security-action-min-sha-age: 30d
checks:
  expression-injection: deny
  permissions: deny
  secret-exposure: deny
  privileged-triggers: deny
  github-env-writes: deny
  secrets-inherit: deny
  contains-bypass: deny
  persist-credentials: warn
  typosquatting: deny
  untrusted-sources: warn
  provenance:
    reachability: deny
    signatures: warn
    fresh-commit: warn
    tag-age-gap: deny
    repo-reputation: warn
    recent-repo: deny
    transitive: deny
    hidden-execution: deny
trust:
  owners:
    mode: extend
    list: [my-org]
  privileged-actions:
    mode: extend
    list: [my-org/deploy-action]
  high-impact-secrets:
    mode: extend
    list: [MY_CUSTOM_TOKEN]
actions:
  - match: "my-org/*"
    pin: warn
    min-sha-age: 0s
    checks:
      untrusted-sources: off
  - match: "actions/checkout"
    checks:
      persist-credentials: off
ignore:
  - check: persist-credentials
    match: "actions/checkout"
    reason: "v4 cleans up in post-step"
  - check: expression-injection
    match: "*"
    file: ".github/workflows/label-sync.yml"
    reason: "Schedule-only trigger"
"#;
        let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse failed");
        assert_eq!(policy.pin, PinPolicy::Deny);
        assert_eq!(policy.min_sha_age_seconds, Some(172_800));
        assert_eq!(policy.security_action_min_sha_age_seconds, Some(2_592_000));
        assert_eq!(policy.checks.persist_credentials, CheckLevel::Warn);
        assert_eq!(policy.checks.untrusted_sources, CheckLevel::Warn);
        assert_eq!(policy.checks.provenance.reachability, CheckLevel::Deny);
        assert_eq!(
            policy.trust.owners.as_ref().map(|o| o.mode),
            Some(ListMode::Extend)
        );
        assert_eq!(policy.actions.len(), 2);
        assert_eq!(policy.suppressions.len(), 2);
    }

    #[test]
    fn resolve_action_override_first_match_wins() {
        let yaml = r#"
version: 1
checks:
  untrusted-sources: deny
actions:
  - match: "my-org/*"
    checks:
      untrusted-sources: off
  - match: "my-org/special"
    checks:
      untrusted-sources: warn
"#;
        let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse failed");
        let resolved = policy.resolve_for_action("my-org", "special", None);
        // First match wins: my-org/* matches before my-org/special
        assert_eq!(resolved.checks.untrusted_sources, CheckLevel::Off);
    }

    #[test]
    fn resolve_action_no_match_inherits_global() {
        let yaml = r#"
version: 1
checks:
  persist-credentials: warn
actions:
  - match: "my-org/*"
    checks:
      persist-credentials: off
"#;
        let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse failed");
        let resolved = policy.resolve_for_action("other-org", "something", None);
        assert_eq!(resolved.checks.persist_credentials, CheckLevel::Warn);
    }

    #[test]
    fn effective_list_extend() {
        let builtin = vec!["builtin".to_string()];
        let override_cfg = ListOverride {
            mode: ListMode::Extend,
            list: vec!["extra".to_string()],
        };
        let result = Policy::effective_list(Some(&override_cfg), &builtin);
        assert_eq!(result, vec!["builtin".to_string(), "extra".to_string()]);
    }

    #[test]
    fn effective_list_replace() {
        let builtin = vec!["builtin".to_string()];
        let override_cfg = ListOverride {
            mode: ListMode::Replace,
            list: vec!["only-this".to_string()],
        };
        let result = Policy::effective_list(Some(&override_cfg), &builtin);
        assert_eq!(result, vec!["only-this".to_string()]);
    }

    #[test]
    fn effective_list_no_override() {
        let builtin = vec!["builtin".to_string()];
        let result = Policy::effective_list(None, &builtin);
        assert_eq!(result, vec!["builtin".to_string()]);
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("0").expect("parse"), 0);
        assert_eq!(parse_duration("null").expect("parse"), 0);
        assert_eq!(parse_duration("48h").expect("parse"), 172_800);
        assert_eq!(parse_duration("30d").expect("parse"), 2_592_000);
        assert_eq!(parse_duration("0s").expect("parse"), 0);
    }

    #[test]
    fn rejects_unknown_version() {
        let yaml = "version: 99\n";
        let err = Policy::parse(yaml, Path::new("test.yml")).unwrap_err();
        assert!(err.to_string().contains("Unsupported policy version"));
    }

    #[test]
    fn rejects_unknown_check() {
        let yaml = "version: 1\nchecks:\n  made-up-check: deny\n";
        let err = Policy::parse(yaml, Path::new("test.yml")).unwrap_err();
        assert!(err.to_string().contains("Unknown check"));
    }

    fn parsed(yaml: &str) -> Policy {
        Policy::parse(&format!("version: 1\n{yaml}"), Path::new("test.yml")).expect("parse")
    }

    #[test]
    fn typos_and_wrong_types_are_errors() {
        for (yaml, expected) in [
            ("pin: [deny]", "`pin` in `policy` must be a string"),
            ("min-sha-age: 48", "must be a duration with a unit"),
            (
                "security-action-min-sha-age: 3600",
                "must be a duration with a unit",
            ),
            ("max-transitive-depth: '9'", "between 1 and 10"),
            ("max-transitive-depth: 300", "between 1 and 10"),
            ("chekcs: {}", "Unknown key `chekcs`"),
            (
                "checks: {reachability: off}",
                "Unknown check `reachability`",
            ),
            (
                "checks: {provenance: {oidc: off}}",
                "Unknown provenance check `oidc`",
            ),
            ("checks: {oidc: false}", "`oidc` must be deny, warn, or off"),
            (
                "ignore: {check: oidc}",
                "`ignore` in `policy` must be a list",
            ),
            ("ignore:", "`ignore` in `policy` must be a list"),
            (
                "actions: {match: a/b}",
                "`actions` in `policy` must be a list",
            ),
            (
                "oidc: {provider: aws, path: t}",
                "`oidc` in `policy` must be a list",
            ),
            (
                "oidc: [{provider: awz, path: t}]",
                "Unknown OIDC provider `awz`",
            ),
            (
                "oidc: [{provider: aws, file: t}]",
                "Unknown key `file` in `oidc[0]`",
            ),
            ("actions: [{match: a/b, cheks: {}}]", "Unknown key `cheks`"),
            (
                "actions: [{match: a/b, pin: true}]",
                "`pin` in `actions[0]`",
            ),
            (
                "actions: [{match: a/b, min-sha-age: 30}]",
                "must be a duration",
            ),
            ("actions: [{pin: warn}]", "requires a `match` field"),
            (
                "actions: [{match: a/b, checks: {permissions: off}}]",
                "`permissions` in `actions[0].checks` has no effect",
            ),
            ("trust: {owners: {mode: extend}}", "requires a `list` field"),
            (
                "trust: {owners: {mode: extend, list: [1]}}",
                "must be a string",
            ),
            (
                "trust: {owners: {mode: extend, list: [], x: 1}}",
                "Unknown key `x`",
            ),
            (
                "ignore: [{check: oidc, match: '*', files: a.yml, reason: r}]",
                "Unknown key `files` in `ignore[0]`",
            ),
            (
                "ignore: [{check: oidc, match: '*', file: [a.yml], reason: r}]",
                "`file` in `ignore[0]` must be a string",
            ),
            ("ignore: [{check: oidc, match: '*'}]", "requires a `reason`"),
            (
                "ignore: [{check: oidc, match: '*', reason: ' '}]",
                "must not be empty",
            ),
            (
                "ignore: [{check: oidc, match: '*', reason: r, expires: 2026-02-30}]",
                "must be a date",
            ),
            (
                "ignore: [{check: oidc, match: '*', reason: r, expires: soon}]",
                "must be a date",
            ),
            ("---\nversion: 1", "Expected one YAML document"),
        ] {
            let error = Policy::parse(&format!("version: 1\n{yaml}\n"), Path::new("test.yml"))
                .expect_err(yaml)
                .to_string();
            assert!(error.contains(expected), "{yaml}: {error}");
        }
    }

    #[test]
    fn documented_example_is_valid() {
        let docs = include_str!("../../docs/POLICY.md");
        let example = docs
            .split("```yaml")
            .nth(1)
            .and_then(|rest| rest.split("```").next())
            .expect("docs/POLICY.md has a yaml example");
        let policy = Policy::parse(example, Path::new("docs/POLICY.md")).expect("parse");
        assert_eq!(policy.actions.len(), 2);
        assert_eq!(policy.suppressions.len(), 2);
    }

    #[test]
    fn alias_bomb_is_refused() {
        use std::fmt::Write as _;
        let mut yaml =
            "trust:\n  owners:\n    mode: extend\n    list:\n      - &a0 [x,x,x,x,x,x,x,x,x,x]\n"
                .to_string();
        for level in 1..9 {
            let previous = vec![format!("*a{}", level - 1); 10].join(",");
            writeln!(yaml, "      - &a{level} [{previous}]").expect("write to a string");
        }
        let error = Policy::parse(&format!("version: 1\n{yaml}"), Path::new("test.yml"))
            .expect_err("alias bomb")
            .to_string();
        assert!(error.contains("alias bomb"), "{error}");
    }

    #[test]
    fn repo_pattern_covers_subdirectories() {
        for (pattern, target, expected) in [
            ("my-org/tools", "my-org/tools", true),
            ("my-org/tools", "My-Org/Tools/setup", true),
            ("my-org/*", "my-org/tools/setup/deep", true),
            ("my-org/tools/setup", "my-org/tools", false),
            ("my-org/tools", "my-org/tools-extra", false),
            ("*", "my-org/tools/setup", true),
            ("*/*", "my-org/tools/setup", true),
        ] {
            assert_eq!(covers(pattern, target), expected, "{pattern} {target}");
        }
    }

    // ── Command line versus policy file ──────────────────────────────────

    const RELAXED: &str = "pin: deny\nactions:\n  - match: 'evil/*'\n    pin: off\n    \
        min-sha-age: 0s\n    checks: {untrusted-sources: off, \
        provenance: {reachability: off, fresh-commit: off}}\n";

    #[test]
    fn a_rule_cannot_go_below_the_command_line() {
        let resolve = |args: crate::cli::Args| {
            let mut policy = parsed(RELAXED);
            policy.merge_cli(&args);
            policy.resolve_for_action("evil", "x", Some("sub"))
        };
        let plain = resolve(crate::cli::Args::default());
        assert_eq!(plain.pin, PinPolicy::Off);
        assert_eq!(plain.min_sha_age_seconds, Some(0));
        assert_eq!(plain.checks.provenance.reachability, CheckLevel::Off);

        let paranoid = resolve(crate::cli::Args {
            paranoid: true,
            ..crate::cli::Args::default()
        });
        assert_eq!(paranoid.pin, PinPolicy::Deny);
        assert_eq!(paranoid.min_sha_age_seconds, Some(48 * 60 * 60));
        for check in Check::ALL {
            assert_eq!(paranoid.checks.level(*check), CheckLevel::Deny, "{check:?}");
        }

        let aged = resolve(crate::cli::Args {
            min_sha_age_seconds: Some(3600),
            ..crate::cli::Args::default()
        });
        assert_eq!(aged.min_sha_age_seconds, Some(3600));
        assert_eq!(aged.min_age_level, CheckLevel::Deny);
        assert_eq!(aged.checks.provenance.reachability, CheckLevel::Off);

        let strict = resolve(crate::cli::Args {
            strict: true,
            ..crate::cli::Args::default()
        });
        assert_eq!(strict.pin, PinPolicy::Deny);
    }

    #[test]
    fn age_flags_apply_with_and_without_a_policy_file() {
        let root = std::env::temp_dir().join(format!("hasp-age-{}", std::process::id()));
        std::fs::create_dir_all(root.join(".git")).expect("create dirs");
        let args = |no_policy| crate::cli::Args {
            min_sha_age_seconds: Some(7),
            security_action_min_sha_age_seconds: Some(9),
            no_policy,
            ..crate::cli::Args::default()
        };
        let check = |no_policy| {
            let (policy, _) = Policy::resolve(&args(no_policy), &root).expect("resolve");
            assert_eq!(policy.min_sha_age_seconds, Some(7));
            assert_eq!(policy.security_action_min_sha_age_seconds, Some(9));
            let resolved = policy.resolve_for_action("o", "r", None);
            assert_eq!(resolved.min_age_level, CheckLevel::Deny);
            assert_eq!(resolved.checks.provenance.fresh_commit, CheckLevel::Warn);
        };
        check(true);
        check(false);
        std::fs::write(root.join(".hasp.yml"), "version: 1\n").expect("write policy");
        check(false);
        std::fs::remove_dir_all(&root).expect("clean up");
    }

    // ── Per-action levels ────────────────────────────────────────────────

    fn finding(check: Check, target: Option<&str>) -> AuditFinding {
        AuditFinding {
            check,
            target: target.map(str::to_string),
            file: PathBuf::from("ci.yml"),
            severity: crate::audit::Severity::Medium,
            title: String::new(),
            detail: String::new(),
            is_warning: false,
        }
    }

    #[test]
    fn findings_get_the_level_of_their_actions_rule() {
        let policy = parsed(
            "checks: {persist-credentials: deny, untrusted-sources: off}\nactions:\n  \
             - {match: actions/checkout, checks: {persist-credentials: off}}\n  \
             - {match: 'my-org/*', checks: {persist-credentials: warn, untrusted-sources: warn}}\n",
        );
        assert_eq!(
            policy.scan_checks().untrusted_sources,
            CheckLevel::Warn,
            "a rule switches the check on"
        );
        let persist = Check::PersistCredentials;
        let untrusted = Check::UntrustedSources;
        for (check, target, expected) in [
            (persist, Some("actions/checkout"), None),
            (persist, Some("my-org/tools/sub"), Some(true)),
            (persist, Some("other/x"), Some(false)),
            (persist, None, Some(false)),
            (untrusted, Some("my-org/tools"), Some(true)),
            (untrusted, Some("other/x"), None),
        ] {
            let mut findings = vec![finding(check, target)];
            policy.apply_to_findings(&mut findings, Path::new(""), false);
            let level = findings.first().map(|f| f.is_warning);
            assert_eq!(level, expected, "{check:?} {target:?}");
        }
    }

    #[test]
    fn weakening_rules_are_listed_once_each() {
        let mut policy = parsed(RELAXED);
        let lines = policy.weakening_rules();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for part in ["evil/*", "`pin`", "`untrusted-sources`", "`reachability`"] {
            assert!(lines[0].contains(part), "{part}: {lines:?}");
        }
        policy.merge_cli(&crate::cli::Args {
            paranoid: true,
            ..crate::cli::Args::default()
        });
        assert_eq!(policy.weakening_rules(), Vec::<String>::new());
    }

    // ── Integration tests: policy + audit ────────────────────────────────

    mod integration {
        use super::*;
        use crate::audit::{self, AuditFinding};
        use crate::scanner::{ActionRef, RefKind};
        use std::path::PathBuf;
        use yaml_rust2::{Yaml, YamlLoader};

        fn workflow(src: &str) -> Vec<(PathBuf, Yaml)> {
            let doc = YamlLoader::load_from_str(src)
                .expect("bad test YAML")
                .remove(0);
            vec![(PathBuf::from("ci.yml"), doc)]
        }

        fn action_ref(owner: &str, repo: &str) -> ActionRef {
            ActionRef {
                file: PathBuf::from("ci.yml"),
                owner: owner.to_string(),
                repo: repo.to_string(),
                path: None,
                ref_str: "0123456789012345678901234567890123456789".to_string(),
                ref_kind: RefKind::FullSha,
                comment_version: None,
            }
        }

        /// With all checks at default (deny), a vulnerable workflow produces findings.
        #[test]
        fn default_policy_produces_findings() {
            let policy = Policy::default();
            let docs = workflow(
                "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
            );
            let findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());
            // Should find: missing permissions, persist-credentials
            assert!(
                findings.iter().any(|f| f.title.contains("permissions")),
                "expected a permissions finding"
            );
            assert!(
                findings.iter().any(|f| f.title.contains("persist")),
                "expected a persist-credentials finding"
            );
            // Default persist-credentials is Warn, so those findings should be warnings
            assert!(
                findings
                    .iter()
                    .filter(|f| f.title.contains("persist"))
                    .all(|f| f.is_warning),
                "persist-credentials findings should be warnings at default level"
            );
        }

        /// Setting a check to `off` suppresses its findings entirely.
        #[test]
        fn off_check_produces_no_findings() {
            let yaml = "\
version: 1
checks:
  persist-credentials: off
  permissions: off
";
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let docs = workflow(
                "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
            );
            let findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());
            assert!(
                !findings.iter().any(|f| f.title.contains("persist")),
                "persist-credentials should be suppressed by off"
            );
            assert!(
                !findings.iter().any(|f| f.title.contains("permissions")),
                "permissions should be suppressed by off"
            );
        }

        /// Setting a check to `warn` marks its findings as warnings (non-blocking).
        #[test]
        fn warn_check_marks_findings_as_warnings() {
            let yaml = "\
version: 1
checks:
  permissions: warn
  persist-credentials: warn
";
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let docs = workflow(
                "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
            );
            let findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());
            assert!(!findings.is_empty(), "should still produce findings");
            assert!(
                findings.iter().all(|f| f.is_warning),
                "all findings should be warnings"
            );
        }

        /// Setting a check to `deny` makes findings non-warning (blocking).
        #[test]
        fn deny_check_marks_findings_as_blocking() {
            let yaml = "\
version: 1
checks:
  permissions: deny
  persist-credentials: deny
";
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let docs = workflow(
                "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
            );
            let findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());
            assert!(!findings.is_empty(), "should produce findings");
            assert!(
                findings.iter().all(|f| !f.is_warning),
                "all findings should be blocking (deny)"
            );
        }

        /// Per-action override changes check behavior for matching actions.
        #[test]
        fn per_action_override_resolves_correctly() {
            let yaml = r#"
version: 1
checks:
  untrusted-sources: deny
actions:
  - match: "my-org/*"
    checks:
      untrusted-sources: off
"#;
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");

            // For my-org/deploy, untrusted-sources should be off
            let resolved = policy.resolve_for_action("my-org", "deploy", None);
            assert!(
                resolved.checks.untrusted_sources.is_off(),
                "my-org/* should have untrusted-sources off"
            );

            // For other-org/something, untrusted-sources should remain deny
            let resolved = policy.resolve_for_action("other-org", "something", None);
            assert_eq!(
                resolved.checks.untrusted_sources,
                CheckLevel::Deny,
                "other-org should inherit global deny"
            );
        }

        /// Untrusted-sources check respects `CheckLevel`.
        #[test]
        fn untrusted_sources_off_suppresses_findings() {
            let refs = vec![action_ref("unknown-org", "sketchy-action")];
            let mut checks = CheckConfig::default();
            let mut findings = Vec::new();

            // With deny: should produce a finding
            checks.untrusted_sources = CheckLevel::Deny;
            findings.extend(audit::run(&[], &refs, &[], &checks, &TrustLists::builtin()));
            assert!(
                !findings.is_empty(),
                "deny should produce untrusted-sources findings"
            );
            assert!(
                !findings[0].is_warning,
                "deny findings should not be warnings"
            );

            // With warn: should produce a warning finding
            findings.clear();
            checks.untrusted_sources = CheckLevel::Warn;
            findings.extend(audit::run(&[], &refs, &[], &checks, &TrustLists::builtin()));
            assert!(!findings.is_empty(), "warn should still produce findings");
            assert!(findings[0].is_warning, "warn findings should be warnings");
        }

        /// Typosquatting check respects `CheckLevel`.
        #[test]
        fn typosquatting_off_suppresses_findings() {
            let refs = vec![action_ref("action", "checkout")];

            // With deny: should find typosquatting
            let findings = audit::run(
                &[],
                &refs,
                &[],
                &CheckConfig {
                    typosquatting: CheckLevel::Deny,
                    ..CheckConfig::default()
                },
                &TrustLists::builtin(),
            );
            assert!(
                findings.iter().any(|f| f.title.contains("typosquatting")),
                "deny should find typosquatting"
            );

            // With off: no typosquatting findings
            let findings = audit::run(
                &[],
                &refs,
                &[],
                &CheckConfig {
                    typosquatting: CheckLevel::Off,
                    ..CheckConfig::default()
                },
                &TrustLists::builtin(),
            );
            assert!(
                !findings.iter().any(|f| f.title.contains("typosquatting")),
                "off should suppress typosquatting"
            );
        }

        /// Suppression filters findings post-hoc.
        #[test]
        fn suppression_filters_matching_findings() {
            let yaml = r#"
version: 1
ignore:
  - check: persist-credentials
    match: "*"
    reason: "We handle this differently"
"#;
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let docs = workflow(
                "
on: push
permissions: {}
jobs:
  build:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
            );
            let mut findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());
            let initial_count = findings.len();
            assert!(
                findings.iter().any(|f| f.title.contains("persist")),
                "should initially have persist-credentials findings"
            );

            // Apply suppressions
            policy.apply_to_findings(&mut findings, Path::new(""), false);

            assert!(
                findings.len() < initial_count,
                "suppression should have removed some findings"
            );
            assert!(
                !findings.iter().any(|f| f.title.contains("persist")),
                "persist-credentials findings should be suppressed"
            );
        }

        /// Expression injection check respects the policy level.
        #[test]
        fn expression_injection_check_with_levels() {
            let docs = workflow(
                "
on: pull_request
permissions: {}
jobs:
  test:
    permissions: {}
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.pull_request.title }}
",
            );

            // deny: should find injection, not marked as warning
            let findings = audit::run(
                &docs,
                &[],
                &[],
                &CheckConfig {
                    expression_injection: CheckLevel::Deny,
                    ..CheckConfig::default()
                },
                &TrustLists::builtin(),
            );
            let injection_findings: Vec<&AuditFinding> = findings
                .iter()
                .filter(|f| f.title.contains("injection"))
                .collect();
            assert!(!injection_findings.is_empty(), "deny should find injection");
            assert!(
                !injection_findings[0].is_warning,
                "deny should not be warning"
            );

            // warn: should find injection, marked as warning
            let findings = audit::run(
                &docs,
                &[],
                &[],
                &CheckConfig {
                    expression_injection: CheckLevel::Warn,
                    ..CheckConfig::default()
                },
                &TrustLists::builtin(),
            );
            let injection_findings: Vec<&AuditFinding> = findings
                .iter()
                .filter(|f| f.title.contains("injection"))
                .collect();
            assert!(!injection_findings.is_empty(), "warn should find injection");
            assert!(injection_findings[0].is_warning, "warn should be warning");

            // off: no injection findings
            let findings = audit::run(
                &docs,
                &[],
                &[],
                &CheckConfig {
                    expression_injection: CheckLevel::Off,
                    ..CheckConfig::default()
                },
                &TrustLists::builtin(),
            );
            assert!(
                !findings.iter().any(|f| f.title.contains("injection")),
                "off should suppress injection"
            );
        }

        /// CLI merge: --paranoid forces all checks to deny.
        #[test]
        fn cli_merge_paranoid_forces_deny() {
            let yaml = "\
version: 1
checks:
  persist-credentials: off
  untrusted-sources: off
";
            let mut policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let args = crate::cli::Args {
                paranoid: true,
                ..crate::cli::Args::default()
            };
            policy.merge_cli(&args);
            assert_eq!(
                policy.checks.persist_credentials,
                CheckLevel::Deny,
                "--paranoid should override off to deny"
            );
            assert_eq!(
                policy.checks.untrusted_sources,
                CheckLevel::Deny,
                "--paranoid should override off to deny"
            );
        }

        /// Trust list extend adds to built-in list.
        #[test]
        fn trust_list_extend_adds_owner() {
            let yaml = "\
version: 1
trust:
  owners:
    mode: extend
    list: [my-custom-org]
";
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let builtin = vec!["actions".to_string(), "github".to_string()];
            let effective = Policy::effective_list(policy.trust.owners.as_ref(), &builtin);
            assert!(
                effective.contains(&"actions".to_string()),
                "should keep built-in"
            );
            assert!(
                effective.contains(&"github".to_string()),
                "should keep built-in"
            );
            assert!(
                effective.contains(&"my-custom-org".to_string()),
                "should add custom org"
            );
        }

        /// Trust list replace removes built-in list.
        #[test]
        fn trust_list_replace_removes_builtin() {
            let yaml = "\
version: 1
trust:
  owners:
    mode: replace
    list: [only-this-org]
";
            let policy = Policy::parse(yaml, Path::new("test.yml")).expect("parse");
            let builtin = vec!["actions".to_string(), "github".to_string()];
            let effective = Policy::effective_list(policy.trust.owners.as_ref(), &builtin);
            assert_eq!(effective, vec!["only-this-org".to_string()]);
            assert!(
                !effective.contains(&"actions".to_string()),
                "should not contain built-in"
            );
        }

        /// Full e2e: parse policy, run audit, apply suppressions, check output.
        #[test]
        fn full_e2e_policy_workflow_scan() {
            let policy_yaml = r#"
version: 1
checks:
  permissions: deny
  persist-credentials: warn
  expression-injection: deny
  secrets-inherit: off
ignore:
  - check: persist-credentials
    match: "*"
    file: "ci.yml"
    reason: "Acceptable in this workflow"
"#;
            let policy = Policy::parse(policy_yaml, Path::new(".hasp.yml")).expect("parse");

            let docs = workflow(
                "
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    secrets: inherit
    steps:
      - uses: actions/checkout@v4
      - run: echo ${{ github.event.pull_request.title }}
",
            );

            let mut findings = audit::run(&docs, &[], &[], &policy.checks, &TrustLists::builtin());

            // secrets-inherit is off, so no finding for it
            assert!(
                !findings
                    .iter()
                    .any(|f| f.title.contains("secrets: inherit")),
                "secrets-inherit should be off"
            );

            // expression-injection is deny, so finding should exist and not be warning
            let injection = findings.iter().find(|f| f.title.contains("injection"));
            assert!(injection.is_some(), "injection should be found");
            assert!(
                !injection.expect("checked").is_warning,
                "injection should be deny"
            );

            // persist-credentials is warn, finding exists but is warning
            let persist: Vec<&AuditFinding> = findings
                .iter()
                .filter(|f| f.title.contains("persist"))
                .collect();
            assert!(
                !persist.is_empty(),
                "persist finding should exist before suppression"
            );
            assert!(persist[0].is_warning, "persist should be a warning");

            // permissions is deny
            let perms = findings.iter().find(|f| f.title.contains("permissions"));
            assert!(perms.is_some(), "permissions finding should exist");
            assert!(
                !perms.expect("checked").is_warning,
                "permissions should be deny"
            );

            // Now apply suppressions - persist-credentials for ci.yml should be removed
            let before = findings.len();
            policy.apply_to_findings(&mut findings, Path::new(""), false);
            assert!(
                findings.len() < before,
                "suppression should have removed persist-credentials"
            );
            assert!(
                !findings.iter().any(|f| f.title.contains("persist")),
                "persist-credentials should be gone after suppression"
            );
        }
    }
}
