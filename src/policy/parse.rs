//! `.hasp.yml` parsing. Every key and type is checked: a typo that was quietly
//! ignored would leave a weaker policy than its author believes in.

use crate::audit::Check;
use crate::error::{Context, Error, Result, bail};
use crate::oidc::OidcProvider;
use std::path::PathBuf;
use yaml_rust2::Yaml;

use super::{
    ActionOverride, CheckLevel, ListMode, ListOverride, OidcPolicyRef, PinPolicy, Policy,
    Suppression, TrustConfig, is_provenance,
};

// ─── Duration parsing ────────────────────────────────────────────────────────

pub(super) fn parse_duration(raw: &str) -> Result<i64> {
    if raw == "null" || raw == "0" {
        return Ok(0);
    }
    if raw.len() < 2 || !raw.is_ascii() {
        bail!("Invalid duration `{raw}`: expected format like 48h, 30d, 15m, or 3600s");
    }
    let (number, unit) = raw.split_at(raw.len() - 1);
    let value: i64 = number
        .parse()
        .map_err(|_| Error::new(format!("Invalid duration number in `{raw}`")))?;
    if value < 0 {
        bail!("Duration must be non-negative: `{raw}`");
    }
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        "w" => 7 * 24 * 60 * 60,
        _ => bail!("Unknown duration unit in `{raw}`: expected s, m, h, d, or w"),
    };
    value
        .checked_mul(multiplier)
        .context(format!("Duration overflow in `{raw}`"))
}

// ─── Typed access to YAML mappings ───────────────────────────────────────────

/// One mapping of the policy file. `label` names it in error messages.
struct Fields<'a> {
    label: String,
    entries: Vec<(&'a str, &'a Yaml)>,
}

impl<'a> Fields<'a> {
    fn new(value: &'a Yaml, label: impl Into<String>) -> Result<Self> {
        let label = label.into();
        let map = value
            .as_hash()
            .context(format!("`{label}` must be a mapping"))?;
        let mut entries = Vec::with_capacity(map.len());
        for (key, value) in map {
            let key = key
                .as_str()
                .context(format!("`{label}` has a key that is not a string"))?;
            entries.push((key, value));
        }
        Ok(Self { label, entries })
    }

    /// Like [`Fields::new`], but only `known` keys may appear.
    fn with_keys(value: &'a Yaml, label: impl Into<String>, known: &[&str]) -> Result<Self> {
        let fields = Self::new(value, label)?;
        if let Some((key, _)) = fields.entries.iter().find(|(key, _)| !known.contains(key)) {
            bail!(
                "Unknown key `{key}` in `{}`: expected one of {}",
                fields.label,
                known.join(", ")
            );
        }
        Ok(fields)
    }

    fn get(&self, key: &str) -> Option<&'a Yaml> {
        self.entries
            .iter()
            .find_map(|(k, value)| (*k == key).then_some(*value))
    }

    fn str(&self, key: &str) -> Result<Option<&'a str>> {
        self.get(key)
            .map(|value| {
                value
                    .as_str()
                    .context(format!("`{key}` in `{}` must be a string", self.label))
            })
            .transpose()
    }

    /// A string that must be present and not blank.
    fn required_str(&self, key: &str) -> Result<&'a str> {
        let value = self
            .str(key)?
            .context(format!("`{}` requires a `{key}` field", self.label))?;
        if value.trim().is_empty() {
            bail!("`{key}` in `{}` must not be empty", self.label);
        }
        Ok(value)
    }

    fn duration(&self, key: &str) -> Result<Option<i64>> {
        let Some(value) = self.get(key) else {
            return Ok(None);
        };
        let text = value.as_str().context(format!(
            "`{key}` in `{}` must be a duration with a unit, such as 48h or 30d",
            self.label
        ))?;
        parse_duration(text).map(Some)
    }

    fn list(&self, key: &str) -> Result<&'a [Yaml]> {
        self.get(key).map_or(Ok(&[][..]), |value| {
            value
                .as_vec()
                .map(Vec::as_slice)
                .context(format!("`{key}` in `{}` must be a list", self.label))
        })
    }
}

// ─── Sections ────────────────────────────────────────────────────────────────

pub(super) fn parse_policy(doc: &Yaml) -> Result<Policy> {
    let fields = Fields::with_keys(
        doc,
        "policy",
        &[
            "version",
            "pin",
            "min-sha-age",
            "security-action-min-sha-age",
            "max-transitive-depth",
            "checks",
            "trust",
            "actions",
            "ignore",
            "oidc",
        ],
    )?;

    let version = fields
        .get("version")
        .context("`version` is required")?
        .as_i64()
        .context("version must be an integer")?;
    if version != 1 {
        bail!("Unsupported policy version {version} (only version 1 is supported)");
    }

    let mut policy = Policy::default();
    if let Some(pin) = fields.str("pin")? {
        policy.pin = PinPolicy::parse(pin)?;
    }
    policy.min_sha_age_seconds = fields.duration("min-sha-age")?;
    policy.security_action_min_sha_age_seconds = fields.duration("security-action-min-sha-age")?;
    if let Some(depth) = fields.get("max-transitive-depth") {
        let depth = depth
            .as_i64()
            .and_then(|depth| u8::try_from(depth).ok())
            .filter(|depth| (1..=10).contains(depth))
            .context("max-transitive-depth must be a whole number between 1 and 10")?;
        policy.max_transitive_depth = Some(depth);
    }
    if let Some(checks) = fields.get("checks") {
        for (check, level) in parse_checks(checks, "checks")? {
            policy.checks.set(check, level);
        }
    }
    if let Some(trust) = fields.get("trust") {
        policy.trust = parse_trust_config(trust)?;
    }
    for (idx, item) in fields.list("actions")?.iter().enumerate() {
        policy
            .actions
            .push(parse_action_override(item, &format!("actions[{idx}]"))?);
    }
    for (idx, item) in fields.list("ignore")?.iter().enumerate() {
        policy
            .suppressions
            .push(parse_suppression(item, &format!("ignore[{idx}]"))?);
    }
    for (idx, item) in fields.list("oidc")?.iter().enumerate() {
        let entry = Fields::with_keys(item, format!("oidc[{idx}]"), &["provider", "path"])?;
        let provider = entry.required_str("provider")?;
        OidcProvider::parse(provider)?;
        policy.oidc_policies.push(OidcPolicyRef {
            provider: provider.to_string(),
            path: PathBuf::from(entry.required_str("path")?),
        });
    }
    Ok(policy)
}

/// A `checks:` mapping, global or per action, as the levels it sets.
fn parse_checks(value: &Yaml, label: &str) -> Result<Vec<(Check, CheckLevel)>> {
    let mut levels = Vec::new();
    for (key, value) in Fields::new(value, label)?.entries {
        if key == "provenance" {
            let label = format!("{label}.provenance");
            for (key, value) in Fields::new(value, label.as_str())?.entries {
                let check = Check::from_name(key)
                    .filter(|check| is_provenance(*check))
                    .context(format!("Unknown provenance check `{key}` in `{label}`"))?;
                levels.push((check, parse_level(value, key)?));
            }
        } else {
            let check = Check::from_name(key)
                .filter(|check| !is_provenance(*check))
                .context(format!("Unknown check `{key}` in `{label}`"))?;
            levels.push((check, parse_level(value, key)?));
        }
    }
    Ok(levels)
}

fn parse_level(value: &Yaml, key: &str) -> Result<CheckLevel> {
    CheckLevel::parse(
        value
            .as_str()
            .context(format!("`{key}` must be deny, warn, or off"))?,
    )
}

fn parse_trust_config(value: &Yaml) -> Result<TrustConfig> {
    let fields = Fields::with_keys(
        value,
        "trust",
        &["owners", "privileged-actions", "high-impact-secrets"],
    )?;
    let list = |key: &str| -> Result<Option<ListOverride>> {
        fields
            .get(key)
            .map(|value| parse_list_override(value, format!("trust.{key}")))
            .transpose()
    };
    Ok(TrustConfig {
        owners: list("owners")?,
        privileged_actions: list("privileged-actions")?,
        high_impact_secrets: list("high-impact-secrets")?,
    })
}

fn parse_list_override(value: &Yaml, label: String) -> Result<ListOverride> {
    let fields = Fields::with_keys(value, label, &["mode", "list"])?;
    let mode = ListMode::parse(fields.required_str("mode")?)?;
    if fields.get("list").is_none() {
        bail!("`{}` requires a `list` field", fields.label);
    }
    let list = fields
        .list("list")?
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).context(format!(
                "every entry of `list` in `{}` must be a string",
                fields.label
            ))
        })
        .collect::<Result<_>>()?;
    Ok(ListOverride { mode, list })
}

fn parse_action_override(value: &Yaml, label: &str) -> Result<ActionOverride> {
    let fields = Fields::with_keys(value, label, &["match", "pin", "min-sha-age", "checks"])?;
    let checks = fields.get("checks").map_or_else(
        || Ok(Vec::new()),
        |value| parse_checks(value, &format!("{label}.checks")),
    )?;
    if let Some((check, _)) = checks.iter().find(|(check, _)| !is_per_action(*check)) {
        bail!(
            "`{}` in `{label}.checks` has no effect: its findings are about a workflow, not an \
             action. Set it under the top-level `checks:`",
            check.name()
        );
    }
    Ok(ActionOverride {
        pattern: fields.required_str("match")?.to_lowercase(),
        pin: fields.str("pin")?.map(PinPolicy::parse).transpose()?,
        min_sha_age: fields.duration("min-sha-age")?,
        checks,
    })
}

/// Checks whose findings name an action, so a per-action level can apply.
const fn is_per_action(check: Check) -> bool {
    is_provenance(check)
        || matches!(
            check,
            Check::SecretExposure
                | Check::PersistCredentials
                | Check::Typosquatting
                | Check::UntrustedSources
        )
}

fn parse_suppression(value: &Yaml, label: &str) -> Result<Suppression> {
    let fields = Fields::with_keys(
        value,
        label,
        &["check", "match", "file", "reason", "expires"],
    )?;
    let name = fields.required_str("check")?;
    let check = Check::from_name(name).context(format!(
        "Unknown check name `{name}` in `{label}`. Known checks: {}",
        Check::ALL
            .iter()
            .map(|check| check.name())
            .collect::<Vec<_>>()
            .join(", ")
    ))?;
    let file = fields.str("file")?.map(str::to_lowercase);
    if file.as_deref().is_some_and(|file| file.trim().is_empty()) {
        bail!("`file` in `{label}` must not be empty");
    }
    let expires = fields.str("expires")?;
    if let Some(date) = expires
        && (date.len() != 10
            || crate::github::parse_iso8601_utc(&format!("{date}T00:00:00Z")).is_none())
    {
        bail!("`expires` in `{label}` must be a date like 2026-12-31, got `{date}`");
    }
    Ok(Suppression {
        check,
        pattern: fields.required_str("match")?.to_lowercase(),
        file,
        reason: fields.required_str("reason")?.to_string(),
        expires: expires.map(str::to_string),
    })
}
