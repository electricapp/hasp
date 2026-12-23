//! Policy drift: what a change makes weaker compared to the base branch.

use super::{Policy, ResolvedPolicy, covers};
use crate::audit::Check;
use crate::error::{Context, Result, bail};
use crate::git_util::{git_cmd, is_sane_git_ref, repo_toplevel, resolve_ref_sha};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Everything `current` allows that the policy at `base_ref` did not, one line
/// each. A base without a policy file had the built-in defaults. `Err` means
/// the two could not be compared, which is not the same as "no drift".
pub(crate) fn drift_since(
    base_ref: &str,
    workflow_dir: &Path,
    current: &Policy,
) -> Result<Vec<String>> {
    if !is_sane_git_ref(base_ref) {
        bail!("invalid diff-base ref");
    }
    let Some(path) = &current.path else {
        return Ok(Vec::new()); // --no-policy: no file for the change to weaken
    };
    let toplevel = repo_toplevel(workflow_dir)?
        .canonicalize()
        .context("cannot resolve the repo root")?;
    let Ok(relative) = path.strip_prefix(&toplevel) else {
        return Ok(Vec::new()); // a `--policy` file that is not part of this repo
    };
    let sha = resolve_ref_sha(&toplevel, base_ref)?;
    let mut base = read_base_policy(&toplevel, &sha, relative)?.unwrap_or_default();
    // Settings the command line overrides cannot be weakened by the file.
    base.apply_floor(current.cli);
    Ok(drift(&base, current))
}

/// The policy at `relative` in commit `sha`, or `None` if there was no file.
fn read_base_policy(toplevel: &Path, sha: &str, relative: &Path) -> Result<Option<Policy>> {
    let git = |args: &[&str], path: &str| -> Result<String> {
        let output = git_cmd()
            .current_dir(toplevel)
            .args(args)
            .arg(path)
            .output()
            .context("cannot run git")?;
        if !output.status.success() {
            bail!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        String::from_utf8(output.stdout).context("the base policy is not UTF-8")
    };
    let relative = relative
        .to_str()
        .context("the policy path is not valid UTF-8")?;
    if git(&["ls-tree", "--name-only", sha, "--"], relative)?.is_empty() {
        return Ok(None);
    }
    let text = git(&["show"], &format!("{sha}:{relative}"))?;
    Policy::parse(&text, Path::new(&format!("{relative} at the base")))
        .context("cannot read the base policy")
        .map(Some)
}

fn drift(old: &Policy, new: &Policy) -> Vec<String> {
    let mut drifts = weakenings(&old.resolve_rule(None), &new.resolve_rule(None));

    let depth = |policy: &Policy| policy.max_transitive_depth.unwrap_or(3);
    if depth(new) < depth(old) {
        drifts.push(format!(
            "`max-transitive-depth` lowered from {} to {}",
            depth(old),
            depth(new)
        ));
    }

    rule_drift(old, new, &mut drifts);

    let (old_trust, new_trust) = (old.trust_lists(), new.trust_lists());
    if let Some(owners) = missing_from(&new_trust.owners, &old_trust.owners) {
        drifts.push(format!("`trust.owners` now trusts {owners}"));
    }
    for (name, old_list, new_list) in [
        (
            "privileged-actions",
            &old_trust.privileged_actions,
            &new_trust.privileged_actions,
        ),
        (
            "high-impact-secrets",
            &old_trust.high_impact_secrets,
            &new_trust.high_impact_secrets,
        ),
    ] {
        if let Some(items) = missing_from(old_list, new_list) {
            drifts.push(format!("`trust.{name}` no longer lists {items}"));
        }
    }

    for entry in &old.oidc_policies {
        if !new.oidc_policies.contains(entry) {
            drifts.push(format!(
                "`oidc` no longer audits `{}`",
                entry.path.display()
            ));
        }
    }

    for entry in &new.suppressions {
        let known = old.suppressions.iter().any(|old| {
            old.check == entry.check
                && covers(&old.pattern, &entry.pattern)
                && old.file.as_deref().is_none_or(|file| {
                    entry.file.as_deref().is_some_and(|new_file| {
                        file.contains('/') == new_file.contains('/')
                            && super::glob_match(file, new_file)
                    })
                })
                && old.expires.as_ref().is_none_or(|old_date| {
                    entry.expires.as_ref().is_some_and(|date| date <= old_date)
                })
        });
        if !known {
            drifts.push(format!("new suppression of {}", entry.describe()));
        }
    }

    drifts
}

/// The `items` that are not in `list`, for a message.
fn missing_from(items: &[String], list: &[String]) -> Option<String> {
    let missing: Vec<String> = items
        .iter()
        .filter(|item| !list.contains(item))
        .map(|item| format!("`{item}`"))
        .collect();
    (!missing.is_empty()).then(|| missing.join(", "))
}

/// Settings that are weaker in `new` than in `old`.
pub(super) fn weakenings(old: &ResolvedPolicy, new: &ResolvedPolicy) -> Vec<String> {
    let mut found = Vec::new();
    if new.pin > old.pin {
        found.push(format!(
            "`pin` weakened from {} to {}",
            old.pin.name(),
            new.pin.name()
        ));
    }
    for (name, old_age, new_age) in [
        (
            "min-sha-age",
            old.min_sha_age_seconds,
            new.min_sha_age_seconds,
        ),
        (
            "security-action-min-sha-age",
            old.security_action_min_sha_age_seconds,
            new.security_action_min_sha_age_seconds,
        ),
    ] {
        let (old_age, new_age) = (old_age.unwrap_or(0), new_age.unwrap_or(0));
        if new_age < old_age {
            found.push(format!("`{name}` shortened from {old_age}s to {new_age}s"));
        }
    }
    for check in Check::ALL {
        let (old_level, new_level) = (old.checks.level(*check), new.checks.level(*check));
        if new_level > old_level {
            found.push(format!(
                "`{}` weakened from {} to {}",
                check.name(),
                old_level.name(),
                new_level.name()
            ));
        }
    }
    found
}

/// Compare the `actions:` rules by what each pattern ends up with, since the
/// first matching rule wins and a rule's effect depends on the ones before it.
fn rule_drift(old: &Policy, new: &Policy, drifts: &mut Vec<String>) {
    let global = weakenings(&old.resolve_rule(None), &new.resolve_rule(None));
    let index = |policy: &Policy| -> BTreeMap<String, usize> {
        let patterns = policy.actions.iter().enumerate().rev();
        patterns
            .map(|(idx, rule)| (rule.pattern.clone(), idx))
            .collect()
    };
    let (old_index, new_index) = (index(old), index(new));

    let patterns: BTreeSet<&String> = old_index.keys().chain(new_index.keys()).collect();
    for pattern in patterns {
        let weaker = weakenings(&old.resolve_target(pattern), &new.resolve_target(pattern));
        for change in weaker.iter().filter(|change| !global.contains(change)) {
            drifts.push(format!("for actions matching `{pattern}`: {change}"));
        }
    }

    // Two patterns can share some actions without either covering the other
    // (`acme/*-deploy`, `acme/prod-*`). The comparison above cannot see those
    // actions, so report when a different rule now comes first.
    for (first, first_idx) in &new_index {
        for (second, second_idx) in &new_index {
            let was_first = match (old_index.get(first), old_index.get(second)) {
                (Some(first), Some(second)) => first < second,
                (None, Some(_)) => false,
                (_, None) => true,
            };
            if first_idx < second_idx && !was_first && may_partly_overlap(first, second) {
                drifts.push(format!(
                    "the rule for `{first}` now comes before `{second}`, and the first match wins"
                ));
            }
        }
    }
}

/// True unless the patterns clearly have no action in common, or one of them
/// covers the other.
fn may_partly_overlap(a: &str, b: &str) -> bool {
    let (Some((a_start, _)), Some((b_start, _))) = (a.split_once('*'), b.split_once('*')) else {
        return false;
    };
    let (a_end, b_end) = (
        a.rsplit('*').next().unwrap_or_default(),
        b.rsplit('*').next().unwrap_or_default(),
    );
    (a_start.starts_with(b_start) || b_start.starts_with(a_start))
        && (a_end.ends_with(b_end) || b_end.ends_with(a_end))
        && !covers(a, b)
        && !covers(b, a)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Policy {
        Policy::parse(&format!("version: 1\n{yaml}"), Path::new("test.yml"))
            .expect("test policy should parse")
    }

    fn between(old: &str, new: &str) -> Vec<String> {
        drift(&parse(old), &parse(new))
    }

    #[test]
    fn no_drift_for_identical_policies() {
        let policy = "pin: warn\nactions:\n  - {match: 'a/*', pin: off}\n";
        assert_eq!(between(policy, policy), Vec::<String>::new());
    }

    #[test]
    fn detects_weakened_check_level() {
        let drifts = between(
            "checks: {expression-injection: deny}\n",
            "checks: {expression-injection: off}\n",
        );
        assert_eq!(drifts, ["`expression-injection` weakened from deny to off"]);
    }

    #[test]
    fn detects_weakened_provenance_level_and_depth() {
        let drifts = between(
            "max-transitive-depth: 5\n",
            "checks: {provenance: {reachability: warn}}\n",
        );
        assert_eq!(
            drifts,
            [
                "`reachability` weakened from deny to warn",
                "`max-transitive-depth` lowered from 5 to 3"
            ]
        );
    }

    #[test]
    fn detects_weakened_pin_policy() {
        let drifts = between("pin: deny\n", "pin: warn\n");
        assert_eq!(drifts, ["`pin` weakened from deny to warn"]);
    }

    #[test]
    fn detects_removed_and_shortened_ages() {
        assert_eq!(
            between("min-sha-age: 48h\n", ""),
            ["`min-sha-age` shortened from 172800s to 0s"]
        );
        assert_eq!(
            between("min-sha-age: 48h\n", "min-sha-age: 1h\n"),
            ["`min-sha-age` shortened from 172800s to 3600s"]
        );
    }

    #[test]
    fn detects_new_and_widened_suppressions() {
        let narrow = "ignore:\n  - {check: permissions, match: '*', file: ci.yml, reason: r}\n";
        let wide = "ignore:\n  - {check: permissions, match: '*', reason: r}\n";
        assert_eq!(between("", narrow).len(), 1);
        assert_eq!(between(narrow, wide).len(), 1, "same count, wider entry");
        assert_eq!(between(wide, narrow), Vec::<String>::new());
        assert_eq!(between(narrow, ""), Vec::<String>::new());
    }

    #[test]
    fn detects_a_suppression_that_lasts_longer() {
        let until = |date: &str| {
            format!("ignore:\n  - {{check: oidc, match: '*', reason: r, expires: {date}}}\n")
        };
        assert_eq!(between(&until("2026-01-01"), &until("2027-01-01")).len(), 1);
        assert_eq!(
            between(&until("2027-01-01"), &until("2026-01-01")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn detects_changed_trust_lists_and_oidc_entries() {
        let drifts = between(
            "trust:\n  owners: {mode: replace, list: [actions]}\n  \
             high-impact-secrets: {mode: extend, list: [CROWN]}\n\
             oidc:\n  - {provider: aws, path: trust.json}\n",
            "trust:\n  owners: {mode: replace, list: [actions, evil-org]}\n",
        );
        assert_eq!(
            drifts,
            [
                "`trust.owners` now trusts `evil-org`",
                "`trust.high-impact-secrets` no longer lists `crown`",
                "`oidc` no longer audits `trust.json`",
            ]
        );
    }

    #[test]
    fn detects_a_rule_that_lowers_the_global_level() {
        let drifts = between(
            "",
            "actions:\n  - {match: '*/*', pin: off, checks: {provenance: {reachability: off}}}\n",
        );
        assert_eq!(
            drifts,
            [
                "for actions matching `*/*`: `pin` weakened from deny to off",
                "for actions matching `*/*`: `reachability` weakened from deny to off",
            ]
        );
    }

    #[test]
    fn detects_a_strict_rule_that_no_longer_wins() {
        let strict = "{match: 'acme/deploy', pin: deny}";
        let loose = "{match: 'acme/*', pin: off}";
        let drifts = between(
            &format!("actions:\n  - {strict}\n  - {loose}\n"),
            &format!("actions:\n  - {loose}\n  - {strict}\n"),
        );
        assert_eq!(
            drifts,
            ["for actions matching `acme/deploy`: `pin` weakened from deny to off"]
        );
    }

    #[test]
    fn reports_reordered_rules_that_only_partly_overlap() {
        let a = "{match: 'acme/*-deploy', pin: off}";
        let b = "{match: 'acme/prod-*', pin: deny}";
        let old = format!("actions:\n  - {b}\n  - {a}\n");
        let new = format!("actions:\n  - {a}\n  - {b}\n");
        let drifts = between(&old, &new);
        assert_eq!(drifts.len(), 1, "{drifts:?}");
        assert!(drifts[0].contains("comes before"), "{drifts:?}");
    }

    #[test]
    fn no_drift_for_strengthened_policy() {
        assert_eq!(
            between(
                "checks: {persist-credentials: off}\nactions:\n  - {match: 'a/*', pin: off}\n",
                "checks: {persist-credentials: deny}\nmin-sha-age: 48h\n",
            ),
            Vec::<String>::new()
        );
    }
}
