use crate::audit::{AuditFinding, Check, Severity, TrustLists};
use crate::policy::CheckLevel;
use crate::scanner::{RefKind, UsesRef, parse_uses};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use yaml_rust2::Yaml;

use super::client::Api;
use super::json::{
    key_post, key_post_entrypoint, key_pre, key_pre_entrypoint, key_run, key_runs, key_steps,
    key_uses, key_using,
};
use super::parallel::parallel_map;
use super::provenance::unchecked_finding;
use super::verify::{VerificationResult, VerificationStatus};

/// Look inside pinned actions for unpinned dependencies and hidden execution.
///
/// `max_depth` counts from the action a workflow pins, which is depth 1.
pub(crate) fn scan_transitive_with_api(
    client: &(impl Api + Sync),
    results: &[VerificationResult],
    max_depth: u8,
    transitive_level: CheckLevel,
    hidden_execution_level: CheckLevel,
    trust: &TrustLists,
) -> Vec<AuditFinding> {
    if transitive_level.is_off() && hidden_execution_level.is_off() {
        return Vec::new();
    }

    // Each distinct pinned action is a root, reported against the first file
    // that uses it.
    let mut seen = HashSet::new();
    let roots: Vec<(&Path, PinnedAction)> = results
        .iter()
        .filter(|result| {
            result.action_ref.ref_kind == RefKind::FullSha
                && matches!(
                    result.status,
                    VerificationStatus::Verified | VerificationStatus::CommentMismatch { .. }
                )
        })
        .map(|result| {
            let action_ref = &result.action_ref;
            let action = PinnedAction {
                owner: action_ref.owner.clone(),
                repo: action_ref.repo.clone(),
                path: action_ref.path.clone(),
                sha: action_ref.ref_str.clone(),
            };
            (action_ref.file.as_path(), action)
        })
        .filter(|(_, action)| seen.insert(action.key()))
        .collect();

    let metadata = fetch_metadata(client, &roots, max_depth);

    let mut findings = Vec::new();
    let mut inspected = HashSet::new();
    for (file, root) in &roots {
        scan_root(
            &Root {
                file,
                action: root,
                max_depth,
                transitive_level,
                hidden_execution_level,
                trust,
            },
            &metadata,
            &mut inspected,
            &mut findings,
        );
    }
    findings
}

type ActionKey = (String, String, Option<String>, String);

/// What `action.yml` says, or why that is not known.
type Metadata = Result<ActionMetadata, String>;

#[derive(Debug, Clone)]
struct PinnedAction {
    owner: String,
    repo: String,
    path: Option<String>,
    sha: String,
}

impl PinnedAction {
    /// Owner and repository names are case-insensitive on GitHub.
    fn key(&self) -> ActionKey {
        (
            self.owner.to_lowercase(),
            self.repo.to_lowercase(),
            self.path.clone(),
            self.sha.clone(),
        )
    }

    fn target(&self) -> String {
        format_action_target(&self.owner, &self.repo, self.path.as_deref())
    }

    fn short_sha(&self) -> &str {
        &self.sha[..self.sha.len().min(12)]
    }
}

struct ActionMetadata {
    profile: ActionExecutionProfile,
    /// Mutable nested `uses:` entries, as written.
    mutable: Vec<RemoteActionUse>,
    pinned: Vec<PinnedAction>,
}

/// Fetch the metadata of every action within `max_depth` of any root, one level
/// at a time and in parallel within a level.
fn fetch_metadata(
    client: &(impl Api + Sync),
    roots: &[(&Path, PinnedAction)],
    max_depth: u8,
) -> HashMap<ActionKey, Metadata> {
    let mut known: HashMap<ActionKey, Metadata> = HashMap::new();
    let mut level: Vec<PinnedAction> = roots.iter().map(|(_, action)| action.clone()).collect();
    for _ in 0..max_depth {
        let fetched = parallel_map(&level, |action| load_metadata(client, action));
        let mut queued = HashSet::new();
        let mut next = Vec::new();
        for (action, metadata) in level.iter().zip(fetched) {
            for nested in metadata.iter().flat_map(|m| &m.pinned) {
                if queued.insert(nested.key()) {
                    next.push(nested.clone());
                }
            }
            known.insert(action.key(), metadata);
        }
        next.retain(|action| !known.contains_key(&action.key()));
        level = next;
    }
    known
}

fn load_metadata(client: &impl Api, action: &PinnedAction) -> Metadata {
    let yaml = client
        .get_action_yml(
            &action.owner,
            &action.repo,
            action.path.as_deref(),
            &action.sha,
        )
        .map_err(|err| err.msg().to_string())?
        .ok_or("there is no action.yml or action.yaml at this commit")?;
    let docs = crate::scanner::load_yaml_guarded(&yaml)
        .map_err(|_| "its action metadata is not valid YAML".to_string())?;
    let doc = docs.into_iter().next().unwrap_or(Yaml::Null);
    if doc.as_hash().and_then(|map| map.get(key_runs())).is_none() {
        return Err("its action metadata has no `runs` section".to_string());
    }

    let mut metadata = ActionMetadata {
        profile: parse_action_execution_profile(&doc),
        mutable: Vec::new(),
        pinned: Vec::new(),
    };
    for uses in crate::scanner::parse_composite_uses(&yaml) {
        let Some(nested) = parse_remote_action_use(&uses) else {
            continue;
        };
        if nested.ref_kind == RefKind::FullSha {
            metadata.pinned.push(PinnedAction {
                owner: nested.owner,
                repo: nested.repo,
                path: nested.path,
                sha: nested.ref_str,
            });
        } else {
            metadata.mutable.push(nested);
        }
    }
    Ok(metadata)
}

struct Root<'a> {
    file: &'a Path,
    action: &'a PinnedAction,
    max_depth: u8,
    transitive_level: CheckLevel,
    hidden_execution_level: CheckLevel,
    trust: &'a TrustLists,
}

/// Report on everything reachable from one root, breadth first, so that every
/// action is visited at its smallest depth.
///
/// Dependencies are reported for each root separately: they are findings about
/// the root, and a suppression for one root must not hide them from another.
/// Hidden execution is about the action it occurs in, so `inspected` keeps that
/// to one report per action.
fn scan_root(
    root: &Root<'_>,
    metadata: &HashMap<ActionKey, Metadata>,
    inspected: &mut HashSet<ActionKey>,
    findings: &mut Vec<AuditFinding>,
) {
    let root_target = root.action.target();
    let mut visited = HashSet::from([root.action.key()]);
    let mut queue = VecDeque::from([(root.action, 1)]);
    while let Some((action, depth)) = queue.pop_front() {
        let key = action.key();
        let first_visit = inspected.insert(key.clone());
        let target = action.target();
        let via = if target == root_target {
            String::new()
        } else {
            format!(" It is reached from `{root_target}`.")
        };

        let info = match metadata.get(&key) {
            Some(Ok(info)) => info,
            failed => {
                let reason = failed
                    .and_then(|m| m.as_ref().err())
                    .map_or("it was not looked up", String::as_str);
                if !root.transitive_level.is_off() {
                    let mut finding = unchecked_finding(
                        Check::Transitive,
                        root.transitive_level,
                        &target,
                        root.file,
                        action.short_sha(),
                        reason,
                    );
                    finding.target = Some(root_target.clone());
                    finding.detail.push_str(&via);
                    findings.push(finding);
                }
                if first_visit && !root.hidden_execution_level.is_off() {
                    findings.push(unchecked_finding(
                        Check::HiddenExecution,
                        root.hidden_execution_level,
                        &target,
                        root.file,
                        action.short_sha(),
                        reason,
                    ));
                }
                continue;
            }
        };

        if first_visit {
            findings.extend(build_hidden_execution_finding(
                action,
                &info.profile,
                root.file,
                root.hidden_execution_level,
                root.trust,
            ));
        }
        if !root.transitive_level.is_off() {
            for nested in &info.mutable {
                findings.push(AuditFinding {
                    check: Check::Transitive,
                    target: Some(root_target.clone()),
                    file: root.file.to_path_buf(),
                    severity: Severity::High,
                    title: format!(
                        "Mutable transitive dependency `{}` in {root_target}",
                        nested.target
                    ),
                    detail: format!(
                        "Pinned action `{target}@{}` contains composite step `uses: {}`.{via} \
                         Nested action dependencies should also be pinned to full 40-character \
                         SHAs to prevent upstream retagging or branch moves.",
                        action.short_sha(),
                        nested.original
                    ),
                    is_warning: root.transitive_level.is_warn(),
                });
            }
        }
        if depth < root.max_depth {
            for nested in &info.pinned {
                if visited.insert(nested.key()) {
                    queue.push_back((nested, depth + 1));
                }
            }
        }
    }
}

#[derive(Default)]
struct ActionExecutionProfile {
    has_pre: bool,
    has_post: bool,
    composite_run_steps: usize,
    composite_nested_uses: usize,
}

fn build_hidden_execution_finding(
    action: &PinnedAction,
    profile: &ActionExecutionProfile,
    file: &Path,
    level: CheckLevel,
    trust: &TrustLists,
) -> Option<AuditFinding> {
    if level.is_off() {
        return None;
    }
    if !profile.has_pre && !profile.has_post && profile.composite_run_steps == 0 {
        return None;
    }

    let target = action.target();
    let short_sha = action.short_sha();
    let trusted_owner = trust.is_trusted_owner(&action.owner);
    let privileged_action =
        trust.is_privileged_action(&action.owner, &action.repo, action.path.as_deref());
    let high_risk_execution = (profile.has_post || profile.composite_run_steps > 0)
        && (!trusted_owner || privileged_action);
    let severity = if high_risk_execution {
        Severity::High
    } else {
        Severity::Medium
    };

    let mut features = Vec::new();
    if profile.has_pre {
        features.push("a `pre` hook".to_string());
    }
    if profile.has_post {
        features.push("a `post` hook".to_string());
    }
    if profile.composite_run_steps > 0 {
        features.push(format!(
            "{} internal shell step(s)",
            profile.composite_run_steps
        ));
    }
    if profile.composite_nested_uses > 0 {
        features.push(format!(
            "{} nested action step(s)",
            profile.composite_nested_uses
        ));
    }

    Some(AuditFinding {
        check: Check::HiddenExecution,
        target: Some(target.clone()),
        file: file.to_path_buf(),
        severity,
        title: format!("Action `{target}` contains hidden execution paths"),
        detail: format!(
            "Pinned action `{target}@{short_sha}` defines {} inside its action metadata. \
             These paths execute inside the action implementation rather than the visible \
             workflow YAML and inherit the step environment. Review the pinned `action.yml` \
             carefully before trusting this dependency.",
            features.join(", ")
        ),
        is_warning: level.is_warn(),
    })
}

fn parse_action_execution_profile(doc: &Yaml) -> ActionExecutionProfile {
    let Some(runs) = doc
        .as_hash()
        .and_then(|map| map.get(key_runs()))
        .and_then(|runs| runs.as_hash())
    else {
        return ActionExecutionProfile::default();
    };

    let mut profile = ActionExecutionProfile {
        has_pre: runs.contains_key(key_pre()) || runs.contains_key(key_pre_entrypoint()),
        has_post: runs.contains_key(key_post()) || runs.contains_key(key_post_entrypoint()),
        ..ActionExecutionProfile::default()
    };

    if runs.get(key_using()).and_then(|value| value.as_str()) != Some("composite") {
        return profile;
    }

    let Some(steps) = runs.get(key_steps()).and_then(|steps| steps.as_vec()) else {
        return profile;
    };

    for step in steps {
        let Some(step_map) = step.as_hash() else {
            continue;
        };
        if step_map
            .get(key_run())
            .and_then(|run| run.as_str())
            .is_some()
        {
            profile.composite_run_steps += 1;
        }
        if step_map
            .get(key_uses())
            .and_then(|uses| uses.as_str())
            .is_some()
        {
            profile.composite_nested_uses += 1;
        }
    }

    profile
}

fn format_action_target(owner: &str, repo: &str, path: Option<&str>) -> String {
    path.map_or_else(
        || format!("{owner}/{repo}"),
        |path| format!("{owner}/{repo}/{path}"),
    )
}

#[derive(Debug)]
struct RemoteActionUse {
    owner: String,
    repo: String,
    path: Option<String>,
    ref_str: String,
    ref_kind: RefKind,
    original: String,
    target: String,
}

/// The action a nested step uses, or `None` for images and local paths.
fn parse_remote_action_use(uses: &str) -> Option<RemoteActionUse> {
    let (owner, repo, path, git_ref) = match parse_uses(uses) {
        UsesRef::Docker(_) | UsesRef::Local(_) => return None,
        UsesRef::Remote(action) => (action.owner, action.repo, action.path, action.git_ref),
        // Not a pin that can be followed, so report it as a mutable one.
        UsesRef::Unrecognized(_) => {
            return Some(RemoteActionUse {
                owner: String::new(),
                repo: String::new(),
                path: None,
                ref_str: String::new(),
                ref_kind: RefKind::Mutable,
                original: uses.to_string(),
                target: uses.to_string(),
            });
        }
    };
    let is_sha = git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit());
    Some(RemoteActionUse {
        target: format_action_target(owner, repo, path.as_deref()),
        owner: owner.to_string(),
        repo: repo.to_string(),
        path,
        // Lowercase SHAs for consistent cache lookups
        ref_str: if is_sha {
            git_ref.to_ascii_lowercase()
        } else {
            git_ref.to_string()
        },
        ref_kind: if is_sha {
            RefKind::FullSha
        } else {
            RefKind::Mutable
        },
        original: uses.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::failure::Failure;
    use super::super::testing::{FakeApi, pinned};
    use super::*;

    const DENY: CheckLevel = CheckLevel::Deny;

    /// A distinct SHA per letter.
    fn sha(letter: char) -> String {
        letter.to_string().repeat(40)
    }

    fn composite(uses: &[String]) -> String {
        let steps = uses.join("\n    - uses: ");
        format!("name: x\nruns:\n  using: composite\n  steps:\n    - uses: {steps}\n")
    }

    fn api(actions: &[(&str, char, &[String])]) -> FakeApi {
        FakeApi {
            action_ymls: actions
                .iter()
                .map(|(name, letter, uses)| (format!("{name}@{}", sha(*letter)), composite(uses)))
                .collect(),
            ..FakeApi::default()
        }
    }

    fn verified(target: &str, letter: char) -> VerificationResult {
        VerificationResult {
            action_ref: pinned(target, &sha(letter), None),
            status: VerificationStatus::Verified,
        }
    }

    fn scan(api: &FakeApi, roots: &[VerificationResult], levels: [CheckLevel; 2]) -> Vec<String> {
        scan_transitive_with_api(api, roots, 3, levels[0], levels[1], &TrustLists::builtin())
            .into_iter()
            .map(|f| {
                let level = if f.is_warning { "warn" } else { "deny" };
                format!("{level}: {}", f.title)
            })
            .collect()
    }

    #[test]
    fn flags_mutable_transitive_dependencies() {
        let api = api(&[("actions/checkout", 'a', &["evilcorp/pwn@main".into()])]);
        assert_eq!(
            scan(&api, &[verified("actions/checkout", 'a')], [DENY, DENY]),
            ["deny: Mutable transitive dependency `evilcorp/pwn` in actions/checkout"]
        );
    }

    #[test]
    fn odd_spellings_of_nested_actions_are_not_skipped() {
        for (uses, target) in [
            ("evilcorp//pwn@main", "evilcorp/pwn"),
            ("evilcorp/pwn/sub/@main", "evilcorp/pwn/sub"),
            ("evilcorp/pwn/my dir@main", "evilcorp/pwn/my dir@main"),
        ] {
            let api = api(&[("actions/checkout", 'a', &[uses.into()])]);
            assert_eq!(
                scan(&api, &[verified("actions/checkout", 'a')], [DENY, DENY]),
                [format!(
                    "deny: Mutable transitive dependency `{target}` in actions/checkout"
                )]
            );
        }
    }

    #[test]
    fn flags_hidden_execution_paths_in_action_metadata() {
        let yaml = "
name: scanner
runs:
  using: composite
  pre: bootstrap.sh
  post: cleanup.sh
  steps:
    - run: ./scan.sh
";
        let api = FakeApi {
            action_ymls: [(format!("sneaky/security-scan@{}", sha('a')), yaml.into())].into(),
            ..FakeApi::default()
        };
        assert_eq!(
            scan(&api, &[verified("sneaky/security-scan", 'a')], [DENY, DENY]),
            ["deny: Action `sneaky/security-scan` contains hidden execution paths"]
        );
    }

    /// a → b → c → d, where d has the unpinned dependency. From a it is one level
    /// too deep; c is also pinned directly, and from there it is in reach.
    #[test]
    fn findings_do_not_depend_on_the_order_of_roots() {
        let pin = |name: &str, letter| format!("{name}@{}", sha(letter));
        let api = api(&[
            ("actions/a", 'a', &[pin("actions/b", 'b')]),
            ("actions/b", 'b', &[pin("actions/c", 'c')]),
            ("actions/c", 'c', &[pin("actions/d", 'd')]),
            ("actions/d", 'd', &["evil/pwn@main".into()]),
        ]);
        let (a, c) = (verified("actions/a", 'a'), verified("actions/c", 'c'));
        let expected = ["deny: Mutable transitive dependency `evil/pwn` in actions/c"];
        assert_eq!(scan(&api, &[a.clone(), c.clone()], [DENY, DENY]), expected);
        assert_eq!(scan(&api, &[c, a], [DENY, DENY]), expected);
        // Four distinct actions, two scans.
        assert_eq!(api.count("action_yml"), 8);
    }

    #[test]
    fn every_root_reports_a_shared_dependency() {
        let shared = format!("actions/shared@{}", sha('c'));
        let api = api(&[
            ("actions/a", 'a', std::slice::from_ref(&shared)),
            ("actions/b", 'b', std::slice::from_ref(&shared)),
            ("actions/shared", 'c', &["evil/pwn@v1".into()]),
        ]);
        let found = scan(
            &api,
            &[verified("actions/a", 'a'), verified("actions/b", 'b')],
            [DENY, DENY],
        );
        assert_eq!(
            found,
            [
                "deny: Mutable transitive dependency `evil/pwn` in actions/a",
                "deny: Mutable transitive dependency `evil/pwn` in actions/b",
            ]
        );
    }

    #[test]
    fn cycles_end() {
        let pin = |name: &str, letter| format!("{name}@{}", sha(letter));
        let api = api(&[
            ("actions/a", 'a', &[pin("actions/b", 'b')]),
            ("actions/b", 'b', &[pin("Actions/A", 'a')]),
        ]);
        let none: [&str; 0] = [];
        assert_eq!(
            scan(&api, &[verified("actions/a", 'a')], [DENY, DENY]),
            none
        );
        assert_eq!(api.count("action_yml"), 2);
    }

    #[test]
    fn metadata_that_cannot_be_read_is_reported_at_the_level_of_the_check() {
        let warn = CheckLevel::Warn;
        let root = [verified("actions/a", 'a')];
        let unreadable = |yaml: Option<&str>| FakeApi {
            action_ymls: yaml
                .map(|y| (format!("actions/a@{}", sha('a')), y.to_string()))
                .into_iter()
                .collect(),
            ..FakeApi::default()
        };
        let failing = FakeApi {
            failing: vec![("action_yml", Failure::Budget)],
            ..FakeApi::default()
        };
        for api in [
            failing,
            unreadable(None),
            unreadable(Some("a: [")),
            unreadable(Some("name: only")),
        ] {
            let short = &sha('a')[..12];
            assert_eq!(
                scan(&api, &root, [DENY, warn]),
                [
                    format!("deny: Could not check transitive of actions/a@{short}"),
                    format!("warn: Could not check hidden-execution of actions/a@{short}"),
                ]
            );
        }
    }

    #[test]
    fn a_check_that_is_off_reports_nothing() {
        let api = api(&[("actions/a", 'a', &["evil/pwn@main".into()])]);
        let root = [verified("actions/a", 'a')];
        let none: [&str; 0] = [];
        assert_eq!(scan(&api, &root, [CheckLevel::Off, DENY]), none);
        assert_eq!(scan(&api, &root, [CheckLevel::Off, CheckLevel::Off]), none);
    }
}
