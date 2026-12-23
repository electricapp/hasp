//! What each file runs with: the events that can start it and the token it
//! gets. Local reusable workflows and local actions inherit both from whatever
//! calls them, through any number of levels.

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

use super::{key_jobs, key_on, key_permissions, key_runs, key_steps, key_uses};
use crate::scanner::{UsesRef, parse_uses};

// ─── Triggers ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum TriggerKind {
    Push,
    PullRequest,
    PullRequestTarget,
    PullRequestReview,
    PullRequestReviewComment,
    WorkflowRun,
    WorkflowDispatch,
    WorkflowCall,
    Schedule,
    IssueComment,
    Issues,
    Discussion,
    DiscussionComment,
    RepositoryDispatch,
    Release,
    Other,
}

impl TriggerKind {
    const fn parse(name: &str) -> Self {
        match name.as_bytes() {
            b"push" => Self::Push,
            b"pull_request" => Self::PullRequest,
            b"pull_request_target" => Self::PullRequestTarget,
            b"pull_request_review" => Self::PullRequestReview,
            b"pull_request_review_comment" => Self::PullRequestReviewComment,
            b"workflow_run" => Self::WorkflowRun,
            b"workflow_dispatch" => Self::WorkflowDispatch,
            b"workflow_call" => Self::WorkflowCall,
            b"schedule" => Self::Schedule,
            b"issue_comment" => Self::IssueComment,
            b"issues" => Self::Issues,
            b"discussion" => Self::Discussion,
            b"discussion_comment" => Self::DiscussionComment,
            b"repository_dispatch" => Self::RepositoryDispatch,
            b"release" => Self::Release,
            _ => Self::Other,
        }
    }

    /// Triggers that can carry attacker-influenced content into a workflow:
    /// fork PRs, issue/discussion bodies, review bodies,
    /// `repository_dispatch` `client_payload`, and `workflow_dispatch`
    /// `inputs`. The executing token is typically unprivileged for these
    /// events, but any payload they produce can later be consumed by a
    /// privileged `workflow_run` sink — so for cross-workflow taint
    /// analysis they're all sources of untrusted data. `workflow_dispatch`
    /// is included because many repos proxy dispatch via chatops bots or
    /// external triggers that effectively make inputs attacker-controllable.
    pub(super) const fn is_untrusted_input(self) -> bool {
        matches!(
            self,
            Self::PullRequest
                | Self::PullRequestTarget
                | Self::PullRequestReview
                | Self::PullRequestReviewComment
                | Self::IssueComment
                | Self::Issues
                | Self::Discussion
                | Self::DiscussionComment
                | Self::RepositoryDispatch
                | Self::WorkflowDispatch
        )
    }

    /// Subset of `is_untrusted_input` that requires write access to fire
    /// (or a write-equivalent integration like a chatops dispatch bot).
    /// These are still untrusted in the paranoid model — anyone who
    /// proxies them effectively makes the inputs attacker-controllable —
    /// but they're noticeably less reachable than fork-PR sources, so the
    /// artifact-flow finding downgrades from Critical to High when the
    /// *only* untrusted triggers on a source are dispatch-class events.
    pub(super) const fn is_dispatch_only_input(self) -> bool {
        matches!(self, Self::WorkflowDispatch | Self::RepositoryDispatch)
    }

    /// Triggers an outside contributor can fire or whose payload they shape,
    /// making an unpinned download in the same run more dangerous. Includes
    /// `workflow_run`, whose upstream may itself be started by a fork PR.
    pub(super) const fn is_contributor_reachable(self) -> bool {
        matches!(
            self,
            Self::PullRequest
                | Self::PullRequestTarget
                | Self::PullRequestReview
                | Self::PullRequestReviewComment
                | Self::IssueComment
                | Self::WorkflowRun
        )
    }
}

/// Trigger kinds in an `on:` value: a name, a list of names, or a mapping.
fn parse_triggers(on: Option<&Yaml>) -> BTreeSet<TriggerKind> {
    let names: Vec<&Yaml> = match on {
        Some(name @ Yaml::String(_)) => vec![name],
        Some(Yaml::Array(names)) => names.iter().collect(),
        Some(Yaml::Hash(events)) => events.keys().collect(),
        _ => Vec::new(),
    };
    names
        .into_iter()
        .filter_map(Yaml::as_str)
        .map(TriggerKind::parse)
        .collect()
}

// ─── Permissions ─────────────────────────────────────────────────────────────

/// Whether a job's token can write anything: decided by the job's own
/// `permissions:`, else the workflow's, else `inherited`.
///
/// Callers pass `true` for `inherited` unless they know better. GitHub's
/// default for new repositories is read-only, but org and repo settings can
/// make it write-all, so assuming the worst avoids silent false negatives. A
/// workflow can rule it out with an explicit `permissions:` block.
pub(super) fn can_write(job: &Hash, workflow: &Hash, inherited: bool) -> bool {
    [job, workflow]
        .iter()
        .find_map(|map| map.get(key_permissions()))
        .map_or(inherited, grants_write)
}

/// Anything other than a documented read-only form counts as write access.
fn grants_write(permissions: &Yaml) -> bool {
    if let Some(all) = permissions.as_str() {
        return !matches!(all, "read-all" | "read" | "none" | "");
    }
    permissions.as_hash().is_none_or(|scopes| {
        scopes
            .values()
            .any(|level| !matches!(level.as_str(), Some("read" | "none")))
    })
}

// ─── Files and the calls between them ────────────────────────────────────────

/// A job, or the `runs:` block of an action.
pub(super) struct Group<'a> {
    /// `jobs.<id>` or `runs`.
    pub(super) label: String,
    pub(super) id: &'a str,
    pub(super) map: &'a Hash,
    pub(super) steps: &'a [Yaml],
    pub(super) can_write: bool,
}

impl<'a> Group<'a> {
    fn new(label: String, id: &'a str, map: &'a Hash) -> Self {
        let steps = map
            .get(key_steps())
            .and_then(Yaml::as_vec)
            .map_or(&[][..], Vec::as_slice);
        Self {
            label,
            id,
            map,
            steps,
            can_write: true,
        }
    }

    /// Steps that are mappings, with their index.
    pub(super) fn steps(&self) -> impl Iterator<Item = (usize, &'a Hash)> + use<'a> {
        self.steps
            .iter()
            .enumerate()
            .filter_map(|(index, step)| Some((index, step.as_hash()?)))
    }
}

/// One workflow or local action file.
pub(super) struct Unit<'a> {
    pub(super) file: &'a Path,
    pub(super) map: &'a Hash,
    pub(super) is_action: bool,
    pub(super) groups: Vec<Group<'a>>,
    /// Triggers in the file's own `on:`.
    pub(super) own_triggers: BTreeSet<TriggerKind>,
    /// Workflows whose runs can include this file, as unit indexes. Contains
    /// the file itself when an event can start it directly.
    pub(super) entry_points: BTreeSet<usize>,
    /// Events that can start a run which includes this file.
    pub(super) triggers: BTreeSet<TriggerKind>,
}

/// A job or step in unit `from` that uses the local file `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Call {
    pub(super) from: usize,
    pub(super) group: usize,
    /// `None` when the job itself calls a reusable workflow.
    pub(super) step: Option<usize>,
    pub(super) to: usize,
}

pub(super) struct Context<'a> {
    pub(super) units: Vec<Unit<'a>>,
    pub(super) calls: Vec<Call>,
}

impl<'a> Context<'a> {
    pub(super) fn new(workflows: &'a [(PathBuf, Yaml)], actions: &'a [(PathBuf, Yaml)]) -> Self {
        let mut units: Vec<Unit<'a>> = workflows
            .iter()
            .filter_map(|(file, doc)| Some(Unit::workflow(file, doc.as_hash()?)))
            .collect();
        units.extend(
            actions
                .iter()
                .filter_map(|(file, doc)| Some(Unit::action(file, doc.as_hash()?))),
        );
        let calls = find_calls(&units);
        let mut context = Self { units, calls };
        context.spread_entry_points();
        context.spread_permissions();
        context
    }

    fn spread_entry_points(&mut self) {
        let mut called = vec![false; self.units.len()];
        for call in &self.calls {
            called[call.to] = true;
        }
        let started: BTreeSet<usize> = (0..self.units.len())
            .filter(|&index| self.units[index].is_started_by_events())
            .collect();
        for (index, unit) in self.units.iter_mut().enumerate() {
            if started.contains(&index) {
                unit.entry_points.insert(index);
            } else if unit.is_action && !called[index] {
                // Found on disk but its caller could not be matched (a symlink,
                // say), so assume any workflow may use it.
                unit.entry_points.clone_from(&started);
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for call in &self.calls {
                let inherited = self.units[call.from].entry_points.clone();
                let target = &mut self.units[call.to].entry_points;
                let before = target.len();
                target.extend(inherited);
                changed |= target.len() != before;
            }
        }
        for index in 0..self.units.len() {
            self.units[index].triggers = self.units[index]
                .entry_points
                .iter()
                .flat_map(|&entry| self.units[entry].own_triggers.iter().copied())
                .collect();
        }
    }

    fn spread_permissions(&mut self) {
        // Start from "read-only" for files that only run when called, and widen
        // until nothing changes.
        let mut inherited: Vec<bool> = self.units.iter().map(Unit::is_started_by_events).collect();
        let mut called = vec![false; self.units.len()];
        for call in &self.calls {
            called[call.to] = true;
        }
        for (index, inherited) in inherited.iter_mut().enumerate() {
            // No caller, or none that an event is known to start.
            *inherited |= !called[index] || self.units[index].entry_points.is_empty();
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (unit, &inherited) in self.units.iter_mut().zip(&inherited) {
                for group in &mut unit.groups {
                    group.can_write = can_write(group.map, unit.map, inherited);
                }
            }
            for call in &self.calls {
                if self.units[call.from].groups[call.group].can_write && !inherited[call.to] {
                    inherited[call.to] = true;
                    changed = true;
                }
            }
        }
    }
}

impl<'a> Unit<'a> {
    fn workflow(file: &'a Path, map: &'a Hash) -> Self {
        let jobs = map.get(key_jobs()).and_then(Yaml::as_hash);
        let groups = jobs
            .into_iter()
            .flatten()
            .filter_map(|(id, job)| {
                let id = id.as_str().unwrap_or("unknown");
                Some(Group::new(format!("jobs.{id}"), id, job.as_hash()?))
            })
            .collect();
        Self::new(file, map, false, groups)
    }

    fn action(file: &'a Path, map: &'a Hash) -> Self {
        let runs = map.get(key_runs()).and_then(Yaml::as_hash);
        let groups = runs
            .map(|runs| Group::new("runs".to_string(), "runs", runs))
            .into_iter()
            .collect();
        Self::new(file, map, true, groups)
    }

    fn new(file: &'a Path, map: &'a Hash, is_action: bool, groups: Vec<Group<'a>>) -> Self {
        Self {
            file,
            map,
            is_action,
            groups,
            own_triggers: if is_action {
                BTreeSet::new()
            } else {
                parse_triggers(map.get(key_on()))
            },
            entry_points: BTreeSet::new(),
            triggers: BTreeSet::new(),
        }
    }

    /// True when an event can start this file, rather than only a caller.
    fn is_started_by_events(&self) -> bool {
        self.own_triggers
            .iter()
            .any(|trigger| *trigger != TriggerKind::WorkflowCall)
    }
}

fn find_calls(units: &[Unit<'_>]) -> Vec<Call> {
    // Keyed by the path a `uses:` value would give, which for an action is its
    // directory.
    let mut by_path: HashMap<&Path, usize> = HashMap::new();
    for (index, unit) in units.iter().enumerate() {
        let path = if unit.is_action {
            unit.file.parent().unwrap_or(unit.file)
        } else {
            unit.file
        };
        by_path.entry(path).or_insert(index);
    }
    let resolve = |from: usize, uses: Option<&Yaml>| -> Vec<usize> {
        let Some(UsesRef::Local(path)) = uses.and_then(Yaml::as_str).map(parse_uses) else {
            return Vec::new();
        };
        let relative = normalize(&path);
        if let Some(root) = repo_root(units[from].file) {
            let exact = by_path.get(root.join(&relative).as_path());
            return exact.copied().into_iter().collect();
        }
        // No `.github` above the caller to anchor the path, so accept every
        // file it could mean.
        by_path
            .iter()
            .filter(|(candidate, _)| candidate.ends_with(&relative))
            .map(|(_, &index)| index)
            .collect()
    };
    let mut calls = Vec::new();
    for (from, unit) in units.iter().enumerate() {
        for (group, job) in unit.groups.iter().enumerate() {
            let job_uses = (!unit.is_action).then(|| job.map.get(key_uses())).flatten();
            let steps = job
                .steps()
                .map(|(step, map)| (Some(step), map.get(key_uses())));
            for (step, uses) in std::iter::once((None, job_uses)).chain(steps) {
                let mut targets = resolve(from, uses);
                targets.sort_unstable();
                calls.extend(
                    targets
                        .into_iter()
                        .filter(|&to| units[to].is_action == step.is_some())
                        .map(|to| Call {
                            from,
                            group,
                            step,
                            to,
                        }),
                );
            }
        }
    }
    calls
}

/// The directory that holds the innermost `.github` above `file`.
fn repo_root(file: &Path) -> Option<&Path> {
    file.ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == ".github"))
        .and_then(Path::parent)
}

/// Resolve `.` and `..` without touching the file system.
fn normalize(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in Path::new(path).components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn files(sources: &[(&str, &str)]) -> Vec<(PathBuf, Yaml)> {
        sources
            .iter()
            .map(|(path, source)| {
                let doc = yaml_rust2::YamlLoader::load_from_str(source)
                    .unwrap()
                    .remove(0);
                (PathBuf::from(path), doc)
            })
            .collect()
    }

    #[test]
    fn effective_permissions_prefer_the_job_then_the_workflow() {
        let docs = files(&[(
            "p.yml",
            "none: {}\nempty: {permissions: {}}\nread: {permissions: {contents: read}}\nwrite: {permissions: {contents: write}}\nall: {permissions: write-all}\nbad: {permissions: 42}\nblank: {permissions: }\n",
        )]);
        let map = |name: &str| docs[0].1[name].as_hash().unwrap();
        for (job, workflow, expected) in [
            ("none", "none", true),
            ("none", "empty", false),
            ("none", "read", false),
            ("empty", "none", false),
            ("empty", "all", false),
            ("read", "write", false),
            ("write", "empty", true),
            ("none", "write", true),
            ("bad", "read", true),
            ("blank", "read", true),
        ] {
            assert_eq!(
                can_write(map(job), map(workflow), true),
                expected,
                "job {job}, workflow {workflow}"
            );
        }
        assert!(!can_write(map("none"), map("none"), false));
    }

    #[test]
    fn callees_inherit_triggers_and_permissions_through_cycles() {
        let workflows = files(&[
            (
                "/r/.github/workflows/top.yml",
                "on: pull_request_target\njobs:\n  j:\n    permissions: {contents: read}\n    uses: ./.github/workflows/mid.yml\n",
            ),
            (
                "/r/.github/workflows/mid.yml",
                "on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/leaf.yml\n",
            ),
            (
                "/r/.github/workflows/leaf.yml",
                "on: workflow_call\njobs:\n  back:\n    uses: ./.github/workflows/mid.yml\n  j:\n    steps:\n      - uses: .\\tools\\act\n",
            ),
            (
                "/r/.github/workflows/lone.yml",
                "on: workflow_call\njobs:\n  j:\n    steps: []\n",
            ),
        ]);
        let actions = files(&[
            (
                "/r/tools/act/action.yml",
                "runs: {using: composite, steps: []}\n",
            ),
            (
                "/r/tools/linked/action.yml",
                "runs: {using: composite, steps: []}\n",
            ),
        ]);
        let context = Context::new(&workflows, &actions);
        for index in [0, 1, 2, 4] {
            let unit = &context.units[index];
            assert_eq!(
                unit.triggers,
                BTreeSet::from([TriggerKind::PullRequestTarget]),
                "{}",
                unit.file.display()
            );
            assert!(unit.groups.iter().all(|group| !group.can_write));
        }
        // Nothing here calls it, so another repository might, with any token.
        assert_eq!(context.units[3].triggers, BTreeSet::new());
        assert!(context.units[3].groups[0].can_write);
        // An action whose caller is unknown could be used by any workflow.
        assert_eq!(
            context.units[5].triggers,
            BTreeSet::from([TriggerKind::PullRequestTarget])
        );
        assert!(context.units[5].groups[0].can_write);
    }
}
