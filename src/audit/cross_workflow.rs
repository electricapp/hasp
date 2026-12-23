use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::OnceLock;
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

use super::context::{Context, Group, TriggerKind, Unit};
use super::expr::{Expr, Value, referenced_values, rendered_values};
use super::{
    AuditFinding, Check, Severity, find_expressions, key_if, key_name, key_on, key_run, key_uses,
    key_with,
};
use crate::scanner::{RemoteUses, UsesRef, parse_uses};

// ─── Artifact op extraction ─────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ArtifactOp {
    name: String,
    is_upload: bool,
}

/// Known artifact actions. Returns `Some(is_upload)` if the action uploads or
/// downloads artifacts.
///
/// `dawidd6/action-download-artifact` is the primary third-party lever
/// used in the tj-actions / Ultralytics family of attacks — it downloads
/// artifacts from *other* workflow runs by `run_id`, which is exactly
/// the primitive a poisoned `workflow_run` sink needs. The explicit
/// allowlist covers the popular forks; the repository name catches
/// typosquats and mirrors that are still called `download-artifact`.
fn artifact_op_from_action(action: &RemoteUses<'_>) -> Option<bool> {
    if action.is_repo("actions/upload-artifact") {
        return Some(true);
    }
    let name = action.path.as_deref().unwrap_or(action.repo);
    let name = name.rsplit('/').next().unwrap_or(name);
    let downloads = action.is_repo("actions/download-artifact")
        || action.is_repo("aochmann/actions-download-artifact")
        || action.is_repo("bettermarks/action-artifact-download")
        || ["download-artifact", "action-download-artifact"]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known));
    downloads.then_some(false)
}

/// The artifact a step uploads or downloads, if it does.
fn artifact_op(step: &Hash) -> Option<ArtifactOp> {
    let with = step.get(key_with());
    if let Some(uses) = step.get(key_uses()).and_then(Yaml::as_str)
        && let UsesRef::Remote(action) = parse_uses(uses)
        && let Some(is_upload) = artifact_op_from_action(&action)
    {
        return Some(ArtifactOp {
            name: artifact_name_from_with(with),
            is_upload,
        });
    }
    // Shell-level downloaders (`gh run download`, `curl .../artifacts/...`) and
    // `actions/github-script` calls bypass the artifact actions entirely.
    let script = with
        .and_then(Yaml::as_hash)
        .and_then(|with| with.get(&Yaml::String("script".to_string())))
        .and_then(Yaml::as_str);
    let run = step.get(key_run()).and_then(Yaml::as_str);
    let downloads = run.is_some_and(run_step_implies_artifact_download)
        || script.is_some_and(|script| {
            script.contains("downloadArtifact") || script.contains("/actions/artifacts")
        });
    downloads.then(|| ArtifactOp {
        name: "*".to_string(),
        is_upload: false,
    })
}

/// Extract the artifact name from a step's `with:` mapping. Reads `name:`
/// (used by `actions/download-artifact` ≤ v3) or `pattern:` (introduced
/// in v4 for multi-artifact downloads). Falls back to `"*"` — a wildcard
/// that matches any upload — when neither is present.
fn artifact_name_from_with(with: Option<&Yaml>) -> String {
    let Some(map) = with.and_then(|w| w.as_hash()) else {
        return "*".to_string();
    };
    for key in ["name", "pattern"] {
        if let Some((_, v)) = map.iter().find(|(k, _)| k.as_str() == Some(key))
            && let Some(s) = v.as_str()
            && !s.is_empty()
        {
            return s.to_string();
        }
    }
    "*".to_string()
}

/// Detect shell-level artifact downloads that bypass the `uses:` pattern.
/// Three classes are recognised:
///   * `gh run download <run-id>` and `gh artifact download` — the
///     canonical `gh`-CLI bypass.
///   * `gh api .../artifacts/<id>/zip` — pulls the artifact zip via the
///     REST API without any artifact-action wrapper.
///   * `curl` against `api.github.com` (or `$GITHUB_API_URL`) hitting an
///     artifacts URL — the equivalent without `gh`.
///
/// Match is intent-detection on the run string, not argument parsing;
/// false positives are acceptable. The synthesised artifact op is always
/// a wildcard name, because the shell string doesn't reliably tell us
/// which artifact is being fetched.
fn run_step_implies_artifact_download(run: &str) -> bool {
    if run.contains("gh run download") || run.contains("gh artifact download") {
        return true;
    }
    let touches_artifacts = run.contains("/artifacts/")
        || run.contains("/actions/artifacts")
        || run.contains("artifacts/");
    if !touches_artifacts {
        return false;
    }
    if run.contains("gh api") {
        return true;
    }
    if run.contains("curl") && (run.contains("api.github.com") || run.contains("GITHUB_API_URL")) {
        return true;
    }
    false
}

// ─── Per-workflow information ───────────────────────────────────────────────

/// What the checks below need to know about one workflow or local action.
struct WorkflowInfo {
    /// Value of top-level `name:` if present.
    name: Option<String>,
    /// For `on.workflow_run.workflows:` — names, filenames, or repo-relative
    /// paths of workflows that trigger this one. Resolution is deferred to
    /// `resolve_parents` / `candidate_parent_ids`, which try every plausible
    /// identity form (case-insensitive, `.yml`/`.yaml` interchangeable,
    /// `./.github/workflows/` prefix stripped) and return every workflow
    /// matching the chosen form.
    workflow_run_parents: Vec<String>,
    can_write: bool,
    artifact_ops: Vec<ArtifactOp>,
    /// True iff any `${{ ... }}` expression references one of the
    /// attacker-controlled subfields of `github.event.workflow_run.*`
    /// (`head_branch`, `head_sha`, `head_repository`, `event`,
    /// `pull_requests`, `display_title`, `triggering_actor`, `actor`,
    /// `head_commit`, `referenced_workflows`). GitHub-set subfields like
    /// `.conclusion`, `.status`, `.id`, `.run_number`, `.workflow_id`,
    /// `.created_at` are safe — they're the building blocks of the
    /// conclusion-success guard the artifact-flow finding recommends, and
    /// flagging them would penalise the exact mitigation we suggest.
    reads_attacker_controlled_event_fields: bool,
    /// True iff any step is a recognised checkout action (`actions/checkout`,
    /// `gitea/checkout-action`, `forgejo-actions/checkout`) with one of
    /// `with.{ref,repository,path,token}` containing an attacker-controlled
    /// `${{ github.event.workflow_run.<dangerous> }}` expression. This is
    /// the canonical privileged-context RCE pattern: the tainted value is
    /// interpreted as a git ref / clone target and immediately checked out
    /// into the privileged workspace.
    has_tainted_checkout_ref: bool,
}

fn extract_workflow_info(unit: &Unit<'_>) -> WorkflowInfo {
    let steps = || {
        unit.groups
            .iter()
            .flat_map(|group| group.steps().map(|(_, step)| step))
    };
    WorkflowInfo {
        name: unit
            .map
            .get(key_name())
            .and_then(Yaml::as_str)
            .map(str::to_string),
        workflow_run_parents: workflow_run_parents(unit.map.get(key_on())),
        can_write: unit.groups.iter().any(|group| group.can_write),
        artifact_ops: steps().filter_map(artifact_op).collect(),
        reads_attacker_controlled_event_fields: unit
            .groups
            .iter()
            .flat_map(|group| group.map.values())
            .any(yaml_reads_attacker_controlled_event_field),
        has_tainted_checkout_ref: steps().any(step_uses_tainted_checkout),
    }
}

/// Known checkout-action identifiers. We deliberately require an exact
/// match here rather than a `/checkout` suffix because the suffix would
/// over-match unrelated org actions like `myorg/checkout-cache`.
const CHECKOUT_ACTIONS: &[&str] = &[
    "actions/checkout",
    "gitea/checkout",
    "gitea/checkout-action",
    "forgejo-actions/checkout",
];

/// `with.*` keys that, set to an attacker-controlled expression, turn
/// `actions/checkout` into an arbitrary-fetch primitive:
///   * `ref` — git ref to check out → code execution under the privileged
///     token when the upstream is a fork.
///   * `repository` — owner/repo to clone → attacker substitutes an
///     entirely different repo whose default branch is malicious.
///   * `path` — workspace path to clone into → pairs trivially with later
///     steps that `cd $path && do_something`.
///   * `token` — credential used for the clone.
const CHECKOUT_RISK_KEYS: &[&str] = &["ref", "repository", "path", "token"];

/// Is this step a recognised checkout-action whose `with.<risk-key>`
/// contains an attacker-controlled `github.event.workflow_run.*`
/// expression?
fn step_uses_tainted_checkout(step: &Hash) -> bool {
    let Some(UsesRef::Remote(action)) = step.get(key_uses()).and_then(Yaml::as_str).map(parse_uses)
    else {
        return false;
    };
    let Some(with) = step.get(key_with()).and_then(Yaml::as_hash) else {
        return false;
    };
    CHECKOUT_ACTIONS.iter().any(|known| action.is_repo(known))
        && with.iter().any(|(key, value)| {
            key.as_str()
                .is_some_and(|key| CHECKOUT_RISK_KEYS.contains(&key))
                && value.as_str().is_some_and(|text| {
                    find_expressions(text)
                        .into_iter()
                        .flat_map(rendered_values)
                        .any(|value| is_dangerous_event_field(&value))
                })
        })
}

/// Parent references in `on.workflow_run.workflows:`, a name or a list of them.
/// Conclusion-success gating is NOT detected here — it's a property of `if:`
/// expressions. (Notably, `on.workflow_run.types: [completed]` is the
/// event-timing filter, NOT a conclusion gate.)
fn workflow_run_parents(on: Option<&Yaml>) -> Vec<String> {
    let field = |value: &Yaml, name: &str| {
        value
            .as_hash()?
            .get(&Yaml::String(name.to_string()))
            .cloned()
    };
    match on
        .and_then(|on| field(on, "workflow_run"))
        .and_then(|event| field(&event, "workflows"))
    {
        Some(Yaml::String(name)) => vec![name],
        Some(Yaml::Array(names)) => names.into_iter().filter_map(Yaml::into_string).collect(),
        _ => Vec::new(),
    }
}

// ─── Attacker-controlled event-field allowlist ──────────────────────────────

/// Subfields of `github.event.workflow_run.*` that are attacker-controlled
/// when the upstream workflow was triggered by a fork PR. Anything NOT in
/// this list (`.conclusion`, `.status`, `.id`, `.run_id`, `.run_number`,
/// `.workflow_id`, `.created_at`, `.updated_at`, `.run_started_at`,
/// `.html_url`, `.jobs_url`, `.logs_url`, `.path`, etc.) is set by GitHub,
/// not by the attacker, and is safe to read — that's how a user writes
/// the conclusion-success guard the artifact-flow finding recommends.
const DANGEROUS_WORKFLOW_RUN_FIELDS: &[&str] = &[
    "head_branch",
    "head_sha",
    "head_repository",
    "head_commit",
    "display_title",
    "pull_requests",
    "event",
    "triggering_actor",
    "actor",
    "referenced_workflows",
];

fn is_dangerous_event_field(value: &Value) -> bool {
    static PATTERNS: OnceLock<Vec<String>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            DANGEROUS_WORKFLOW_RUN_FIELDS
                .iter()
                .map(|field| format!("github.event.workflow_run.{field}"))
                .collect()
        })
        .iter()
        .any(|pattern| value.reaches(pattern))
}

fn yaml_reads_attacker_controlled_event_field(y: &Yaml) -> bool {
    #[allow(clippy::wildcard_enum_match_arm)] // Yaml has many non-string/array/hash variants
    match y {
        Yaml::String(s) => find_expressions(s)
            .into_iter()
            .flat_map(referenced_values)
            .any(|value| is_dangerous_event_field(&value)),
        Yaml::Hash(m) => m
            .iter()
            .any(|(_, v)| yaml_reads_attacker_controlled_event_field(v)),
        Yaml::Array(a) => a.iter().any(yaml_reads_attacker_controlled_event_field),
        _ => false,
    }
}

// ─── Conclusion-success gates ───────────────────────────────────────────────

/// Whether an `if:` lets its job or step run only for some upstream outcomes.
///
/// We deliberately require `conclusion == 'success'` and do NOT accept
/// `conclusion != 'failure'` — `cancelled`, `skipped`, `timed_out`,
/// `neutral`, `action_required`, and `stale` all satisfy the `!= 'failure'`
/// predicate, and an attacker who can force the upstream to cancel (e.g.
/// via `cancel-in-progress` concurrency) bypasses the looser form.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Runs only after a successful upstream run, or never.
    Success,
    /// Runs only after an unsuccessful one, such as a failure notifier.
    Unsuccessful,
    Open,
}

fn gate(holder: &Hash) -> Gate {
    let allowed = holder
        .get(key_if())
        .and_then(condition)
        .and_then(|condition| condition.upstream_conclusions(true));
    match allowed {
        Some(allowed) if allowed.iter().all(|conclusion| conclusion == "success") => Gate::Success,
        Some(allowed) if !allowed.contains("success") => Gate::Unsuccessful,
        _ => Gate::Open,
    }
}

fn condition(value: &Yaml) -> Option<Expr> {
    value.as_bool().map_or_else(
        || Expr::parse_condition(value.as_str()?),
        |constant| Expr::parse(&constant.to_string()),
    )
}

/// Gate of every job in a file, by group index. A job that `needs:` a gated one
/// is skipped along with it, unless its own `if:` calls `always()` or similar.
fn job_gates(unit: &Unit<'_>) -> Vec<Gate> {
    let mut gates: Vec<Gate> = unit.groups.iter().map(|job| gate(job.map)).collect();
    let mut dependents: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, job) in unit.groups.iter().enumerate() {
        let needs = match job.map.get(&Yaml::String("needs".to_string())) {
            Some(Yaml::Array(needs)) => needs.as_slice(),
            Some(name) => std::slice::from_ref(name),
            None => continue,
        };
        if job.map.get(key_if()).is_none_or(respects_needs) {
            for name in needs.iter().filter_map(Yaml::as_str) {
                dependents.entry(name).or_default().push(index);
            }
        }
    }
    let mut queue: Vec<usize> = (0..gates.len())
        .filter(|&index| gates[index] == Gate::Success)
        .collect();
    while let Some(index) = queue.pop() {
        for dependent in dependents.remove(unit.groups[index].id).unwrap_or_default() {
            if gates[dependent] != Gate::Success {
                gates[dependent] = Gate::Success;
                queue.push(dependent);
            }
        }
    }
    gates
}

/// False when an `if:` can run its job after a skipped or failed dependency.
/// GitHub adds `success() &&` itself unless a status function is used.
fn respects_needs(value: &Yaml) -> bool {
    let is_success = |expr: &Expr| matches!(expr, Expr::Call(name, _) if name == "success");
    let Some(condition) = condition(value) else {
        return false;
    };
    let mut uses_status = false;
    condition.visit(&mut |inner| {
        uses_status |= matches!(
            inner,
            Expr::Call(name, _)
                if matches!(name.as_str(), "always" | "failure" | "cancelled" | "success")
        );
    });
    let requires_success = if let Expr::And(items) = &condition {
        items.iter().any(is_success)
    } else {
        is_success(&condition)
    };
    !uses_status || requires_success
}

/// Which files do everything that depends on the upstream run only after it
/// succeeded, by unit index.
fn guarded_files(context: &Context<'_>) -> Vec<bool> {
    let consumes_itself = |step: &Hash| {
        artifact_op(step).is_some_and(|op| !op.is_upload) || step_uses_tainted_checkout(step)
    };
    let mut consumes: Vec<bool> = context
        .units
        .iter()
        .map(|unit| {
            unit.groups
                .iter()
                .flat_map(Group::steps)
                .any(|(_, step)| consumes_itself(step))
        })
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for call in &context.calls {
            if consumes[call.to] && !consumes[call.from] {
                consumes[call.from] = true;
                changed = true;
            }
        }
    }

    // Assume every file is guarded and correct that until nothing changes.
    let mut guarded = vec![true; context.units.len()];
    let jobs: Vec<Vec<Gate>> = context.units.iter().map(job_gates).collect();
    let mut calls: HashMap<(usize, usize, Option<usize>), Vec<usize>> = HashMap::new();
    for call in &context.calls {
        calls
            .entry((call.from, call.group, call.step))
            .or_default()
            .push(call.to);
    }
    let callees = |unit, group, step| calls.get(&(unit, group, step)).map_or(&[][..], |c| c);
    changed = true;
    while changed {
        changed = false;
        for (index, unit) in context.units.iter().enumerate() {
            if !guarded[index] {
                continue;
            }
            let job_is_guarded = |group: usize, job: &Group<'_>| {
                let called = callees(index, group, None);
                // Once anything here consumes the upstream's output, only
                // the steps that do have to wait for its success.
                let matters = |step: usize, map: &Hash| {
                    !consumes[index]
                        || consumes_itself(map)
                        || callees(index, group, Some(step))
                            .iter()
                            .any(|&to| consumes[to] && !guarded[to])
                };
                let steps_wait = job
                    .steps()
                    .all(|(step, map)| !matters(step, map) || gate(map) == Gate::Success);
                match jobs[index][group] {
                    Gate::Success => true,
                    _ if consumes[index] => {
                        steps_wait && called.iter().all(|&to| !consumes[to] || guarded[to])
                    }
                    Gate::Unsuccessful => true,
                    Gate::Open if called.is_empty() => steps_wait && !job.steps.is_empty(),
                    Gate::Open => called.iter().all(|&to| guarded[to]),
                }
            };
            if !unit
                .groups
                .iter()
                .enumerate()
                .all(|(group, job)| job_is_guarded(group, job))
            {
                guarded[index] = false;
                changed = true;
            }
        }
    }
    guarded
}

// ─── Graph assembly ─────────────────────────────────────────────────────────

struct Graph<'a> {
    context: &'a Context<'a>,
    /// Same order as `context.units`.
    workflows: Vec<WorkflowInfo>,
    /// Map from a normalized workflow identity to the workflows that
    /// claim that identity. Lookup is case-insensitive (all keys are
    /// lowercased). Two workflows can share an identity legitimately
    /// when filesystems are case-sensitive — `CI.yml` and `ci.yml`
    /// both lowercase to `ci.yml` — so the value is a `Vec` and a
    /// reference to that identity resolves to ALL matching workflows.
    by_identity: HashMap<String, Vec<usize>>,
}

impl<'a> Graph<'a> {
    fn new(context: &'a Context<'a>) -> Self {
        let workflows: Vec<_> = context.units.iter().map(extract_workflow_info).collect();
        let mut by_identity: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, (unit, info)) in context.units.iter().zip(&workflows).enumerate() {
            if unit.is_action {
                continue;
            }
            for form in info
                .name
                .iter()
                .cloned()
                .chain(index_forms_for_self(unit.file))
            {
                by_identity
                    .entry(form.to_lowercase())
                    .or_default()
                    .push(idx);
            }
        }
        // Each workflow inserts multiple identity forms — dedupe per-key so a
        // single workflow doesn't appear multiple times in its own entry list.
        for indices in by_identity.values_mut() {
            indices.sort_unstable();
            indices.dedup();
        }
        Self {
            context,
            workflows,
            by_identity,
        }
    }

    /// Resolve a parent reference to every workflow whose identity matches.
    /// A single reference may match multiple workflows when filenames
    /// collide case-insensitively. Empty if no identity form matches.
    fn resolve_parents(&self, parent: &str) -> &[usize] {
        candidate_parent_ids(parent)
            .iter()
            .find_map(|id| self.by_identity.get(id))
            .map_or(&[], Vec::as_slice)
    }

    /// `workflow_run`-triggered workflows whose runs include file `index`.
    fn sinks_containing(&self, index: usize) -> impl Iterator<Item = usize> {
        let units = &self.context.units;
        units[index].entry_points.iter().copied().filter(|&entry| {
            units[entry]
                .own_triggers
                .contains(&TriggerKind::WorkflowRun)
        })
    }

    /// Workflows with an untrusted trigger whose completion can start a run
    /// that includes file `index`. Without an allowlist that is any of them.
    fn untrusted_upstreams(&self, index: usize) -> BTreeSet<usize> {
        let units = &self.context.units;
        let mut upstreams = BTreeSet::new();
        for sink in self.sinks_containing(index) {
            let parents = &self.workflows[sink].workflow_run_parents;
            if parents.is_empty() {
                upstreams.extend(0..units.len());
            }
            upstreams.extend(
                parents
                    .iter()
                    .flat_map(|parent| self.resolve_parents(parent)),
            );
        }
        upstreams.retain(|&upstream| {
            units[upstream]
                .own_triggers
                .iter()
                .any(|trigger| trigger.is_untrusted_input())
        });
        upstreams
    }
}

/// Produce every identity form a workflow file should be indexable under:
/// the workflow's `name:`, the filename, the file stem, the repo-relative
/// path with and without extension, plus the `.yml`↔`.yaml` cross-pair so
/// a sink that wrote `workflows: [ci.yaml]` resolves to `ci.yml` on disk.
/// All forms are lowercased at the indexing site (`build_graph` /
/// `resolve_parents`) for case-insensitive matching.
fn index_forms_for_self(file: &Path) -> Vec<String> {
    let mut v = Vec::new();
    let as_string = file.to_string_lossy().to_string();
    v.push(as_string.clone());
    if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
        v.push(name.to_string());
        // The `.yml`↔`.yaml` cross-pair is only meaningful at the filename
        // level — synthesising a swapped extension on the full path would
        // claim an identity for a file that doesn't exist on disk, which
        // can shadow a real same-stem workflow in a different directory.
        push_extension_variants(&mut v, name);
    }
    if let Some(stem) = file.file_stem().and_then(|s| s.to_str()) {
        v.push(stem.to_string());
    }
    if let Some(no_ext) = as_string
        .strip_suffix(".yml")
        .or_else(|| as_string.strip_suffix(".yaml"))
    {
        v.push(no_ext.to_string());
    }
    v
}

/// Push `stem.yaml` for a `stem.yml` input and vice versa, so a
/// `.yml`/`.yaml` mismatch between the file on disk and the parent
/// reference doesn't break resolution.
fn push_extension_variants(v: &mut Vec<String>, s: &str) {
    if let Some(stem) = s.strip_suffix(".yml") {
        v.push(format!("{stem}.yaml"));
    } else if let Some(stem) = s.strip_suffix(".yaml") {
        v.push(format!("{stem}.yml"));
    }
}

/// Produce every identity string to try for a parent reference. GitHub
/// accepts workflow `name:` OR filename, but real configs also use
/// repo-relative paths and may write the wrong file extension or
/// inconsistent case. The reference is lowercased first so the path-
/// prefix strip (`./`, `.github/workflows/`) works regardless of case.
fn candidate_parent_ids(parent: &str) -> Vec<String> {
    let lower = parent.to_lowercase();
    let mut out = vec![lower.clone()];
    push_extension_variants(&mut out, &lower);
    let trimmed = lower
        .trim_start_matches("./")
        .trim_start_matches(".github/workflows/");
    if trimmed != lower {
        out.push(trimmed.to_string());
        push_extension_variants(&mut out, trimmed);
    }
    for base in [lower.as_str(), trimmed] {
        if let Some(no_ext) = base
            .strip_suffix(".yml")
            .or_else(|| base.strip_suffix(".yaml"))
        {
            out.push(no_ext.to_string());
        }
    }
    out
}

// ─── Upload-name index ──────────────────────────────────────────────────────

struct UploadIndex {
    /// Exact-name uploads: name → list of `(workflow_idx, op_idx)`.
    by_name: HashMap<String, Vec<(usize, usize)>>,
    /// Uploads whose name is `*` or contains a `${{ }}` expression — treated
    /// as matching any download name.
    wildcard: Vec<(usize, usize)>,
    /// Every upload op, precomputed once so wildcard/glob downloads don't
    /// rescan the whole graph per download.
    all: Vec<(usize, usize)>,
}

fn build_upload_index(graph: &Graph<'_>) -> UploadIndex {
    let mut by_name: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut wildcard: Vec<(usize, usize)> = Vec::new();
    let mut all: Vec<(usize, usize)> = Vec::new();
    for (w_idx, w) in graph.workflows.iter().enumerate() {
        for (op_idx, op) in w.artifact_ops.iter().enumerate() {
            if !op.is_upload {
                continue;
            }
            all.push((w_idx, op_idx));
            if op.name == "*" || op.name.contains("${{") || op.name.len() > MAX_NAME_LEN {
                wildcard.push((w_idx, op_idx));
            } else {
                by_name
                    .entry(op.name.clone())
                    .or_default()
                    .push((w_idx, op_idx));
            }
        }
    }
    UploadIndex {
        by_name,
        wildcard,
        all,
    }
}

/// How a download op selects the uploads it could pull.
enum DownloadMatch {
    /// `*` / a `${{ }}` expression / a `[...]` char-class we don't expand —
    /// conservatively matches every upload.
    All,
    /// A `download-artifact@v4` `pattern:` glob (`*` / `?`) — matches uploads
    /// whose name satisfies the glob (plus expression-named uploads).
    Glob,
    /// A literal artifact name — exact match only.
    Exact,
}

/// Longer names are treated as matching everything instead of being compared,
/// which would be quadratic. GitHub does not accept names this long.
const MAX_NAME_LEN: usize = 512;

fn download_match(name: &str) -> DownloadMatch {
    if name == "*" || name.contains("${{") || name.contains('[') || name.len() > MAX_NAME_LEN {
        DownloadMatch::All
    } else if name.contains('*') || name.contains('?') {
        DownloadMatch::Glob
    } else {
        DownloadMatch::Exact
    }
}

/// Classic wildcard match supporting `*` (any run, incl. empty) and `?` (one
/// char). Used to pair `download-artifact` `pattern:` globs against upload
/// names — a literal `HashMap` lookup would miss `pattern: 'build-*'` against
/// an upload literally named `build-output` (the tj-actions/Ultralytics shape).
fn glob_matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0_usize, 0_usize);
    let (mut star, mut star_ni): (Option<usize>, usize) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_ni = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            star_ni += 1;
            ni = star_ni;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ─── Checks ─────────────────────────────────────────────────────────────────

/// Artifacts named in separate findings for one source and sink; the last of
/// them counts the rest.
const MAX_ARTIFACTS: usize = 20;

/// Check 1: untrusted-triggered uploader feeds a privileged `workflow_run`
/// downloader (tj-actions / Ultralytics pattern). One finding per sink, source
/// and artifact, however many steps move it.
fn check_artifact_flow(graph: &Graph<'_>, findings: &mut Vec<AuditFinding>, is_warning: bool) {
    let units = &graph.context.units;
    let index = build_upload_index(graph);

    for (sink_idx, sink) in graph.workflows.iter().enumerate() {
        let downloads: BTreeSet<&str> = sink
            .artifact_ops
            .iter()
            .filter(|op| !op.is_upload)
            .map(|op| op.name.as_str())
            .collect();
        if downloads.is_empty() || !sink.can_write {
            continue;
        }
        let upstreams = graph.untrusted_upstreams(sink_idx);

        let mut poisoned: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
        for (source_idx, op_idx) in matching_uploads(graph, &index, &downloads) {
            if source_idx != sink_idx && !units[source_idx].entry_points.is_disjoint(&upstreams) {
                let upload = &graph.workflows[source_idx].artifact_ops[op_idx];
                poisoned.entry(source_idx).or_default().insert(&upload.name);
            }
        }

        for (source_idx, artifacts) in poisoned {
            // If the source's *only* untrusted trigger kinds are
            // dispatch-class (`workflow_dispatch`/`repository_dispatch`)
            // — which require write access or a proxy to fire — the
            // exploit chain is meaningfully less reachable than a
            // fork-PR shape. Emit at High in that case so the more
            // dangerous PR-fork flow stands out from common
            // build-then-sign release patterns.
            let dispatch_only = units[source_idx]
                .entry_points
                .intersection(&upstreams)
                .flat_map(|&entry| &units[entry].own_triggers)
                .filter(|trigger| trigger.is_untrusted_input())
                .all(|trigger| trigger.is_dispatch_only_input());
            let (severity, source_kind_phrase) = if dispatch_only {
                (
                    Severity::High,
                    "workflow_dispatch / repository_dispatch (write-gated, \
                     but reachable via chatops bots or proxied triggers)",
                )
            } else {
                (
                    Severity::Critical,
                    "pull_request / pull_request_target / issue_comment / \
                     issues / pull_request_review / discussion / \
                     workflow_dispatch / repository_dispatch",
                )
            };
            let source = units[source_idx].file.display();
            let sink_file = units[sink_idx].file;
            let unlisted = artifacts.len().saturating_sub(MAX_ARTIFACTS);
            for (position, artifact) in artifacts.iter().take(MAX_ARTIFACTS).enumerate() {
                let more = if unlisted > 0 && position + 1 == MAX_ARTIFACTS {
                    format!(" and {unlisted} more")
                } else {
                    String::new()
                };
                findings.push(AuditFinding {
                    check: Check::CrossWorkflow,
                    target: None,
                    file: sink_file.to_path_buf(),
                    severity,
                    title: format!("Cross-workflow artifact flow from untrusted source `{source}`"),
                    detail: format!(
                        "Workflow {} (triggered by workflow_run with privileged \
                         permissions) downloads artifact `{artifact}`{more} produced by \
                         workflow {source} under an untrusted trigger ({source_kind_phrase}). \
                         An attacker can poison the artifact in the source workflow \
                         and have it consumed in the privileged sink — this is the \
                         tj-actions / Ultralytics exploit shape. Verify the \
                         artifact's contents (hash or re-sign before consumption) \
                         or restructure so the privileged work does not depend on \
                         untrusted inputs. NOTE: this audit assumes a missing \
                         `permissions:` block inherits the paranoid repo default \
                         (write-all). If your org enforces \
                         `default_workflow_permissions: restricted`, add \
                         `permissions: read-all` to suppress.",
                        sink_file.display(),
                    ),
                    is_warning,
                });
            }
        }
    }
}

/// Uploads any of `downloads` could receive: `*`/expression downloads see all
/// uploads; a `pattern:` glob sees uploads whose name matches (plus
/// expression-named uploads that could match anything); a literal name sees
/// same-name uploads plus any wildcard uploads.
fn matching_uploads(
    graph: &Graph<'_>,
    index: &UploadIndex,
    downloads: &BTreeSet<&str>,
) -> Vec<(usize, usize)> {
    if downloads
        .iter()
        .any(|name| matches!(download_match(name), DownloadMatch::All))
    {
        return index.all.clone();
    }
    let mut matching = index.wildcard.clone();
    for name in downloads {
        if matches!(download_match(name), DownloadMatch::Exact) {
            matching.extend(index.by_name.get(*name).into_iter().flatten());
        } else {
            matching.extend(index.all.iter().filter(|(workflow, op)| {
                glob_matches(name, &graph.workflows[*workflow].artifact_ops[*op].name)
            }));
        }
    }
    matching
}

/// Check 2: privileged `workflow_run`-triggered workflow lacks an explicit
/// `workflows:` allowlist OR a conclusion-success `if:` gate. When BOTH
/// are missing we emit a single compound finding rather than two — same
/// root cause. The conclusion guard must be a real `if:` expression;
/// `types: [completed]` is NOT a guard (it's the event-timing filter and
/// fires on every terminal conclusion).
///
/// A workflow that downloads upstream artifacts or checks out upstream code
/// needs the gate on everything that does so, directly or through a local
/// action or reusable workflow. One that does not needs it on every job.
fn check_unguarded_workflow_run(
    graph: &Graph<'_>,
    findings: &mut Vec<AuditFinding>,
    is_warning: bool,
) {
    let guarded = guarded_files(graph.context);
    for (index, wf) in graph.workflows.iter().enumerate() {
        let unit = &graph.context.units[index];
        if !unit.own_triggers.contains(&TriggerKind::WorkflowRun) || !wf.can_write {
            continue;
        }
        let no_allowlist = wf.workflow_run_parents.is_empty();
        let no_gate = !guarded[index];

        if no_allowlist && no_gate {
            findings.push(AuditFinding {
                check: Check::CrossWorkflow,
                target: None,
                file: unit.file.to_path_buf(),
                severity: Severity::High,
                title: "workflow_run trigger without explicit source workflows or conclusion guard"
                    .to_string(),
                detail: "This privileged `workflow_run` workflow has neither a \
                     `workflows:` allowlist nor an `if: github.event.workflow_run.\
                     conclusion == 'success'` gate on any job. Any upstream \
                     run in the repo — including one triggered by a fork PR — \
                     can fire it, and it runs regardless of the upstream's \
                     outcome. Fix: add a `workflows:` filter naming the \
                     trusted upstream(s), AND add the conclusion gate at the \
                     top level or per-job so only successful upstream runs \
                     propagate. Note: `types: [completed]` is NOT a success \
                     guard — it is the event-timing filter, and fires on \
                     every terminal conclusion."
                    .to_string(),
                is_warning,
            });
        } else if no_allowlist {
            findings.push(AuditFinding {
                check: Check::CrossWorkflow,
                target: None,
                file: unit.file.to_path_buf(),
                severity: Severity::High,
                title: "workflow_run trigger without explicit source workflows".to_string(),
                detail: "This workflow is triggered by `workflow_run` but does not restrict \
                     the set of upstream workflows that can trigger it (no `workflows:` \
                     filter). Combined with privileged permissions, any workflow run in \
                     this repo — including PR-triggered ones — can cause this workflow \
                     to fire. List the specific trusted workflows under \
                     `on.workflow_run.workflows:`."
                    .to_string(),
                is_warning,
            });
        } else if no_gate {
            findings.push(AuditFinding {
                check: Check::CrossWorkflow,
                target: None,
                file: unit.file.to_path_buf(),
                severity: Severity::High,
                title: "workflow_run trigger without conclusion guard".to_string(),
                detail: "This workflow is triggered by `workflow_run` and does not gate \
                     its jobs on `github.event.workflow_run.conclusion == 'success'`. \
                     Failed, cancelled, or skipped upstream runs can still fire this \
                     privileged workflow. Note: `types: [completed]` is NOT a success \
                     guard — it is the event-timing filter, and fires on every terminal \
                     conclusion. The weaker `!= 'failure'` form is NOT sufficient \
                     because `cancelled`, `skipped`, `timed_out`, and `neutral` all \
                     satisfy it. Add a top-level or per-job `if:` that checks \
                     `.conclusion == 'success'` explicitly."
                    .to_string(),
                is_warning,
            });
        }
    }
}

/// Check 3: privileged workflow reads one of the attacker-controlled
/// `github.event.workflow_run.*` subfields (`DANGEROUS_WORKFLOW_RUN_FIELDS`)
/// AND has at least one untrusted upstream parent. GitHub-set subfields
/// (`.conclusion`, `.status`, `.id`, `.run_number`, `.workflow_id`, ...)
/// do not trigger this finding — they're the safe building blocks of the
/// conclusion-success guard.
fn check_workflow_run_event_taint(
    graph: &Graph<'_>,
    findings: &mut Vec<AuditFinding>,
    is_warning: bool,
) {
    for (index, wf) in graph.workflows.iter().enumerate() {
        // A tainted checkout already raised a Critical finding for this
        // workflow that names the same root cause; the generic event-read
        // HIGH would be duplicative.
        if !wf.reads_attacker_controlled_event_fields
            || (wf.has_tainted_checkout_ref && wf.can_write)
        {
            continue;
        }

        if !graph.untrusted_upstreams(index).is_empty() {
            findings.push(AuditFinding {
                check: Check::CrossWorkflow,
                target: None,
                file: graph.context.units[index].file.to_path_buf(),
                severity: Severity::High,
                title: "Workflow reads attacker-controlled github.event.workflow_run fields"
                    .to_string(),
                detail: "This workflow references one of the attacker-controlled subfields of \
                     `github.event.workflow_run.*` (head_branch, head_sha, head_repository, \
                     head_commit, event, pull_requests, display_title, triggering_actor, \
                     actor, referenced_workflows) when the upstream workflow was triggered \
                     by a pull request. Do not pass these values to `run:` blocks, \
                     `actions/checkout`, or any step that evaluates them as code or \
                     identities. Note: `.conclusion`, `.status`, `.id`, `.run_number`, \
                     `.workflow_id`, `.created_at`, and other GitHub-set subfields are safe \
                     to read and are NOT flagged — they are exactly how you implement the \
                     conclusion-success guard the artifact-flow finding recommends."
                    .to_string(),
                is_warning,
            });
        }
    }
}

/// Check 4: checkout-with-tainted-ref RCE. A privileged `workflow_run`-
/// triggered workflow whose `actions/checkout` (or recognised clone) has
/// any of `with.{ref,repository,path,token}` set to an attacker-controlled
/// `github.event.workflow_run.*` expression will fetch attacker source
/// into the workspace and run it under the privileged token. This is the
/// canonical exploit pattern from GitHub's "Keeping your GitHub Actions
/// secure" guidance — emitted at Critical because the tainted value is
/// evaluated as a git ref / clone target and immediately executed.
fn check_workflow_run_checkout_taint(
    graph: &Graph<'_>,
    findings: &mut Vec<AuditFinding>,
    is_warning: bool,
) {
    for (index, wf) in graph.workflows.iter().enumerate() {
        if !wf.has_tainted_checkout_ref
            || !wf.can_write
            || graph.untrusted_upstreams(index).is_empty()
        {
            continue;
        }
        findings.push(AuditFinding {
            check: Check::CrossWorkflow,
            target: None,
            file: graph.context.units[index].file.to_path_buf(),
            severity: Severity::Critical,
            title: "Cross-workflow checkout of attacker-controlled ref in privileged sink"
                .to_string(),
            detail: "This privileged `workflow_run`-triggered workflow checks out a git ref \
                 derived from `github.event.workflow_run.<head_branch|head_sha|head_repository\
                 |head_commit|...>` — fields populated by the upstream PR fork. The fork's \
                 code is fetched into the workspace and executed under the sink's privileged \
                 token (write-all by default in the paranoid model). Fix: pin the checkout \
                 ref to the trusted base branch / SHA (NOT the workflow_run head_*), or \
                 restructure so the privileged work runs only against trusted source. \
                 Variants of this pattern (gitea/forgejo `checkout`, third-party \
                 `*-action`) are also flagged."
                .to_string(),
            is_warning,
        });
    }
}

// ─── Entry point ────────────────────────────────────────────────────────────

pub(super) fn run(
    context: &Context<'_>,
    findings: &mut Vec<AuditFinding>,
    level: crate::policy::CheckLevel,
) {
    let graph = Graph::new(context);
    let is_warning = level.is_warn();
    check_artifact_flow(&graph, findings, is_warning);
    check_workflow_run_checkout_taint(&graph, findings, is_warning);
    check_unguarded_workflow_run(&graph, findings, is_warning);
    check_workflow_run_event_taint(&graph, findings, is_warning);
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use yaml_rust2::YamlLoader;

    fn parse_named(name: &str, src: &str) -> (PathBuf, Yaml) {
        let doc = YamlLoader::load_from_str(src).unwrap().remove(0);
        (PathBuf::from(name), doc)
    }

    fn run_check(docs: &[(PathBuf, Yaml)]) -> Vec<AuditFinding> {
        run_check_at(docs, crate::policy::CheckLevel::Deny)
    }

    fn run_check_at(
        docs: &[(PathBuf, Yaml)],
        level: crate::policy::CheckLevel,
    ) -> Vec<AuditFinding> {
        let checks = crate::policy::CheckConfig {
            cross_workflow: level,
            ..crate::policy::CheckConfig::default()
        };
        let trust = crate::audit::TrustLists::builtin();
        let mut findings = crate::audit::run(docs, &[], &[], &checks, &trust);
        findings.retain(|finding| finding.check == Check::CrossWorkflow);
        findings
    }

    #[test]
    fn detects_tj_actions_artifact_flow_pattern() {
        // Source workflow: PR-triggered, uploads artifact.
        let source = parse_named(
            "lint.yml",
            "
name: Lint
on: pull_request
permissions: {}
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abcd
      - run: npm run lint > lint.log
      - uses: actions/upload-artifact@efgh
        with:
          name: lint-results
",
        );
        // Sink workflow: workflow_run-triggered, privileged, downloads same artifact.
        let sink = parse_named(
            "post-lint.yml",
            "
name: Post Lint
on:
  workflow_run:
    workflows: [Lint]
    types: [completed]
permissions:
  contents: write
  pull-requests: write
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@ijkl
        with:
          name: lint-results
      - run: cat lint-results
",
        );

        let findings = run_check(&[source, sink]);
        assert!(
            findings.iter().any(|f| f.title.contains("artifact flow")),
            "expected cross-workflow artifact flow finding, got: {findings:?}"
        );
    }

    #[test]
    fn does_not_flag_safe_flow() {
        // Source: push (trusted), uploads artifact. Sink: workflow_run, privileged, downloads.
        // Should be safe because the source is push-triggered.
        let source = parse_named(
            "ci.yml",
            "
name: CI
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@abcd
        with:
          name: dist
",
        );
        let sink = parse_named(
            "deploy.yml",
            "
name: Deploy
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    steps:
      - uses: actions/download-artifact@abcd
        with:
          name: dist
",
        );
        let findings = run_check(&[source, sink]);
        assert!(
            !findings.iter().any(|f| f.title.contains("artifact flow")),
            "push-triggered source should not be an artifact-flow finding"
        );
    }

    #[test]
    fn detects_unguarded_workflow_run() {
        let wf = parse_named(
            "privileged.yml",
            "
name: Privileged
on: workflow_run
permissions:
  contents: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        );
        let findings = run_check(&[wf]);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("without explicit source workflows")
                    || f.title.contains("without conclusion guard")),
            "expected unguarded-workflow_run finding, got: {findings:?}"
        );
    }

    #[test]
    fn detects_workflow_run_event_taint() {
        let parent = parse_named(
            "pr.yml",
            "
name: PR
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        );
        let sink = parse_named(
            "privileged.yml",
            "
name: Privileged
on:
  workflow_run:
    workflows: [PR]
    types: [completed]
permissions:
  contents: write
jobs:
  do:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.workflow_run.head_branch }}
",
        );
        let findings = run_check(&[parent, sink]);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("workflow_run fields")),
            "expected workflow_run event taint finding, got: {findings:?}"
        );
    }

    #[test]
    fn detects_workflow_run_checkout_ref_rce() {
        // Privileged workflow_run sink does `actions/checkout` with
        // `ref: ${{ github.event.workflow_run.head_branch }}` — the
        // canonical RCE pattern (attacker fork's code is checked out
        // into the privileged workspace).
        let parent = parse_named(
            "pr.yml",
            "
name: PR
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        );
        let sink = parse_named(
            "privileged.yml",
            "
name: Privileged
on:
  workflow_run:
    workflows: [PR]
    types: [completed]
permissions:
  contents: write
jobs:
  d:
    runs-on: ubuntu-latest
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          ref: ${{ github.event.workflow_run.head_branch }}
      - run: ./run-build.sh
",
        );
        let findings = run_check(&[parent, sink]);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("checkout of attacker-controlled ref")),
            "expected checkout-taint finding, got: {findings:?}"
        );
    }

    #[test]
    fn action_uses_matching_is_case_insensitive() {
        // GitHub resolves `uses:` owner/repo case-insensitively, so the
        // analyzer must too — otherwise `Actions/Checkout@...` or
        // `Actions/Upload-Artifact@...` silently bypasses every check.
        let op = |uses: &str| {
            let UsesRef::Remote(action) = parse_uses(uses) else {
                panic!("{uses}")
            };
            artifact_op_from_action(&action)
        };
        assert_eq!(op("Actions/Upload-Artifact@v4"), Some(true));
        assert_eq!(op("ACTIONS/DOWNLOAD-ARTIFACT@v4"), Some(false));
        assert_eq!(op("DAWIDD6/Action-Download-Artifact@v4"), Some(false));
        assert_eq!(op("evil//download-artifact/@v4"), Some(false));
        assert_eq!(op("actions/checkout@v4"), None);
        // `uses: Actions/Checkout@... with: { ref: ${{ workflow_run.head_branch }} }`
        // must still register as a tainted checkout.
        for uses in [
            "Actions/Checkout@v4",
            "actions/CHECKOUT@v4",
            "actions//checkout@v4",
        ] {
            let step = YamlLoader::load_from_str(&format!(
                "uses: {uses}\nwith: {{ref: \"${{{{ github.event.workflow_run['head_branch'] }}}}\"}}\n"
            ))
            .unwrap()
            .remove(0);
            assert!(
                step_uses_tainted_checkout(step.as_hash().unwrap()),
                "{uses}"
            );
        }
    }

    fn is_conclusion_gate(condition: &str) -> bool {
        let job = Yaml::Hash(Hash::from_iter([(
            key_if().clone(),
            Yaml::String(condition.to_string()),
        )]));
        gate(job.as_hash().unwrap()) == Gate::Success
    }

    #[test]
    fn rejects_negated_conclusion_gate() {
        // `if: !(conclusion == 'success')` is the *inverse* of a gate
        // (runs unless upstream succeeded). Must NOT be accepted.
        assert!(!is_conclusion_gate(
            "${{ !(github.event.workflow_run.conclusion == 'success') }}"
        ));
        assert!(!is_conclusion_gate(
            "${{ not(github.event.workflow_run.conclusion == 'success') }}"
        ));
        // Plain `== 'success'` still accepted.
        assert!(is_conclusion_gate(
            "${{ github.event.workflow_run.conclusion == 'success' }}"
        ));
        // Compound `&&` / `||` still accepted as long as a positive
        // success gate is present somewhere.
        assert!(is_conclusion_gate(
            "${{ github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.head_branch == 'main' }}"
        ));
        // Double-negation `!!x` is logically `x` — must remain accepted.
        assert!(is_conclusion_gate(
            "${{ !!(github.event.workflow_run.conclusion == 'success') }}"
        ));
        // Triple-negation is still negation.
        assert!(!is_conclusion_gate(
            "${{ !!!(github.event.workflow_run.conclusion == 'success') }}"
        ));
    }

    #[test]
    fn rejects_not_failure_conclusion_gate() {
        // `conclusion != 'failure'` is a real bypass (cancelled, skipped,
        // timed_out, neutral all pass it). It is NOT a gate.
        assert!(!is_conclusion_gate(
            "${{ github.event.workflow_run.conclusion != 'failure' }}"
        ));
        assert!(!is_conclusion_gate(
            "${{ github.event.workflow_run.conclusion != \"failure\" }}"
        ));
    }

    #[test]
    fn word_boundary_on_dangerous_field_match() {
        // `head_branch` should NOT match `head_branch_other` or
        // `xgithub.event.workflow_run.head_branch`.
        let reads = |text: &str| {
            yaml_reads_attacker_controlled_event_field(&Yaml::String(text.to_string()))
        };
        assert!(!reads("${{ github.event.workflow_run.head_branch_other }}"));
        assert!(!reads("${{ xgithub.event.workflow_run.head_branch }}"));
        assert!(reads("echo ${{ github.event.workflow_run.head_branch }}"));
        assert!(reads(
            "${{ GITHUB.event['workflow_run'].Head_Branch == 'main' }}"
        ));
    }

    #[test]
    fn malformed_permissions_is_paranoid_default() {
        // A `permissions:` block that's neither a recognised shorthand
        // string nor a hash (e.g. `permissions: 42`) must inherit the
        // paranoid default rather than silently passing as no-writes.
        let wf = parse_named(
            "p.yml",
            "
name: P
on: workflow_run
permissions: 42
jobs:
  d:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        );
        let findings = run_check(&[wf]);
        // Workflow is treated as privileged → unguarded compound HIGH fires.
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("without explicit source workflows")),
            "malformed permissions block should be treated as paranoid; got: {findings:?}"
        );
    }

    #[test]
    fn gh_api_artifact_download_recognised() {
        // `gh api .../artifacts/<id>/zip` and `curl ... api.github.com ...
        // /artifacts/...` both synthesise an artifact-download op.
        assert!(run_step_implies_artifact_download(
            "gh api /repos/o/r/actions/artifacts/123/zip > out.zip"
        ));
        assert!(run_step_implies_artifact_download(
            "curl -sL https://api.github.com/repos/o/r/actions/artifacts/123/zip"
        ));
        // Pure shell math, etc., must NOT be recognised.
        assert!(!run_step_implies_artifact_download("echo gh hello"));
    }

    #[test]
    fn dispatch_and_review_triggers_are_untrusted() {
        // workflow_dispatch / repository_dispatch / pull_request_review /
        // pull_request_review_comment / discussion / discussion_comment
        // all classify as untrusted sources.
        let src = parse_named(
            "src.yml",
            "
name: Src
on: workflow_dispatch
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          name: blob
",
        );
        let sink = parse_named(
            "sink.yml",
            "
name: Sink
on:
  workflow_run:
    workflows: [Src]
    types: [completed]
permissions:
  contents: write
jobs:
  d:
    runs-on: ubuntu-latest
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    steps:
      - uses: actions/download-artifact@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        with:
          name: blob
",
        );
        let findings = run_check(&[src, sink]);
        assert!(
            findings.iter().any(|f| f.title.contains("artifact flow")),
            "workflow_dispatch upstream should be untrusted; got: {findings:?}"
        );
    }

    #[test]
    fn case_insensitive_workflow_name_resolution() {
        // `workflows: [CI]` against a workflow named `ci` must match.
        let src = parse_named(
            "ci.yml",
            "
name: ci
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          name: blob
",
        );
        let sink = parse_named(
            "sink.yml",
            "
name: Sink
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: write
jobs:
  d:
    runs-on: ubuntu-latest
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    steps:
      - uses: actions/download-artifact@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        with:
          name: blob
",
        );
        let findings = run_check(&[src, sink]);
        assert!(
            findings.iter().any(|f| f.title.contains("artifact flow")),
            "case-insensitive resolution: got: {findings:?}"
        );
    }

    #[test]
    fn yml_yaml_cross_extension_resolution() {
        // `workflows: ['ci.yaml']` against a file on disk named `ci.yml`
        // (or vice versa) must match.
        let src = parse_named(
            "ci.yml",
            "
name: CI
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          name: blob
",
        );
        let sink = parse_named(
            "sink.yml",
            "
name: Sink
on:
  workflow_run:
    workflows: ['ci.yaml']
    types: [completed]
permissions:
  contents: write
jobs:
  d:
    runs-on: ubuntu-latest
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    steps:
      - uses: actions/download-artifact@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        with:
          name: blob
",
        );
        let findings = run_check(&[src, sink]);
        assert!(
            findings.iter().any(|f| f.title.contains("artifact flow")),
            ".yml↔.yaml cross-extension resolution: got: {findings:?}"
        );
    }

    #[test]
    fn off_level_emits_nothing() {
        let wf = parse_named(
            "privileged.yml",
            "
name: Privileged
on: workflow_run
permissions:
  contents: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
",
        );
        let findings = run_check_at(&[wf], crate::policy::CheckLevel::Off);
        assert_eq!(findings, Vec::new());
    }

    // ─── Adversarial fixture matrix ────────────────────────────────────────
    //
    // Each case loads all `*.yml` files from
    // `tests/fixtures/cross_workflow/<case.dir>/` and asserts on the titles
    // of findings the audit emits.
    //
    //   * `expect_any`  — at least one finding title must contain one of
    //                     these substrings. Empty ⇒ no lower bound.
    //   * `expect_none` — no finding title may contain any of these.
    //
    // Two tables:
    //   * PASSING_CASES — behavior believed correct today. Regression guards.
    //   * KNOWN_BUGS    — shapes where the check is WRONG. Assertions describe
    //                     the CURRENT buggy output so CI is green. Each case's
    //                     doc-comment states the INTENDED behavior; when the
    //                     bug is fixed, flip the `expect_*` lists and move
    //                     the entry into PASSING_CASES.
    //
    // Title-fragment constants mirror detail strings in the checks — update
    // here if a check's title changes.
    const TITLE_ARTIFACT_FLOW: &str = "Cross-workflow artifact flow";
    const TITLE_UNGUARDED_PARENTS: &str = "without explicit source workflows";
    const TITLE_UNGUARDED_CONCLUSION: &str = "without conclusion guard";
    const TITLE_EVENT_TAINT: &str = "attacker-controlled github.event.workflow_run";
    const TITLE_CHECKOUT_TAINT: &str = "checkout of attacker-controlled ref";

    struct Case {
        name: &'static str,
        dir: &'static str,
        expect_any: &'static [&'static str],
        expect_none: &'static [&'static str],
    }

    fn load_case_docs(dir: &str) -> Vec<(PathBuf, Yaml)> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cross_workflow")
            .join(dir);
        let mut entries: Vec<_> = std::fs::read_dir(&root)
            .unwrap_or_else(|e| panic!("open fixture dir {root:?}: {e}"))
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yml"))
            .collect();
        entries.sort();
        entries
            .into_iter()
            .map(|p| {
                let src = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p:?}: {e}"));
                let doc = YamlLoader::load_from_str(&src)
                    .unwrap_or_else(|e| panic!("parse {p:?}: {e}"))
                    .remove(0);
                (p, doc)
            })
            .collect()
    }

    fn assert_case(c: &Case) {
        let docs = load_case_docs(c.dir);
        let findings = run_check(&docs);
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        if !c.expect_any.is_empty() {
            assert!(
                c.expect_any
                    .iter()
                    .any(|sub| titles.iter().any(|t| t.contains(sub))),
                "[{}] expected a finding title containing any of {:?}; got titles = {:?}",
                c.name,
                c.expect_any,
                titles,
            );
        }
        for sub in c.expect_none {
            assert!(
                titles.iter().all(|t| !t.contains(sub)),
                "[{}] expected no finding title containing {:?}; got titles = {:?}",
                c.name,
                sub,
                titles,
            );
        }
    }

    const PASSING_CASES: &[Case] = &[
        // ── Baseline regression guards ─────────────────────────────────────
        //
        // Push-only source → workflow_run sink: no untrusted upstream, no CRIT.
        Case {
            name: "push-only source is not an artifact-flow source",
            dir: "pass_push_only",
            expect_any: &[],
            expect_none: &[TITLE_ARTIFACT_FLOW, TITLE_EVENT_TAINT],
        },
        // pull_request_target is classified as untrusted — artifact-flow fires.
        Case {
            name: "pull_request_target upstream taints the sink",
            dir: "pass_prt_source",
            expect_any: &[TITLE_ARTIFACT_FLOW],
            expect_none: &[],
        },
        // `on: workflow_run` with no allowlist AND no conclusion gate.
        // The compound finding's title still contains the
        // "without explicit source workflows" substring. Fixture prefix
        // `flag_` means "analyzer SHOULD flag"; contrast with `pass_*`
        // (analyzer should remain silent on safe code).
        Case {
            name: "workflow_run with no allowlist fires unguarded-parents",
            dir: "flag_no_allowlist",
            expect_any: &[TITLE_UNGUARDED_PARENTS],
            expect_none: &[],
        },
        // ── Sink shapes that look risky but are safe ───────────────────────
        //
        // `.conclusion` is a GitHub-set field — reading it (as in the
        // recommended `if: conclusion == 'success'` mitigation) must NOT
        // trigger event-taint. The sink here is fully gated and produces
        // zero cross-workflow findings.
        Case {
            name: "conclusion-guard expression does not trigger event-taint",
            dir: "bug_conclusion_flagged",
            expect_any: &[],
            expect_none: &[
                TITLE_EVENT_TAINT,
                TITLE_ARTIFACT_FLOW,
                TITLE_UNGUARDED_PARENTS,
                TITLE_UNGUARDED_CONCLUSION,
            ],
        },
        // ── Sink shapes that must fire a specific finding ──────────────────
        //
        // `types: [completed]` is the event-timing filter, NOT a success
        // guard. A sink with `types: [completed]` but no `if:` on
        // `conclusion == 'success'` must fire the conclusion-guard HIGH.
        Case {
            name: "types:[completed] without if-check fires conclusion-guard",
            dir: "bug_completed_not_guard",
            expect_any: &[TITLE_UNGUARDED_CONCLUSION],
            expect_none: &[TITLE_UNGUARDED_PARENTS, TITLE_ARTIFACT_FLOW],
        },
        // `dawidd6/action-download-artifact` is a recognised third-party
        // downloader and must produce an artifact-flow finding when fed
        // from an untrusted upstream. Reading `workflow_run.id` (which
        // dawidd6 needs) is GitHub-set and must NOT trip event-taint.
        Case {
            name: "dawidd6/action-download-artifact is a recognised downloader",
            dir: "bug_dawidd6_downloader",
            expect_any: &[TITLE_ARTIFACT_FLOW],
            expect_none: &[TITLE_EVENT_TAINT],
        },
        // A `gh run download` inside a `run:` block synthesises a
        // wildcard-name download op, exposing the shell-level flow.
        Case {
            name: "`gh run download` is a recognised downloader",
            dir: "bug_gh_run_download",
            expect_any: &[TITLE_ARTIFACT_FLOW],
            expect_none: &[TITLE_EVENT_TAINT],
        },
        // `.github/workflows/ci.yml` in `workflows:` resolves to `ci.yml`
        // on disk. The resolved CI is PR-triggered (untrusted) and
        // uploads `report`, which the sink downloads — artifact-flow CRIT
        // must fire AND be attributed to the sink. The `unrelated_pr.yml`
        // in the same dir also uploads `report` but is NOT in the
        // `workflows:` allowlist; it must NOT produce a finding, which
        // exercises the parent-resolution path.
        Case {
            name: "repo-relative path in workflows: resolves correctly",
            dir: "bug_path_ref_unresolved",
            expect_any: &[TITLE_ARTIFACT_FLOW],
            expect_none: &[TITLE_EVENT_TAINT, TITLE_UNGUARDED_CONCLUSION],
        },
    ];

    // Cases whose CURRENT output is wrong but expected. Each entry's
    // assertions describe the buggy output so CI stays green; fixing
    // the underlying bug breaks the case, which is the signal to flip
    // the `expect_*` lists and move it into PASSING_CASES above.
    const KNOWN_BUGS: &[Case] = &[];

    #[test]
    fn matrix_regression_guards() {
        for c in PASSING_CASES {
            assert_case(c);
        }
    }

    #[test]
    fn matrix_known_bugs() {
        // Assertions here describe CURRENT (buggy) output, not the ideal
        // spec — fixing a bug will break its case, at which point flip the
        // `expect_*` lists and move the case into PASSING_CASES. See each
        // case's doc comment for the intended behavior.
        for c in KNOWN_BUGS {
            assert_case(c);
        }
    }

    // ─── Structure-generating fuzz harness ─────────────────────────────────
    //
    // Builds random (source, sink) workflow pairs from typed spec enums, so
    // every generated input is syntactically valid. Each iteration runs the
    // audit and checks invariants that must hold regardless of the specific
    // shape.
    //
    // Reproduce a failure:  HASP_FUZZ_SEED=0xDEADBEEF cargo test fuzz_
    // Increase coverage:    HASP_FUZZ_ITERS=5000      cargo test fuzz_

    #[derive(Debug, Clone, Copy)]
    enum UpTrigger {
        Push,
        PullRequest,
        PullRequestTarget,
        IssueComment,
        Schedule,
        WorkflowDispatch,
        Release,
        WorkflowCall,
    }
    #[derive(Debug, Clone, Copy)]
    enum Perms {
        Absent,
        Empty,
        ReadAll,
        WriteAll,
        ContentsWrite,
        IdTokenWrite,
    }
    #[derive(Debug, Clone, Copy)]
    enum SrcArtifact {
        None,
        UploadNamed,
        UploadExpr,
        UploadWildcardOmittedName,
    }
    #[derive(Debug, Clone, Copy)]
    enum SinkArtifact {
        None,
        DownloadSame,
        DownloadOther,
        DownloadNoName,
    }
    #[derive(Debug, Clone, Copy)]
    enum Types {
        Absent,
        Completed,
        Requested,
        CompletedAndRequested,
    }
    #[derive(Debug, Clone, Copy)]
    enum EventReads {
        None,
        Conclusion,
        HeadBranch,
        HeadSha,
    }
    #[derive(Debug, Clone, Copy)]
    enum ParentsList {
        None,
        NamesSource,
        // Exercise every identity form a user might write in
        // `on.workflow_run.workflows:` against a source named `Source`
        // saved as `source.yml`: filename, repo-relative path, the
        // `.yaml` cross-extension form, and an uppercase repo-relative
        // path so the path-form lowercasing in `index_forms_for_self`
        // is actually exercised (uppercasing the bare `Source` name
        // would only hit the name-based index path).
        FilenameSource,
        PathSource,
        YamlExtSource,
        UppercasePathSource,
        NamesBogus,
    }
    #[derive(Debug, Clone, Copy)]
    enum IfCheck {
        None,
        ConclusionSuccess,
    }

    #[derive(Debug, Clone, Copy)]
    struct SrcSpec {
        trigger: UpTrigger,
        perms: Perms,
        artifact: SrcArtifact,
    }
    #[derive(Debug, Clone, Copy)]
    struct SinkSpec {
        parents: ParentsList,
        types: Types,
        perms: Perms,
        if_check: IfCheck,
        artifact: SinkArtifact,
        reads: EventReads,
    }

    fn render_perms(p: Perms) -> &'static str {
        match p {
            Perms::Absent => "",
            Perms::Empty => "permissions: {}\n",
            Perms::ReadAll => "permissions: read-all\n",
            Perms::WriteAll => "permissions: write-all\n",
            Perms::ContentsWrite => "permissions:\n  contents: write\n",
            Perms::IdTokenWrite => "permissions:\n  id-token: write\n",
        }
    }

    fn render_src(s: SrcSpec) -> String {
        let on = match s.trigger {
            UpTrigger::Push => "on: push",
            UpTrigger::PullRequest => "on: pull_request",
            UpTrigger::PullRequestTarget => "on: pull_request_target",
            UpTrigger::IssueComment => "on: issue_comment",
            UpTrigger::Schedule => "on:\n  schedule:\n    - cron: '0 0 * * *'",
            UpTrigger::WorkflowDispatch => "on: workflow_dispatch",
            UpTrigger::Release => "on: release",
            UpTrigger::WorkflowCall => "on: workflow_call",
        };
        let art = match s.artifact {
            SrcArtifact::None => String::new(),
            SrcArtifact::UploadNamed => "      - uses: actions/upload-artifact@a\n        with:\n          name: blob\n".to_string(),
            SrcArtifact::UploadExpr => "      - uses: actions/upload-artifact@a\n        with:\n          name: \"blob-${{ matrix.os }}\"\n".to_string(),
            SrcArtifact::UploadWildcardOmittedName => "      - uses: actions/upload-artifact@a\n".to_string(),
        };
        format!(
            "name: Source\n{on}\n{perms}jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n{art}",
            on = on,
            perms = render_perms(s.perms),
            art = art,
        )
    }

    fn render_sink(s: SinkSpec) -> String {
        let parents = match s.parents {
            ParentsList::None => String::new(),
            ParentsList::NamesSource => "    workflows: [Source]\n".to_string(),
            ParentsList::FilenameSource => "    workflows: [source.yml]\n".to_string(),
            ParentsList::PathSource => {
                "    workflows: ['.github/workflows/source.yml']\n".to_string()
            }
            ParentsList::YamlExtSource => "    workflows: [source.yaml]\n".to_string(),
            ParentsList::UppercasePathSource => {
                "    workflows: ['.GITHUB/WORKFLOWS/SOURCE.YML']\n".to_string()
            }
            ParentsList::NamesBogus => {
                "    workflows: ['.github/workflows/nope.yml']\n".to_string()
            }
        };
        let types = match s.types {
            Types::Absent => String::new(),
            Types::Completed => "    types: [completed]\n".to_string(),
            Types::Requested => "    types: [requested]\n".to_string(),
            Types::CompletedAndRequested => "    types: [completed, requested]\n".to_string(),
        };
        let on = if parents.is_empty() && types.is_empty() {
            "on: workflow_run\n".to_string()
        } else {
            format!("on:\n  workflow_run:\n{parents}{types}")
        };
        let job_if = match s.if_check {
            IfCheck::None => String::new(),
            IfCheck::ConclusionSuccess => {
                "    if: ${{ github.event.workflow_run.conclusion == 'success' }}\n".to_string()
            }
        };
        let art = match s.artifact {
            SinkArtifact::None => String::new(),
            SinkArtifact::DownloadSame => "      - uses: actions/download-artifact@b\n        with:\n          name: blob\n".to_string(),
            SinkArtifact::DownloadOther => "      - uses: actions/download-artifact@b\n        with:\n          name: something-else\n".to_string(),
            SinkArtifact::DownloadNoName => "      - uses: actions/download-artifact@b\n".to_string(),
        };
        let reads = match s.reads {
            EventReads::None => String::new(),
            EventReads::Conclusion => {
                "      - run: echo ${{ github.event.workflow_run.conclusion }}\n".to_string()
            }
            EventReads::HeadBranch => {
                "      - run: echo ${{ github.event.workflow_run.head_branch }}\n".to_string()
            }
            EventReads::HeadSha => {
                "      - run: echo ${{ github.event.workflow_run.head_sha }}\n".to_string()
            }
        };
        format!(
            "name: Sink\n{on}{perms}jobs:\n  d:\n{job_if}    runs-on: ubuntu-latest\n    steps:\n      - run: echo start\n{art}{reads}",
            on = on,
            perms = render_perms(s.perms),
            job_if = job_if,
            art = art,
            reads = reads,
        )
    }

    /// Xorshift64* — deterministic, dependency-free, adequate for fuzzing
    /// distribution over small enum spaces.
    struct Rng64(u64);
    impl Rng64 {
        fn new(seed: u64) -> Self {
            Self(seed | 1)
        }
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
            let n = usize::try_from(self.next() & 0xFFFF_FFFF).unwrap_or(0);
            xs[n % xs.len()]
        }
    }

    fn random_src(rng: &mut Rng64) -> SrcSpec {
        SrcSpec {
            trigger: rng.pick(&[
                UpTrigger::Push,
                UpTrigger::PullRequest,
                UpTrigger::PullRequestTarget,
                UpTrigger::IssueComment,
                UpTrigger::Schedule,
                UpTrigger::WorkflowDispatch,
                UpTrigger::Release,
                UpTrigger::WorkflowCall,
            ]),
            perms: rng.pick(&[
                Perms::Absent,
                Perms::Empty,
                Perms::ReadAll,
                Perms::WriteAll,
                Perms::ContentsWrite,
                Perms::IdTokenWrite,
            ]),
            artifact: rng.pick(&[
                SrcArtifact::None,
                SrcArtifact::UploadNamed,
                SrcArtifact::UploadExpr,
                SrcArtifact::UploadWildcardOmittedName,
            ]),
        }
    }

    fn random_sink(rng: &mut Rng64) -> SinkSpec {
        SinkSpec {
            parents: rng.pick(&[
                ParentsList::None,
                ParentsList::NamesSource,
                ParentsList::FilenameSource,
                ParentsList::PathSource,
                ParentsList::YamlExtSource,
                ParentsList::UppercasePathSource,
                ParentsList::NamesBogus,
            ]),
            types: rng.pick(&[
                Types::Absent,
                Types::Completed,
                Types::Requested,
                Types::CompletedAndRequested,
            ]),
            perms: rng.pick(&[
                Perms::Absent,
                Perms::Empty,
                Perms::ReadAll,
                Perms::WriteAll,
                Perms::ContentsWrite,
                Perms::IdTokenWrite,
            ]),
            if_check: rng.pick(&[IfCheck::None, IfCheck::ConclusionSuccess]),
            artifact: rng.pick(&[
                SinkArtifact::None,
                SinkArtifact::DownloadSame,
                SinkArtifact::DownloadOther,
                SinkArtifact::DownloadNoName,
            ]),
            reads: rng.pick(&[
                EventReads::None,
                EventReads::Conclusion,
                EventReads::HeadBranch,
                EventReads::HeadSha,
            ]),
        }
    }

    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|s| {
                s.strip_prefix("0x").map_or_else(
                    || s.parse::<u64>().ok(),
                    |hex| u64::from_str_radix(hex, 16).ok(),
                )
            })
            .unwrap_or(default)
    }

    #[test]
    fn fuzz_invariants_hold_across_random_pairs() {
        let seed = env_u64("HASP_FUZZ_SEED", 0x00C0_FFEE);
        let iters = usize::try_from(env_u64("HASP_FUZZ_ITERS", 500)).unwrap_or(usize::MAX);
        let mut rng = Rng64::new(seed);
        println!("fuzz: seed=0x{seed:x} iters={iters}");

        for i in 0..iters {
            let src = random_src(&mut rng);
            let sink = random_sink(&mut rng);
            let src_yaml = render_src(src);
            let sink_yaml = render_sink(sink);

            let docs = vec![
                parse_named("source.yml", &src_yaml),
                parse_named("sink.yml", &sink_yaml),
            ];

            // (1) Deterministic: same input → identical findings.
            let a = run_check(&docs);
            let b = run_check(&docs);
            assert_eq!(
                a, b,
                "non-deterministic at iter {i}\nsrc={src:?}\nsink={sink:?}\nsrc_yaml=\n{src_yaml}\nsink_yaml=\n{sink_yaml}"
            );

            // (2) `Off` level short-circuits: must emit zero findings.
            let off = run_check_at(&docs, crate::policy::CheckLevel::Off);
            assert!(off.is_empty(), "Off-level emitted findings at iter {i}");

            // (3) Every finding is one of the five known titles.
            for f in &a {
                let known = f.title.contains(TITLE_ARTIFACT_FLOW)
                    || f.title.contains(TITLE_UNGUARDED_PARENTS)
                    || f.title.contains(TITLE_UNGUARDED_CONCLUSION)
                    || f.title.contains(TITLE_EVENT_TAINT)
                    || f.title.contains(TITLE_CHECKOUT_TAINT);
                assert!(
                    known,
                    "unknown finding title at iter {i}: {:?}\nsrc={src:?}\nsink={sink:?}",
                    f.title,
                );
            }

            // (4) Every finding's file is one of the two input files.
            for f in &a {
                let fname = f.file.file_name().and_then(|n| n.to_str()).unwrap_or("");
                assert!(
                    fname == "source.yml" || fname == "sink.yml",
                    "finding attributed to foreign file {fname:?} at iter {i}"
                );
            }

            // (5) Findings are sorted by severity (Critical=0 < High < Medium).
            for w in a.windows(2) {
                assert!(
                    w[0].severity <= w[1].severity,
                    "severity out of order at iter {i}: {:?} then {:?}",
                    w[0].severity,
                    w[1].severity,
                );
            }

            // (6) `workflow_run` checks only fire on sinks whose `on:` has
            //     workflow_run. Source-side false-positives on these titles
            //     would indicate mis-attribution. The sink-only titles:
            let sink_only = [
                TITLE_UNGUARDED_PARENTS,
                TITLE_UNGUARDED_CONCLUSION,
                TITLE_EVENT_TAINT,
                TITLE_CHECKOUT_TAINT,
            ];
            for f in &a {
                if sink_only.iter().any(|t| f.title.contains(t)) {
                    let fname = f.file.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    assert_eq!(
                        fname, "sink.yml",
                        "sink-only finding attributed to source.yml at iter {i}: {:?}",
                        f.title,
                    );
                }
            }
        }
    }

    #[test]
    fn fuzz_idempotent_add_safe_unrelated_workflow() {
        // Metamorphic: adding a third, unrelated push-only workflow that
        // neither uploads nor downloads artifacts and has no workflow_run
        // trigger must NOT change the findings produced by the original
        // (source, sink) pair. If it does, parent-resolution is leaking.
        let seed = env_u64("HASP_FUZZ_SEED", 0x00C0_FFEE).wrapping_mul(0x2862_9335_5577_7941);
        let iters = usize::try_from(env_u64("HASP_FUZZ_ITERS", 200)).unwrap_or(usize::MAX);
        let mut rng = Rng64::new(seed);

        let extra_yaml = "name: Unrelated\n\
            on: push\npermissions:\n  contents: read\n\
            jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n";

        for i in 0..iters {
            let src = random_src(&mut rng);
            let sink = random_sink(&mut rng);

            let src_yaml = render_src(src);
            let sink_yaml = render_sink(sink);
            let base = vec![
                parse_named("source.yml", &src_yaml),
                parse_named("sink.yml", &sink_yaml),
            ];
            let extended = vec![
                parse_named("source.yml", &src_yaml),
                parse_named("sink.yml", &sink_yaml),
                parse_named("unrelated.yml", extra_yaml),
            ];
            let a = run_check(&base);
            let b = run_check(&extended);

            // Filter out findings attributable to the unrelated file — should
            // be none, but keep the assertion narrow.
            let b_filtered: Vec<_> = b
                .into_iter()
                .filter(|f| f.file.file_name().and_then(|n| n.to_str()) != Some("unrelated.yml"))
                .collect();
            assert_eq!(
                a, b_filtered,
                "adding an unrelated push-only workflow changed findings at iter {i}\nsrc={src:?}\nsink={sink:?}"
            );
        }
    }

    // ─── Gates, callees and duplicates ─────────────────────────────────────

    const SOURCE: &str = "name: CI\non: pull_request\npermissions: {}\njobs:\n  b:\n    steps:\n      - uses: actions/upload-artifact@v4\n        with: {name: out}\n";
    const GATE: &str = "if: github.event.workflow_run.conclusion == 'success'";

    /// Titles for a privileged sink with these jobs, next to [`SOURCE`].
    fn sink_titles(jobs: &str) -> Vec<String> {
        let sink = format!(
            "name: Sink\non: {{workflow_run: {{workflows: CI}}}}\npermissions: {{contents: write}}\njobs:\n{jobs}"
        );
        run_check(&[
            parse_named("/r/.github/workflows/ci.yml", SOURCE),
            parse_named("/r/.github/workflows/sink.yml", &sink),
        ])
        .into_iter()
        .map(|finding| finding.title)
        .collect()
    }

    fn is_guarded(jobs: &str) -> bool {
        !sink_titles(jobs)
            .iter()
            .any(|title| title.contains(TITLE_UNGUARDED_CONCLUSION))
    }

    #[test]
    fn the_gate_must_cover_what_depends_on_the_upstream() {
        let download = "uses: actions/download-artifact@v4";
        for (jobs, expected) in [
            // Nothing is downloaded: every job has to be gated.
            (format!("  a:\n    {GATE}\n    steps: [{{run: x}}]\n"), true),
            (
                format!("  a:\n    steps:\n      - {GATE}\n        run: x\n"),
                true,
            ),
            (
                format!(
                    "  a:\n    steps:\n      - {GATE}\n        run: x\n      - run: ./publish\n"
                ),
                false,
            ),
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    steps: [{{run: x}}]\n"
                ),
                false,
            ),
            // A dependent job is skipped with the gated one, unless it opts out.
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    needs: a\n    steps: [{{run: x}}]\n  c:\n    needs: [b]\n    if: github.ref == 'x'\n    steps: [{{run: x}}]\n"
                ),
                true,
            ),
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    needs: a\n    if: always()\n    steps: [{{run: x}}]\n"
                ),
                false,
            ),
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    needs: a\n    if: success() || github.ref == 'x'\n    steps: [{{run: x}}]\n"
                ),
                false,
            ),
            // A failure notifier is not a missing gate.
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    if: github.event.workflow_run.conclusion == 'failure'\n    steps: [{{run: x}}]\n"
                ),
                true,
            ),
            // Something is downloaded: that is what has to be gated.
            (
                format!("  a:\n    steps:\n      - run: x\n      - {GATE}\n        {download}\n"),
                true,
            ),
            (
                format!(
                    "  a:\n    steps:\n      - {GATE}\n        {download}\n      - {download}\n"
                ),
                false,
            ),
            (
                format!(
                    "  a:\n    {GATE}\n    steps: [{{run: x}}]\n  b:\n    steps:\n      - {download}\n"
                ),
                false,
            ),
            (
                format!(
                    "  a:\n    if: github.event.workflow_run.conclusion == 'failure'\n    steps:\n      - {download}\n"
                ),
                false,
            ),
            (
                "  a:\n    uses: o/r/.github/workflows/x.yml@v1\n".to_string(),
                false,
            ),
        ] {
            assert_eq!(is_guarded(&jobs), expected, "{jobs}");
        }
    }

    #[test]
    fn a_disjunction_or_negation_is_not_a_gate_at_any_depth() {
        let success = "github.event.workflow_run.conclusion == 'success'";
        let failure = "github.event.workflow_run.conclusion == 'failure'";
        assert!(!is_conclusion_gate(&format!("({success} || {failure})")));
        assert!(!is_conclusion_gate(&format!(
            "${{{{ ({success} || true) }}}}"
        )));
        assert!(!is_conclusion_gate(&format!(
            "!(github.ref == 'x' && {success})"
        )));
        assert!(is_conclusion_gate(&format!(
            "(github.ref == 'x' || true) && {success}"
        )));
    }

    #[test]
    fn downloads_through_callees_and_scripts_are_flows() {
        let flows = |titles: Vec<String>| {
            titles
                .iter()
                .filter(|title| title.contains(TITLE_ARTIFACT_FLOW))
                .count()
        };
        // Four uploads, moved by two steps, are still one finding each.
        let steps = "      - run: gh run download 1\n      - run: gh run download 2\n";
        assert_eq!(flows(sink_titles(&format!("  a:\n    steps:\n{steps}"))), 1);
        assert_eq!(
            flows(sink_titles(
                "  a:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: await github.rest.actions.downloadArtifact({})\n"
            )),
            1
        );
        // The job's own permissions decide, not the missing top-level ones.
        let read_only = "on: {workflow_run: {workflows: [CI]}}\njobs:\n  a:\n    permissions: {contents: read}\n    steps:\n      - uses: actions/download-artifact@v4\n";
        let findings = run_check(&[
            parse_named("ci.yml", SOURCE),
            parse_named("sink.yml", read_only),
        ]);
        assert_eq!(findings, Vec::new());

        let sink = format!(
            "on: {{workflow_run: {{workflows: [CI]}}}}\npermissions: {{contents: write}}\njobs:\n  a:\n    {GATE}\n    uses: ./.github/workflows/publish.yml\n"
        );
        let callee = "on: workflow_call\njobs:\n  a:\n    steps:\n      - uses: actions/download-artifact@v4\n        with: {name: out}\n";
        let findings = run_check(&[
            parse_named("/r/.github/workflows/ci.yml", SOURCE),
            parse_named("/r/.github/workflows/sink.yml", &sink),
            parse_named("/r/.github/workflows/publish.yml", callee),
        ]);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].title.contains(TITLE_ARTIFACT_FLOW));
        assert!(findings[0].file.ends_with("publish.yml"));
    }

    #[test]
    fn many_artifacts_are_counted_not_listed() {
        let uploads: Vec<String> = (0..300)
            .map(|index| {
                format!("      - {{uses: actions/upload-artifact@v4, with: {{name: out{index}}}}}")
            })
            .collect();
        let source = format!(
            "name: CI\non: pull_request\njobs:\n  b:\n    steps:\n{}\n",
            uploads.join("\n")
        );
        let sink = "on: {workflow_run: {workflows: [CI]}}\npermissions: write-all\njobs:\n  a:\n    steps:\n      - run: gh run download 1\n";
        let findings = run_check(&[parse_named("ci.yml", &source), parse_named("s.yml", sink)]);
        let flows: Vec<_> = findings
            .iter()
            .filter(|f| f.title.contains(TITLE_ARTIFACT_FLOW))
            .collect();
        assert_eq!(flows.len(), MAX_ARTIFACTS);
        assert!(flows[MAX_ARTIFACTS - 1].detail.contains("and 280 more"));
    }
}
