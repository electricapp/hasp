use crate::error::{Context, Result, bail};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

const MAX_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB
/// Different actions per scan. Repeated uses of one action cost no API calls.
const MAX_REFS_PER_SCAN: usize = 500;

// ─── Cached YAML key accessors (avoid repeated heap allocation) ──────────────

macro_rules! yaml_key {
    ($fn_name:ident, $key:expr) => {
        fn $fn_name() -> &'static Yaml {
            static K: std::sync::OnceLock<Yaml> = std::sync::OnceLock::new();
            K.get_or_init(|| Yaml::String($key.to_string()))
        }
    };
}

yaml_key!(key_jobs, "jobs");
yaml_key!(key_steps, "steps");
yaml_key!(key_uses, "uses");
yaml_key!(key_container, "container");
yaml_key!(key_services, "services");
yaml_key!(key_image, "image");
yaml_key!(key_runs, "runs");
yaml_key!(key_using, "using");
/// Maximum directory recursion depth to prevent symlink loops and
/// unreasonably deep trees.
const MAX_DIR_DEPTH: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefKind {
    FullSha,
    Mutable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionRef {
    pub(crate) file: PathBuf,
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) path: Option<String>,
    pub(crate) ref_str: String,
    pub(crate) ref_kind: RefKind,
    /// Optional version comment from `# v1.2.3` after the uses: line.
    /// Extracted from the raw YAML text since comments aren't in the AST.
    pub(crate) comment_version: Option<String>,
}

// ─── `uses:` values ──────────────────────────────────────────────────────────

/// What a `uses:` value refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsesRef<'a> {
    Docker(&'a str),
    /// A path in this repository, with `/` separators.
    Local(String),
    Remote(RemoteUses<'a>),
    /// Not something this tool can check, and why.
    Unrecognized(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteUses<'a> {
    pub(crate) owner: &'a str,
    pub(crate) repo: &'a str,
    pub(crate) path: Option<String>,
    pub(crate) git_ref: &'a str,
}

impl RemoteUses<'_> {
    /// True for any path within `owner/repo`, given in lowercase. GitHub
    /// ignores case in both.
    pub(crate) fn is_repo(&self, name: &str) -> bool {
        name.split_once('/').is_some_and(|(owner, repo)| {
            self.owner.eq_ignore_ascii_case(owner) && self.repo.eq_ignore_ascii_case(repo)
        })
    }
}

/// Read a `uses:` value the way the Actions runner does: `/` and `\\` both
/// separate path segments and empty segments are dropped, so `owner//repo@ref`
/// runs `owner/repo`. The one parser for every check, so a spelling cannot be
/// visible to one and invisible to another.
pub(crate) fn parse_uses(uses: &str) -> UsesRef<'_> {
    if let Some(image) = uses.strip_prefix("docker://") {
        return if image.trim().is_empty() {
            UsesRef::Unrecognized("docker image is empty")
        } else {
            UsesRef::Docker(image)
        };
    }
    if uses.starts_with("./") || uses.starts_with(".\\") {
        return UsesRef::Local(uses.replace('\\', "/"));
    }
    let mut parts = uses.split('@');
    let (Some(name), Some(git_ref), None) = (parts.next(), parts.next(), parts.next()) else {
        return UsesRef::Unrecognized("expected owner/repo[/path]@ref");
    };
    let mut segments = name
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty());
    let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
        return UsesRef::Unrecognized("expected owner/repo[/path]@ref");
    };
    if !is_safe_github_component(owner) || !is_safe_github_component(repo) {
        return UsesRef::Unrecognized("owner or repository name has unexpected characters");
    }
    let path = segments.collect::<Vec<_>>().join("/");
    if !path.is_empty() && !is_safe_github_subpath(&path) {
        return UsesRef::Unrecognized("path has unexpected characters or is too long to verify");
    }
    if !crate::github::is_git_ref(git_ref) {
        return UsesRef::Unrecognized("ref is not a commit, tag or branch name hasp can look up");
    }
    UsesRef::Remote(RemoteUses {
        owner,
        repo,
        path: (!path.is_empty()).then_some(path),
        git_ref,
    })
}

impl ActionRef {
    pub(crate) fn short_ref(&self) -> &str {
        match self.ref_kind {
            RefKind::FullSha => {
                // FullSha should always be 40 hex (ASCII) chars, but a ref
                // decoded from the IPC stream could carry arbitrary UTF-8.
                // Slice on a char boundary (the 12th char's byte offset) so a
                // multibyte sequence at byte 12 can't panic.
                let end = self
                    .ref_str
                    .char_indices()
                    .nth(12)
                    .map_or(self.ref_str.len(), |(i, _)| i);
                &self.ref_str[..end]
            }
            RefKind::Mutable => &self.ref_str,
        }
    }

    pub(crate) fn target(&self) -> String {
        self.path.as_ref().map_or_else(
            || format!("{}/{}", self.owner, self.repo),
            |path| format!("{}/{}/{}", self.owner, self.repo, path),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionRefChange {
    pub(crate) file: PathBuf,
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) path: Option<String>,
    pub(crate) old_sha: String,
    pub(crate) new_sha: String,
    pub(crate) old_comment: Option<String>,
    pub(crate) new_comment: Option<String>,
}

// ─── Guarded YAML parsing ────────────────────────────────────────────────────

/// Parse YAML after rejecting documents that would take unreasonable memory or
/// stack once loaded.
///
/// yaml-rust2 resolves each alias by deep-cloning the anchored node, so a tiny
/// document with nested aliases can expand exponentially during
/// `load_from_str` ("billion laughs"), and it puts no limit on block nesting,
/// which the recursive walks over the result depend on. The `MAX_FILE_BYTES`
/// cap does not help with either. So first walk the parser's event stream
/// (which yields aliases *without* expanding them, and is linear in input size)
/// and compute the size and depth the loaded document would have.
pub(crate) fn load_yaml_guarded(content: &str) -> Result<Vec<Yaml>> {
    Ok(parse_yaml(content)?.0)
}

fn parse_yaml(content: &str) -> Result<(Vec<Yaml>, VersionComments)> {
    // The parser would make a byte order mark part of the first key.
    let content = content.trim_start_matches('\u{feff}');
    let (content, comments) = match walk_yaml(content) {
        Ok(comments) => (Cow::Borrowed(content), comments),
        Err(rejected) => {
            let content = indent_continued_lines(content).ok_or(rejected)?;
            let comments = walk_yaml(&content)?;
            (Cow::Owned(content), comments)
        }
    };
    Ok((YamlLoader::load_from_str(&content)?, comments))
}

/// Indent the lines that the parser rejects for being too far left inside
/// `[...]`, `{...}` or a quoted string. `None` if something else is wrong with
/// `content`.
///
/// YAML asks for those lines to be indented, but GitHub's parser does not, and
/// a closing bracket below its key is a common style. In both places leading
/// spaces mean nothing, so adding some never changes what the document says.
fn indent_continued_lines(content: &str) -> Option<String> {
    use yaml_rust2::scanner::Scanner;

    /// Every pass finds one line, so this bounds the work for a large file with
    /// many of them. A 100 KB file can still have over 300.
    const MAX_BYTES_READ: usize = 32 * 1024 * 1024;
    /// More than any real indentation. Doubled if a line turns out to need more.
    const PADDING: usize = 64;

    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let mut padding = vec![0; lines.len()];
    let mut text = content.to_string();
    let mut bytes_read = 0;
    while bytes_read <= MAX_BYTES_READ {
        bytes_read += text.len();
        let mut scanner = Scanner::new(text.chars());
        // The iterator ends at the first error.
        scanner.by_ref().for_each(drop);
        let Some(error) = scanner.get_error() else {
            return Some(text);
        };
        // Lines count from 1.
        let line = error.marker().line().checked_sub(1)?;
        match error.info() {
            // The scanner has these only for lines inside a flow collection.
            "invalid indentation" | "invalid indentation in flow construct" => {
                let current = padding.get_mut(line)?;
                *current = (*current * 2).max(PADDING);
            }
            // Reported where the string starts. The line that is too far left
            // comes later but before the string ends, so the lines up to it can
            // be padded one after the other. The start is itself far enough
            // right, so its column is enough for them too.
            "invalid indentation in quoted scalar" => {
                let next = padding.iter_mut().skip(line + 1).find(|p| **p == 0)?;
                *next = error.marker().col() + 1;
            }
            _ => return None,
        }
        text.clear();
        for (line, padding) in lines.iter().zip(&padding) {
            text.extend(std::iter::repeat_n(' ', *padding));
            text.push_str(line);
        }
    }
    None
}

/// Size and depth a node has once every alias in it is expanded.
#[derive(Clone, Copy)]
struct NodeSize {
    cost: u64,
    depth: usize,
}

/// A sequence or mapping whose end has not been read yet.
struct OpenNode {
    size: NodeSize,
    anchor: usize,
    is_mapping: bool,
    /// Inside a mapping: the key was read and its value comes next.
    at_value: bool,
    /// The key was `uses`.
    at_uses: bool,
}

impl OpenNode {
    const fn new(anchor: usize, is_mapping: bool) -> Self {
        Self {
            size: NodeSize { cost: 1, depth: 1 },
            anchor,
            is_mapping,
            at_value: false,
            at_uses: false,
        }
    }

    /// Account for a finished child. `key` is its text if it is a scalar.
    fn add(&mut self, child: NodeSize, key: Option<&str>) {
        self.size.cost = self.size.cost.saturating_add(child.cost);
        self.size.depth = self.size.depth.max(child.depth + 1);
        self.at_uses = self.is_mapping && !self.at_value && key == Some("uses");
        self.at_value = self.is_mapping && !self.at_value;
    }
}

/// Check the limits described at [`load_yaml_guarded`], and collect the version
/// comments next to `uses:` values, which the loaded document does not have.
fn walk_yaml(content: &str) -> Result<VersionComments> {
    use yaml_rust2::parser::{Event, Parser};

    // A normal 1 MiB workflow stays far under these; an alias bomb blows past
    // them almost immediately, so the walk stays cheap in both cases.
    const MAX_COST: u64 = 5_000_000;
    const MAX_DEPTH: usize = 200;
    /// Bytes of scalar text that cost as much as one node.
    const BYTES_PER_NODE: u64 = 64;

    let mut parser = Parser::new_from_str(content);
    let mut anchors: HashMap<usize, NodeSize> = HashMap::new();
    let mut anchored_text: HashMap<usize, String> = HashMap::new();
    let mut open = vec![OpenNode::new(0, false)];
    let mut comments = VersionComments::default();
    let mut finder = CommentFinder::new(content);

    loop {
        let (event, marker) = parser
            .next_token()
            .map_err(|e| crate::error::Error::new(format!("YAML parse error: {e}")))?;
        let mut alias = None;
        let (size, anchor, text) = match event {
            Event::StreamEnd => break,
            Event::Scalar(text, _, anchor, _) => {
                let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
                let size = NodeSize {
                    cost: 1 + length / BYTES_PER_NODE,
                    depth: 1,
                };
                (size, anchor, Some(text))
            }
            Event::Alias(id) => {
                alias = Some(id);
                let unknown = NodeSize { cost: 1, depth: 1 };
                (anchors.get(&id).copied().unwrap_or(unknown), 0, None)
            }
            Event::SequenceStart(anchor, _) => {
                open.push(OpenNode::new(anchor, false));
                if open.len() > MAX_DEPTH {
                    bail!("YAML is nested more than {MAX_DEPTH} levels deep");
                }
                continue;
            }
            Event::MappingStart(anchor, _) => {
                open.push(OpenNode::new(anchor, true));
                if open.len() > MAX_DEPTH {
                    bail!("YAML is nested more than {MAX_DEPTH} levels deep");
                }
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let Some(node) = open.pop() else { continue };
                (node.size, node.anchor, None)
            }
            Event::Nothing | Event::StreamStart | Event::DocumentStart | Event::DocumentEnd => {
                continue;
            }
        };
        if anchor != 0 {
            anchors.insert(anchor, size);
        }
        let level = open.len();
        let Some(parent) = open.last_mut() else {
            continue;
        };
        let visible = text
            .as_ref()
            .or_else(|| anchored_text.get(&alias?))
            .map(String::as_str);
        if parent.at_uses
            && let Some(uses) = visible
            && let Some(version) = finder
                .after(marker.line(), marker.col())
                .and_then(extract_version_from_comment)
        {
            comments.add(uses, version);
        }
        parent.add(size, visible);
        if anchor != 0
            && let Some(text) = text
        {
            anchored_text.insert(anchor, text);
        }
        if parent.size.cost > MAX_COST {
            bail!("YAML alias expansion exceeds the {MAX_COST}-node limit (possible alias bomb)");
        }
        if level + size.depth > MAX_DEPTH {
            bail!("YAML is nested more than {MAX_DEPTH} levels deep");
        }
    }
    Ok(comments)
}

// ─── Version comments ────────────────────────────────────────────────────────

/// Finds the YAML comment that follows a position on its line.
///
/// Positions are a line and a column. The parser also gives an index, but that
/// counts characters in some places and bytes in others.
struct CommentFinder<'c> {
    lines: Vec<&'c str>,
    /// The last position asked for, and its byte offset in the line. Positions
    /// mostly come in order, which keeps this linear for one long line.
    line: usize,
    column: usize,
    offset: usize,
    /// Bytes of the line already searched, and the comment at their end, if any.
    searched: std::ops::Range<usize>,
    found: Option<&'c str>,
}

impl<'c> CommentFinder<'c> {
    fn new(content: &'c str) -> Self {
        // YAML ends a line at `\n`, `\r\n` or a single `\r`.
        let lines = content
            .split('\n')
            .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'))
            .collect();
        Self {
            lines,
            line: 0,
            column: 0,
            offset: 0,
            searched: 0..0,
            found: None,
        }
    }

    /// `line` counts from 1, `column` from 0 and in characters.
    fn after(&mut self, line: usize, column: usize) -> Option<&'c str> {
        let text = *self.lines.get(line.checked_sub(1)?)?;
        if line != self.line || column < self.column {
            (self.line, self.column, self.offset) = (line, 0, 0);
            self.searched = 0..0;
        }
        let passed = text[self.offset..].chars().take(column - self.column);
        self.offset += passed.map(char::len_utf8).sum::<usize>();
        self.column = column;
        if !self.searched.contains(&self.offset) {
            // `#` starts a comment only after white space.
            let start = text[self.offset..]
                .match_indices('#')
                .map(|(index, _)| self.offset + index)
                .find(|&index| text[..index].ends_with([' ', '\t']));
            self.searched = self.offset..start.unwrap_or(text.len());
            self.found = start.map(|index| text[index + 1..].trim());
        }
        self.found
    }
}

/// Versions claimed in comments next to `uses:` values, by that value.
#[derive(Default)]
struct VersionComments {
    by_uses: HashMap<String, ClaimedVersions>,
}

#[derive(Default)]
struct ClaimedVersions {
    versions: Vec<String>,
    given_out: usize,
    /// Index of the last [`ActionRef`] that received one.
    last_ref: Option<usize>,
}

impl VersionComments {
    fn add(&mut self, uses: &str, version: String) {
        self.by_uses
            .entry(uses.to_string())
            .or_default()
            .versions
            .push(version);
    }

    /// The version to check for the next use of `uses`, which becomes the ref
    /// at `index`.
    fn next(&mut self, uses: &str, index: usize) -> Option<String> {
        let claimed = self.by_uses.get_mut(uses)?;
        let version = claimed.versions.get(claimed.given_out);
        claimed.given_out += 1;
        claimed.last_ref = Some(index);
        version.or_else(|| claimed.versions.last()).cloned()
    }

    /// Versions no ref received, with the index of a ref to the same action.
    /// Every claim in the file must be checked, or one false comment could hide
    /// behind a true one elsewhere.
    fn unclaimed(self) -> impl Iterator<Item = (usize, String)> {
        self.by_uses.into_values().flat_map(|claimed| {
            let given_out = claimed.given_out;
            claimed.last_ref.into_iter().flat_map(move |index| {
                claimed
                    .versions
                    .clone()
                    .into_iter()
                    .skip(given_out)
                    .map(move |version| (index, version))
            })
        })
    }
}

/// The version a comment claims: the first `v` followed by a number that is not
/// inside a word, or a full `1.2.3` as the first word.
fn extract_version_from_comment(comment: &str) -> Option<String> {
    let bare = comment
        .split(|c: char| c.is_whitespace() || c == ',')
        .next();
    if let Some(version) = bare.and_then(version_at)
        && version.split('-').next()?.split('.').count() == 3
    {
        return Some(version.to_string());
    }
    comment
        .match_indices('v')
        .filter(|(start, _)| {
            !comment[..*start].ends_with(|c: char| c.is_alphanumeric() || c == '_')
        })
        .find_map(|(start, _)| {
            let version = version_at(&comment[start + 1..])?;
            Some(format!("v{version}"))
        })
}

/// The version number at the start of `text`, with any `-rc.1` or `rc1`.
fn version_at(text: &str) -> Option<&str> {
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let mut end = digits(text);
    if end == 0 {
        return None;
    }
    while text[end..].starts_with('.') && digits(&text[end + 1..]) > 0 {
        end += 1 + digits(&text[end + 1..]);
    }
    if text[end..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '-') {
        let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
        end += text[end..]
            .find(|c: char| !is_part(c))
            .unwrap_or(text.len() - end);
    }
    Some(text[..end].trim_end_matches(['.', '-']))
}

// ─── Refs from historical file contents ──────────────────────────────────────

/// Parse one workflow that is not on disk, such as an older version from git,
/// and list the remote actions it uses. Local actions are not looked into.
pub(crate) fn parse_workflow(content: &str, file: &Path) -> Result<(Yaml, Vec<ActionRef>)> {
    let (docs, comments) = parse_yaml(content)?;
    let doc = docs.into_iter().next().unwrap_or(Yaml::Null);
    // A root that no local ref resolves against.
    let no_root = Path::new("/nonexistent-hasp-diff-base-root");
    let mut state = ScanState::default();
    if let Err(e) = extract_uses(&doc, file, no_root, comments, &mut state) {
        eprintln!(
            "hasp: note: partial parse of {}: {e} (remote refs still collected)",
            file.display()
        );
    }
    Ok((doc, state.action_refs))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContainerRefKind {
    StepDockerUses,
    JobContainer,
    ServiceContainer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContainerPinKind {
    DigestPinned,
    Mutable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContainerRef {
    pub(crate) file: PathBuf,
    pub(crate) image: String,
    pub(crate) kind: ContainerRefKind,
    pub(crate) pin_kind: ContainerPinKind,
}

impl ContainerRef {
    pub(crate) const fn is_pinned(&self) -> bool {
        matches!(self.pin_kind, ContainerPinKind::DigestPinned)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkippedRefKind {
    RemoteReusableWorkflow,
    UnresolvedLocalPath,
    UnsupportedLocalRef,
    /// A `uses:` value [`parse_uses`] does not recognise.
    UnrecognizedUses,
    /// A file or directory, or part of one, that was not scanned.
    UnscannedFile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SkippedRef {
    pub(crate) file: PathBuf,
    pub(crate) uses_str: String,
    pub(crate) kind: SkippedRefKind,
    pub(crate) detail: String,
}

#[derive(Debug)]
pub(crate) struct ScanResult {
    pub(crate) action_refs: Vec<ActionRef>,
    pub(crate) workflow_docs: Vec<(PathBuf, Yaml)>,
    /// Local composite-action `action.yml` docs (their `runs.steps` are audited
    /// for injection / external downloads, which the workflow checks miss).
    pub(crate) action_docs: Vec<(PathBuf, Yaml)>,
    pub(crate) skipped_refs: Vec<SkippedRef>,
    pub(crate) container_refs: Vec<ContainerRef>,
}

#[derive(Default)]
struct ScanState {
    action_refs: Vec<ActionRef>,
    workflow_docs: Vec<(PathBuf, Yaml)>,
    action_docs: Vec<(PathBuf, Yaml)>,
    skipped_refs: Vec<SkippedRef>,
    container_refs: Vec<ContainerRef>,
    /// `target@ref` of every action found, to count different ones.
    distinct_refs: HashSet<String>,
    visited_yaml_files: HashSet<PathBuf>,
    /// Directories already read, so symlinks cannot lead in circles.
    visited_dirs: HashSet<PathBuf>,
    /// Expected committed (`HEAD`) blob hashes, keyed by path relative to the
    /// scan root. When present, each scanned workflow's read bytes are verified
    /// against this map, closing the TOCTOU between the launcher's integrity
    /// read and the scanner's read. `None` disables verification.
    expected_hashes: Option<HashMap<String, String>>,
    /// Scan root, used to derive the relative key into `expected_hashes`.
    scan_root: PathBuf,
    /// Files whose scanned bytes did not match `HEAD` (integrity violations).
    integrity_mismatches: Vec<String>,
}

impl ScanState {
    /// Record something that could not be checked. This fails the scan.
    fn skip(&mut self, file: &Path, what: &str, kind: SkippedRefKind, detail: &str) {
        self.skipped_refs.push(SkippedRef {
            file: file.to_path_buf(),
            uses_str: what.to_string(),
            kind,
            detail: detail.to_string(),
        });
    }

    fn skip_path(&mut self, path: &Path, detail: &str) {
        let name = path.file_name().unwrap_or(path.as_os_str());
        let name = name.to_string_lossy().into_owned();
        self.skip(path, &name, SkippedRefKind::UnscannedFile, detail);
    }
}

pub(crate) fn scan_directory(dir: &Path) -> Result<ScanResult> {
    scan_directory_with_integrity(dir, None)
}

/// Scan `dir`, optionally verifying each workflow's scanned bytes against the
/// committed (`HEAD`) blob hashes in `expected_hashes` (keyed by path relative
/// to `dir`). Verifying the *scanned* bytes — rather than re-reading from disk
/// in a separate step — closes the TOCTOU window a prior CI step could exploit
/// by swapping content between the integrity check and the scan.
pub(crate) fn scan_directory_with_integrity(
    dir: &Path,
    expected_hashes: Option<HashMap<String, String>>,
) -> Result<ScanResult> {
    let canonical_dir = dir
        .canonicalize()
        .context("Cannot canonicalize workflow directory")?;
    let repo_root = infer_repo_root(&canonical_dir);

    let mut state = ScanState {
        expected_hashes,
        scan_root: canonical_dir.clone(),
        ..ScanState::default()
    };

    // Recurse into subdirectories so that custom --dir usage picks
    // up YAML files in nested folders (GitHub only uses the top-level
    // .github/workflows/, but other callers may point at wider trees).
    scan_directory_recursive(&canonical_dir, &canonical_dir, &repo_root, 0, &mut state)?;

    if !state.integrity_mismatches.is_empty() {
        let detail = state.integrity_mismatches.join("\n");
        bail!(
            "CRITICAL: workflow file integrity check failed during scan!\n\
             The following files differ from what git tracks:\n\
             {detail}\n\
             This may indicate a prior CI step tampered with workflow files after checkout.\n\
             Pass --allow-unsandboxed to skip this check (development only)."
        );
    }

    Ok(ScanResult {
        action_refs: state.action_refs,
        workflow_docs: state.workflow_docs,
        action_docs: state.action_docs,
        skipped_refs: state.skipped_refs,
        container_refs: state.container_refs,
    })
}

/// Recursively scan `current_dir` for YAML workflow files, up to
/// `MAX_DIR_DEPTH` levels deep.  `root_dir` is the top-level scan directory
/// used for symlink-escape checks.
fn scan_directory_recursive(
    current_dir: &Path,
    root_dir: &Path,
    repo_root: &Path,
    depth: u32,
    state: &mut ScanState,
) -> Result<()> {
    if !state.visited_dirs.insert(current_dir.to_path_buf()) {
        return Ok(());
    }
    if depth > MAX_DIR_DEPTH {
        state.skip_path(current_dir, "directory is nested too deeply to be scanned");
        return Ok(());
    }

    // Sorted, so the report does not depend on the file system.
    let mut paths = std::fs::read_dir(current_dir)
        .context("Cannot open workflow directory")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .context("Directory read error")?;
    paths.sort();

    for path in paths {
        let is_dir = path.is_dir();
        let is_yaml = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        );
        if !is_dir && !is_yaml {
            continue;
        }
        if !is_dir && !path.is_file() {
            state.skip_path(&path, "not a readable regular file");
            continue;
        }
        let canonical = path.canonicalize().context("Cannot resolve file path")?;
        if !canonical.starts_with(root_dir) {
            state.skip_path(&path, "symlink leads outside the scanned directory");
        } else if is_dir {
            scan_directory_recursive(&canonical, root_dir, repo_root, depth + 1, state)?;
        } else {
            scan_yaml_file(&canonical, repo_root, state)?;
        }
    }

    Ok(())
}

/// If `expected_hashes` is set and `path` (relative to the scan root) is a
/// tracked workflow file, verify its scanned bytes match the committed `HEAD`
/// blob hash; record a mismatch otherwise. Files not in the map are skipped.
fn verify_scanned_integrity(path: &Path, content: &[u8], state: &mut ScanState) {
    let Ok(rel) = path.strip_prefix(&state.scan_root) else {
        return;
    };
    let rel = rel.to_string_lossy().into_owned();
    let expected_hash = match state.expected_hashes.as_ref().and_then(|m| m.get(&rel)) {
        Some(h) => h.clone(),
        None => return,
    };
    let actual = crate::integrity::git_blob_hash_like(&expected_hash, content);
    if actual != expected_hash {
        state
            .integrity_mismatches
            .push(format!("  {rel} (git: {expected_hash}, disk: {actual})"));
    }
}

/// `path` must already be canonicalized by the caller.
fn scan_yaml_file(path: &Path, repo_root: &Path, state: &mut ScanState) -> Result<()> {
    if !state.visited_yaml_files.insert(path.to_path_buf()) {
        return Ok(());
    }

    let size = std::fs::metadata(path).context("Cannot stat file")?.len();
    if size > MAX_FILE_BYTES {
        bail!("{} exceeds 1 MiB size limit", path.display());
    }

    let content = std::fs::read_to_string(path).context("Cannot read file")?;
    // Verify the *scanned* bytes against the committed hash (when provided),
    // so we audit exactly what we attest — not a separately-read copy.
    verify_scanned_integrity(path, content.as_bytes(), state);
    let (docs, comments) = parse_yaml(&content)
        .map_err(|e| crate::error::Error::new(format!("{}: {e}", path.display())))?;
    if docs.len() > 1 {
        state.skip_path(path, "only the first YAML document in the file is scanned");
    }
    let doc = docs.into_iter().next().unwrap_or(Yaml::Null);

    extract_container_refs(&doc, path, &mut state.container_refs);
    extract_uses(&doc, path, repo_root, comments, state)?;

    // Move (don't clone) the parsed document into the right set now that both
    // readers above are done with it — the AST can be up to 1 MiB. What a file
    // is follows from its content, not from how the scan reached it, so the
    // same tree always gets the same checks.
    let has = |key| doc.as_hash().is_some_and(|map| map.contains_key(key));
    match (has(key_runs()), has(key_jobs())) {
        (true, false) => state.action_docs.push((path.to_path_buf(), doc)),
        (true, true) => {
            state.action_docs.push((path.to_path_buf(), doc.clone()));
            state.workflow_docs.push((path.to_path_buf(), doc));
        }
        (false, _) => state.workflow_docs.push((path.to_path_buf(), doc)),
    }
    Ok(())
}

fn enforce_ref_limit(state: &ScanState) -> Result<()> {
    if state.distinct_refs.len() > MAX_REFS_PER_SCAN {
        bail!(
            "scan exceeded maximum action reference budget \
             (more than {MAX_REFS_PER_SCAN} different actions)"
        );
    }
    Ok(())
}

/// Collect refs from the places GitHub reads `uses:`: jobs, their steps, and
/// the steps of a composite action.
fn extract_uses(
    yaml: &Yaml,
    file: &Path,
    repo_root: &Path,
    mut comments: VersionComments,
    state: &mut ScanState,
) -> Result<()> {
    let Some(map) = yaml.as_hash() else {
        return Ok(());
    };
    let jobs = map.get(key_jobs()).and_then(Yaml::as_hash);
    let jobs = jobs.into_iter().flat_map(|jobs| jobs.values());
    let runs = map.get(key_runs());
    let holders = jobs
        .map(|job| (job, true))
        .chain(runs.map(|runs| (runs, false)));
    for (holder, is_job) in holders {
        let Some(holder) = holder.as_hash() else {
            continue;
        };
        if is_job && let Some(uses) = holder.get(key_uses()) {
            handle_uses_value(uses, true, file, repo_root, &mut comments, state)?;
        }
        let steps = holder.get(key_steps()).and_then(Yaml::as_vec);
        for step in steps.into_iter().flatten() {
            if let Some(uses) = step.as_hash().and_then(|step| step.get(key_uses())) {
                handle_uses_value(uses, false, file, repo_root, &mut comments, state)?;
            }
        }
    }
    for (index, version) in comments.unclaimed() {
        let mut action_ref = state.action_refs[index].clone();
        action_ref.comment_version = Some(version);
        state.action_refs.push(action_ref);
    }
    Ok(())
}

fn handle_uses_value(
    uses: &Yaml,
    is_job: bool,
    file: &Path,
    repo_root: &Path,
    comments: &mut VersionComments,
    state: &mut ScanState,
) -> Result<()> {
    let Some(uses) = uses.as_str() else {
        state.skip(
            file,
            "uses:",
            SkippedRefKind::UnrecognizedUses,
            "value is not a string",
        );
        return Ok(());
    };
    let action = match parse_uses(uses) {
        UsesRef::Docker(image) => {
            state.container_refs.extend(parse_container_ref(
                image,
                file,
                ContainerRefKind::StepDockerUses,
            ));
            return Ok(());
        }
        UsesRef::Local(path) => return scan_local_ref(&path, file, repo_root, state),
        UsesRef::Unrecognized(reason) => {
            state.skip(file, uses, SkippedRefKind::UnrecognizedUses, reason);
            return Ok(());
        }
        UsesRef::Remote(action) => action,
    };

    // A job can only call a reusable workflow.
    if is_job
        || action
            .path
            .as_deref()
            .is_some_and(looks_like_remote_reusable_workflow)
    {
        state.skip(
            file,
            uses,
            SkippedRefKind::RemoteReusableWorkflow,
            "remote reusable workflow contents are not audited transitively",
        );
        return Ok(());
    }

    let git_ref = action.git_ref;
    let (ref_kind, ref_str) =
        if git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit()) {
            // Normalize SHAs to lowercase so they match proxy's validate_sha()
            (RefKind::FullSha, git_ref.to_ascii_lowercase())
        } else {
            (RefKind::Mutable, git_ref.to_string())
        };

    let action_ref = ActionRef {
        file: file.to_path_buf(),
        owner: action.owner.to_string(),
        repo: action.repo.to_string(),
        path: action.path,
        ref_str,
        ref_kind,
        comment_version: comments.next(uses, state.action_refs.len()),
    };
    state
        .distinct_refs
        .insert(format!("{}@{}", action_ref.target(), action_ref.ref_str));
    state.action_refs.push(action_ref);
    enforce_ref_limit(state)
}

fn scan_local_ref(uses: &str, file: &Path, repo_root: &Path, state: &mut ScanState) -> Result<()> {
    let candidate = repo_root.join(uses);
    let Ok(canonical) = candidate.canonicalize() else {
        state.skipped_refs.push(SkippedRef {
            file: file.to_path_buf(),
            uses_str: uses.to_string(),
            kind: SkippedRefKind::UnresolvedLocalPath,
            detail: "local action/workflow path does not exist".into(),
        });
        return Ok(());
    };

    if !canonical.starts_with(repo_root) {
        state.skipped_refs.push(SkippedRef {
            file: file.to_path_buf(),
            uses_str: uses.to_string(),
            kind: SkippedRefKind::UnresolvedLocalPath,
            detail: "local path escapes the repository root".into(),
        });
        return Ok(());
    }

    if canonical.is_file() {
        let ext = canonical.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("yml" | "yaml")) {
            return scan_yaml_file(&canonical, repo_root, state);
        }

        state.skipped_refs.push(SkippedRef {
            file: file.to_path_buf(),
            uses_str: uses.to_string(),
            kind: SkippedRefKind::UnsupportedLocalRef,
            detail: "local file ref is not a workflow YAML".into(),
        });
        return Ok(());
    }

    if canonical.is_dir() {
        for name in ["action.yml", "action.yaml"] {
            let action_file = canonical.join(name);
            if action_file.is_file() {
                // The metadata file can itself be a symlink.
                let action_file = action_file
                    .canonicalize()
                    .context("Cannot resolve action")?;
                if action_file.starts_with(repo_root) {
                    return scan_yaml_file(&action_file, repo_root, state);
                }
                state.skip(
                    file,
                    uses,
                    SkippedRefKind::UnresolvedLocalPath,
                    "local action metadata is a symlink out of the repository",
                );
                return Ok(());
            }
        }

        state.skipped_refs.push(SkippedRef {
            file: file.to_path_buf(),
            uses_str: uses.to_string(),
            kind: SkippedRefKind::UnsupportedLocalRef,
            detail: "local action directory is missing action.yml or action.yaml".into(),
        });
        return Ok(());
    }

    state.skipped_refs.push(SkippedRef {
        file: file.to_path_buf(),
        uses_str: uses.to_string(),
        kind: SkippedRefKind::UnsupportedLocalRef,
        detail: "local ref is neither a workflow file nor an action directory".into(),
    });
    Ok(())
}

fn extract_container_refs(doc: &Yaml, file: &Path, out: &mut Vec<ContainerRef>) {
    // `runs.image` of a docker action. Anything but `docker://` is a Dockerfile
    // in this repository.
    let action_image = doc
        .as_hash()
        .and_then(|map| map.get(key_runs()))
        .and_then(Yaml::as_hash)
        .and_then(|runs| runs.get(key_image()))
        .and_then(Yaml::as_str)
        .and_then(|image| image.strip_prefix("docker://"));
    out.extend(
        action_image
            .and_then(|image| parse_container_ref(image, file, ContainerRefKind::StepDockerUses)),
    );

    let Some(jobs) = doc
        .as_hash()
        .and_then(|m| m.get(key_jobs()))
        .and_then(|j| j.as_hash())
    else {
        return;
    };

    for (_job_name, job_value) in jobs {
        let Some(job_map) = job_value.as_hash() else {
            continue;
        };

        if let Some(image) = extract_image_string(job_map.get(key_container()))
            && let Some(container_ref) =
                parse_container_ref(image, file, ContainerRefKind::JobContainer)
        {
            out.push(container_ref);
        }

        let Some(services) = job_map.get(key_services()).and_then(|s| s.as_hash()) else {
            continue;
        };

        for (_service_name, service_value) in services {
            if let Some(image) = extract_image_string(Some(service_value))
                && let Some(container_ref) =
                    parse_container_ref(image, file, ContainerRefKind::ServiceContainer)
            {
                out.push(container_ref);
            }
        }
    }
}

fn extract_image_string(value: Option<&Yaml>) -> Option<&str> {
    #[allow(clippy::wildcard_enum_match_arm)] // Yaml: only String and Hash are valid here
    match value? {
        Yaml::String(s) if !s.trim().is_empty() => Some(s.as_str()),
        Yaml::Hash(map) => map
            .get(key_image())
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty()),
        _ => None,
    }
}

fn parse_container_ref(image: &str, file: &Path, kind: ContainerRefKind) -> Option<ContainerRef> {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        return None;
    }

    Some(ContainerRef {
        file: file.to_path_buf(),
        image: trimmed.to_string(),
        kind,
        pin_kind: if is_digest_pinned_image(trimmed) {
            ContainerPinKind::DigestPinned
        } else {
            ContainerPinKind::Mutable
        },
    })
}

pub(crate) fn is_digest_pinned_image(image: &str) -> bool {
    let Some((_, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };

    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn infer_repo_root(workflow_dir: &Path) -> PathBuf {
    if workflow_dir.file_name() == Some(OsStr::new("workflows"))
        && let Some(github_dir) = workflow_dir.parent()
        && github_dir.file_name() == Some(OsStr::new(".github"))
        && let Some(root) = github_dir.parent()
    {
        return root.to_path_buf();
    }

    workflow_dir.parent().unwrap_or(workflow_dir).to_path_buf()
}

fn looks_like_remote_reusable_workflow(path_in_repo: &str) -> bool {
    path_in_repo.starts_with(".github/workflows/")
        && matches!(
            Path::new(path_in_repo)
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("yml" | "yaml")
        )
}

// The verifier accepts the same names, so nothing that passes here fails there.

fn is_safe_github_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_github_subpath(path: &str) -> bool {
    path.len() <= 200
        && path
            .split('/')
            .all(|segment| segment != "." && is_safe_github_component(segment))
}

/// Whether a `runs:` block is a composite action. The runner ignores case here.
pub(crate) fn is_composite(runs: &yaml_rust2::yaml::Hash) -> bool {
    runs.get(key_using())
        .and_then(Yaml::as_str)
        .is_some_and(|using| using.eq_ignore_ascii_case("composite"))
}

pub(crate) fn parse_composite_uses(yaml: &str) -> Vec<String> {
    let Ok(docs) = load_yaml_guarded(yaml) else {
        return Vec::new();
    };
    let doc = docs.into_iter().next().unwrap_or(Yaml::Null);
    let Some(runs) = doc
        .as_hash()
        .and_then(|m| m.get(key_runs()))
        .and_then(|runs| runs.as_hash())
    else {
        return Vec::new();
    };

    if !is_composite(runs) {
        return Vec::new();
    }

    let Some(steps) = runs.get(key_steps()).and_then(|steps| steps.as_vec()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for step in steps {
        let Some(uses) = step
            .as_hash()
            .and_then(|m| m.get(key_uses()))
            .and_then(|uses| uses.as_str())
        else {
            continue;
        };
        let uses = uses.trim();
        if !uses.is_empty() {
            out.push(uses.to_string());
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_repo() -> PathBuf {
        let unique = format!(
            "hasp-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn write(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn scans_local_composite_actions_transitively() {
        let repo = temp_repo();
        write(
            &repo.join(".github/workflows/ci.yml"),
            "
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/wrapper
",
        );
        write(
            &repo.join(".github/actions/wrapper/action.yml"),
            "
name: wrapper
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
",
        );

        let result = scan_directory(&repo.join(".github/workflows")).unwrap();
        assert_eq!(result.skipped_refs, Vec::new());
        assert_eq!(result.action_refs.len(), 1);
        assert_eq!(result.action_refs[0].owner, "actions");
        assert_eq!(result.action_refs[0].repo, "checkout");
        assert_eq!(result.action_refs[0].path, None);
    }

    #[test]
    fn scans_local_reusable_workflows_transitively() {
        let repo = temp_repo();
        write(
            &repo.join(".github/workflows/ci.yml"),
            "
name: CI
on: [push]
jobs:
  call-local:
    uses: ./.github/workflows/reusable.yml
",
        );
        write(
            &repo.join(".github/workflows/reusable.yml"),
            "
on: workflow_call
permissions: {}
jobs:
  nested:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
",
        );

        let result = scan_directory(&repo.join(".github/workflows")).unwrap();
        assert_eq!(result.skipped_refs, Vec::new());
        assert_eq!(result.action_refs.len(), 1);
        assert!(
            result
                .workflow_docs
                .iter()
                .any(|(path, _)| path.ends_with(".github/workflows/reusable.yml"))
        );
    }

    #[test]
    fn detects_container_images_from_all_execution_paths() {
        let repo = temp_repo();
        write(
            &repo.join(".github/workflows/ci.yml"),
            "
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: node:20
    services:
      db:
        image: postgres@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    steps:
      - uses: docker://alpine:3.20
",
        );

        let result = scan_directory(&repo.join(".github/workflows")).unwrap();
        assert_eq!(result.container_refs.len(), 3);
        assert!(
            result
                .container_refs
                .iter()
                .any(|r| r.kind == ContainerRefKind::JobContainer && !r.is_pinned())
        );
        assert!(
            result
                .container_refs
                .iter()
                .any(|r| r.kind == ContainerRefKind::ServiceContainer && r.is_pinned())
        );
        assert!(
            result
                .container_refs
                .iter()
                .any(|r| r.kind == ContainerRefKind::StepDockerUses && !r.is_pinned())
        );
    }

    #[test]
    fn marks_remote_reusable_workflows_as_unauditable() {
        let repo = temp_repo();
        write(
            &repo.join(".github/workflows/ci.yml"),
            "
name: CI
on: [push]
jobs:
  call-remote:
    uses: octo-org/secure-repo/.github/workflows/reusable.yml@main
",
        );

        let result = scan_directory(&repo.join(".github/workflows")).unwrap();
        assert_eq!(result.skipped_refs.len(), 1);
        assert_eq!(
            result.skipped_refs[0].kind,
            SkippedRefKind::RemoteReusableWorkflow
        );
    }

    #[test]
    fn preserves_remote_action_subpaths() {
        let repo = temp_repo();
        write(
            &repo.join(".github/workflows/ci.yml"),
            "
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action/subdir@0123456789012345678901234567890123456789
",
        );

        let result = scan_directory(&repo.join(".github/workflows")).unwrap();
        assert_eq!(result.action_refs.len(), 1);
        assert_eq!(result.action_refs[0].path.as_deref(), Some("subdir"));
    }

    #[test]
    fn parses_composite_uses_from_action_metadata() {
        let uses = parse_composite_uses(
            "
name: wrapper
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
    - run: echo skip
    - uses: docker://alpine:latest
",
        );

        assert_eq!(
            uses,
            vec![
                "actions/checkout@v4".to_string(),
                "docker://alpine:latest".to_string()
            ]
        );
    }

    /// Scan a repository made of `files`, with `.github/workflows` as the root.
    fn scan(files: &[(&str, &str)]) -> Result<ScanResult> {
        let repo = temp_repo();
        for (path, contents) in files {
            write(&repo.join(path), contents);
        }
        let result = scan_directory(&repo.join(".github/workflows"));
        fs::remove_dir_all(&repo).unwrap();
        result
    }

    fn step(uses: &str) -> String {
        format!("on: push\njobs:\n  a:\n    steps:\n      - uses: {uses}\n")
    }

    const SHA: &str = "0123456789012345678901234567890123456789";

    #[test]
    fn uses_values_are_read_like_the_runner_reads_them() {
        let remote = |uses: &str| match parse_uses(uses) {
            UsesRef::Remote(a) => Some((a.owner.to_string(), a.repo.to_string(), a.path)),
            UsesRef::Docker(_) | UsesRef::Local(_) | UsesRef::Unrecognized(_) => None,
        };
        let expected =
            |path: Option<&str>| Some(("o".to_string(), "r".to_string(), path.map(str::to_string)));
        for uses in [
            "o/r@v1",
            "o//r@v1",
            "/o/r/@v1",
            "o\\r@v1",
            "o/\\/r@v1",
            "o/r@v1.0+x",
        ] {
            assert_eq!(remote(uses), expected(None), "{uses}");
        }
        for uses in ["o/r/a/b@v1", "o/r//a/b/@v1", "o\\r\\a/b@v1"] {
            assert_eq!(remote(uses), expected(Some("a/b")), "{uses}");
        }
        assert_eq!(parse_uses(".\\a\\b"), UsesRef::Local("./a/b".to_string()));
        assert_eq!(parse_uses("docker://a:1"), UsesRef::Docker("a:1"));
        for uses in [
            "",
            "o/r",
            "o@v1",
            "o/r@",
            "o/r@a@b",
            "@v1",
            "../a",
            "https://github.com/o/r@v1",
            "o/r/a+b@v1",
            "docker://",
            " o/r@v1",
            "o/r@v 1",
            "o/r@v1\n",
            "o/r/../x@v1",
            "o/r/my dir@v1",
            "o/r@../x",
            "${{ x }}",
        ] {
            assert!(
                matches!(parse_uses(uses), UsesRef::Unrecognized(_)),
                "{uses:?}"
            );
        }
        let long = format!("o/r/{}@v1", "d".repeat(201));
        assert!(matches!(parse_uses(&long), UsesRef::Unrecognized(_)));
    }

    #[test]
    fn unrecognized_uses_values_are_reported() {
        for uses in ["o/r/my dir@main", "o/r", "Docker://a:1", "[o/r@main]"] {
            let result = scan(&[(".github/workflows/w.yml", &step(uses))]).unwrap();
            assert_eq!(result.action_refs, Vec::new(), "{uses}");
            assert_eq!(result.skipped_refs.len(), 1, "{uses}");
            assert_eq!(
                result.skipped_refs[0].kind,
                SkippedRefKind::UnrecognizedUses
            );
        }
    }

    #[test]
    fn uses_only_counts_where_github_reads_it() {
        let source = format!(
            "on: push\nenv: {{uses: a/env@v1}}\njobs:\n  a:\n    steps:\n      - uses: a/step@{SHA}\n        with: {{uses: a/with@v1}}\n  b:\n    uses: a/called@v1\n"
        );
        let result = scan(&[(".github/workflows/w.yml", &source)]).unwrap();
        let refs: Vec<_> = result.action_refs.iter().map(ActionRef::target).collect();
        assert_eq!(refs, ["a/step"]);
        // A job can only call a workflow, whatever its path looks like.
        assert_eq!(result.skipped_refs.len(), 1);
        assert_eq!(
            result.skipped_refs[0].kind,
            SkippedRefKind::RemoteReusableWorkflow
        );
    }

    #[test]
    fn version_comments_are_found_after_text_of_any_width() {
        // Each of these used to shift the position of everything below it.
        for above in [
            "",
            "# ─── Release ───\n",
            "name: \"✓ é 🚀\"\n",
            "env:\n  NOTE: |\n    ─── é ───\n    🚀\n",
            "env:\n  NOTE: >-\n    é\n\n    🚀 x\n",
            "# one\r# two é\r",
            "\u{feff}# é\r\n",
        ] {
            let steps = "      - {name: ü, uses: a/a@v1}  # v1.0.0\n      - uses: b/b@v2 # v2.0.0\n      - name: ─── é\n        uses: c/c@v3 # v3.0.0\n      - uses: d/d@v4\n";
            for end in ["\n", "\r\n"] {
                let text = format!("{above}jobs:\n  a:\n    steps:\n{steps}").replace('\n', end);
                let refs = parse_workflow(&text, Path::new("a.yml")).unwrap().1;
                let versions: Vec<_> = refs.iter().map(|r| r.comment_version.as_deref()).collect();
                assert_eq!(
                    versions,
                    [Some("v1.0.0"), Some("v2.0.0"), Some("v3.0.0"), None],
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn finding_comments_on_one_long_line_stays_fast() {
        let steps = "{uses: 'é #'}, ".repeat(50_000);
        let begun = std::time::Instant::now();
        let _ = load_yaml_guarded(&format!("jobs: {{a: {{steps: [{steps}]}}}}\n"));
        assert!(begun.elapsed().as_secs() < 10, "took {:?}", begun.elapsed());
    }

    #[test]
    fn continued_lines_may_be_indented_less_than_their_key() {
        let indented = "on: push\njobs:\n  a:\n    strategy:\n      matrix:\n        os: [\n          x,\n          {b: 1}\n          ]\n    steps:\n      - run: '[ ]'\n";
        // Every way to pull those lines to the left means the same.
        for unindented in [
            indented.replace("          ]", "        ]"),
            indented.replace("          ]", "]"),
            indented.replace("          ", ""),
        ] {
            assert_ne!(unindented, indented);
            assert_eq!(
                load_yaml_guarded(&unindented).unwrap(),
                load_yaml_guarded(indented).unwrap(),
                "{unindented}"
            );
        }
        // A key deeper than the first padding.
        let deep = " ".repeat(100);
        let docs = load_yaml_guarded(&format!("a:\n{deep}b: [\n1\n]\n")).unwrap();
        assert_eq!(docs[0]["a"]["b"][0].as_i64(), Some(1));
        // Quoted text that continues on the next line keeps its meaning.
        let docs = load_yaml_guarded("a:\n  b: [\n\"x\n  y\"\n]\n").unwrap();
        assert_eq!(docs[0]["a"]["b"][0].as_str(), Some("x y"));
        let far = " ".repeat(200);
        for (text, value) in [
            (
                "a:\n  b:\n    c: \"x\ny\n\n  z\"\n    d: 1\n".to_string(),
                "x y\nz",
            ),
            ("a:\n  b:\n    c: 'x\n y'\n    d: 1\n".to_string(), "x y"),
            (format!("a:\n  b:\n{far}c: \"x\ny\"\n{far}d: 1\n"), "x y"),
        ] {
            let docs = load_yaml_guarded(&text).unwrap();
            assert_eq!(docs[0]["a"]["b"]["c"].as_str(), Some(value), "{text}");
            assert_eq!(docs[0]["a"]["b"]["d"].as_i64(), Some(1), "{text}");
        }
    }

    #[test]
    fn other_yaml_errors_stay_errors() {
        for bad in [
            "a: [\n1\n",
            "a:\n  - b\n c: d\n",
            "a: ]\n",
            "a: [\n1\n}\n",
            "a: [\n---\n]\n",
        ] {
            assert!(load_yaml_guarded(bad).is_err(), "{bad:?}");
        }
        // A large file with more such lines than hasp is willing to repair.
        let many = format!("a:\n  b: [\n{}]\n", "1,\n".repeat(200_000));
        let begun = std::time::Instant::now();
        assert!(load_yaml_guarded(&many).is_err(), "should give up");
        assert!(begun.elapsed().as_secs() < 30, "took {:?}", begun.elapsed());
    }

    #[test]
    fn byte_order_mark_does_not_hide_the_first_key() {
        let docs = load_yaml_guarded("\u{feff}on: push\n").unwrap();
        assert_eq!(docs[0]["on"].as_str(), Some("push"));
        let source = format!("\u{feff}{}", step(&format!("a/b@{SHA} # v1")));
        let refs = parse_workflow(&source, Path::new("w.yml")).unwrap().1;
        assert_eq!(refs[0].comment_version.as_deref(), Some("v1"));
    }

    #[test]
    fn version_comments_are_read_in_every_layout() {
        for (line, expected) in [
            (format!("- uses: a/b@{SHA} # v1.2.3"), Some("v1.2.3")),
            (format!("-   uses: 'a/b@{SHA}'   # v1"), Some("v1")),
            (format!("- {{name: é, uses: a/b@{SHA}}} # v2"), Some("v2")),
            (format!("- \"uses\": a/b@{SHA} # tag=v3"), Some("v3")),
            (format!("- uses : a/b@{SHA} # v4"), Some("v4")),
            (format!("- uses:\n          a/b@{SHA} # v5"), Some("v5")),
            (format!("- uses: a/b@{SHA} # 6.0.1"), Some("6.0.1")),
            (
                format!("- uses: a/b@{SHA} # v7.0.0-beta.1"),
                Some("v7.0.0-beta.1"),
            ),
            (format!("- uses: a/b@{SHA} # dev2 of v8.1"), Some("v8.1")),
            (
                format!("- uses: a/b@{SHA} # pinned to v9.0.0."),
                Some("v9.0.0"),
            ),
            (format!("- uses: a/b@{SHA} # v3.x"), Some("v3")),
            (format!("- uses: a/b@{SHA} # v3.1+build"), Some("v3.1")),
            (format!("- uses: a/b@{SHA} # checked 2024-01-02"), None),
            (format!("- uses: a/b@{SHA} # node 18.2.0"), None),
            (format!("- uses: a/b@{SHA}"), None),
        ] {
            let source = format!("# é\njobs:\n  a:\n    steps:\n      {line}\n        # v0\n");
            let refs = parse_workflow(&source, Path::new("w.yml")).unwrap().1;
            assert_eq!(refs.len(), 1, "{line}");
            assert_eq!(refs[0].comment_version.as_deref(), expected, "{line}");
        }
    }

    #[test]
    fn every_claimed_version_is_checked() {
        let versions = |steps: &str| {
            let source = format!("jobs:\n  a:\n    steps:\n{steps}");
            parse_workflow(&source, Path::new("w.yml"))
                .unwrap()
                .1
                .into_iter()
                .map(|r| r.comment_version.unwrap_or_default())
                .collect::<Vec<_>>()
        };
        let uses = format!("uses: a/b@{SHA}");
        assert_eq!(
            versions(&format!("      - {uses} # v9\n      - {uses} # v1\n")),
            ["v9", "v1"]
        );
        // The first one is not a step, but its comment must not shadow the real
        // one.
        assert_eq!(
            versions(&format!(
                "      - env:\n          {uses} # v1\n        {uses} # v9\n"
            )),
            ["v1", "v9"]
        );
        assert_eq!(
            versions(&format!(
                "      - uses: &a a/b@{SHA} # v1\n      - uses: *a # v9\n"
            )),
            ["v1", "v9"]
        );
    }

    #[test]
    fn files_are_classified_by_content_in_a_fixed_order() {
        let action = "runs:\n  using: composite\n  steps:\n    - run: echo\n";
        let caller = step("./.github/workflows/act");
        // The action sorts before its caller in one case and after it in the
        // other.
        for workflow in ["a.yml", "z.yml"] {
            let result = scan(&[
                (".github/workflows/act/action.yml", action),
                (&format!(".github/workflows/{workflow}"), &caller),
            ])
            .unwrap();
            assert_eq!(result.action_docs.len(), 1, "{workflow}");
            assert_eq!(result.workflow_docs.len(), 1, "{workflow}");
        }
        // A `jobs:` key must not hide what the action runs, or the reverse.
        let both = format!("{action}{}", step("a/b@v1"));
        let result = scan(&[(".github/workflows/both.yml", &both)]).unwrap();
        assert_eq!(result.action_docs.len(), 1);
        assert_eq!(result.workflow_docs.len(), 1);
    }

    #[test]
    fn docker_action_images_are_reported() {
        for (image, expected) in [("docker://evil/img:latest", 1), ("Dockerfile", 0)] {
            let action = format!("runs:\n  using: docker\n  image: {image}\n");
            let result = scan(&[
                ("tools/d/action.yaml", &action),
                (".github/workflows/w.yml", &step("./tools/d")),
            ])
            .unwrap();
            assert_eq!(result.container_refs.len(), expected, "{image}");
        }
    }

    #[test]
    fn files_that_are_not_scanned_are_reported() {
        let skipped = |files: &[(&str, &str)]| {
            scan(files)
                .unwrap()
                .skipped_refs
                .into_iter()
                .map(|skipped| (skipped.kind, skipped.uses_str))
                .collect::<Vec<_>>()
        };
        let unscanned = |name: &str| vec![(SkippedRefKind::UnscannedFile, name.to_string())];
        assert_eq!(
            skipped(&[(".github/workflows/1/2/3/4/5/6/w.yml", &step("a/b@v1"))]),
            unscanned("6")
        );
        assert_eq!(
            skipped(&[(".github/workflows/1/2/3/4/5/w.yml", "on: push\n")]),
            []
        );
        assert_eq!(
            skipped(&[(".github/workflows/w.yml", "---\n---\non: push\n")]),
            unscanned("w.yml")
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_inside_the_root_and_reported_outside_it() {
        use std::os::unix::fs::symlink;

        let repo = temp_repo();
        let dir = repo.join(".github/workflows");
        write(&repo.join("outside.yml"), &step("a/b@v1"));
        write(&dir.join("real.yml"), &step("a/b@v1"));
        fs::hard_link(repo.join("outside.yml"), dir.join("hard.yml")).unwrap();
        symlink(&dir, dir.join("loop")).unwrap();
        symlink(repo.join("outside.yml"), dir.join("file.yml")).unwrap();
        symlink(&repo, dir.join("dir")).unwrap();
        symlink("missing", dir.join("broken.yml")).unwrap();

        let result = scan_directory(&dir).unwrap();
        fs::remove_dir_all(&repo).unwrap();
        // `real.yml` and `hard.yml`, once each.
        assert_eq!(result.action_refs.len(), 2);
        let mut names: Vec<_> = result
            .skipped_refs
            .into_iter()
            .map(|s| s.uses_str)
            .collect();
        names.sort();
        assert_eq!(names, ["broken.yml", "dir", "file.yml"]);
    }

    #[test]
    fn repeated_refs_count_once_against_the_limit() {
        let steps = format!("      - uses: a/b@{SHA}\n").repeat(MAX_REFS_PER_SCAN + 1);
        let source = format!("on: push\njobs:\n  a:\n    steps:\n{steps}");
        let result = scan(&[(".github/workflows/w.yml", &source)]).unwrap();
        assert_eq!(result.action_refs.len(), MAX_REFS_PER_SCAN + 1);
    }

    #[test]
    fn oversized_yaml_is_rejected_before_it_is_loaded() {
        let error = |source: &str| load_yaml_guarded(source).unwrap_err().to_string();
        let levels = |count: usize| format!("x:\n  {}a\n", "- ".repeat(count));
        load_yaml_guarded(&levels(150)).unwrap();
        assert!(error(&levels(300)).contains("levels deep"));
        assert!(error(&levels(100_000)).contains("levels deep"));
        // Depth added through aliases counts too.
        let step = "- ".repeat(90);
        let aliased = format!("- &a\n  {step}x\n- &b\n  {step}*a\n- {step}*b\n");
        assert!(error(&aliased).contains("levels deep"));
        // One long scalar, copied by every alias.
        let copies = vec!["*a"; 2_000].join(",");
        let long = format!("x: &a {}\ny: [{copies}]\n", "z".repeat(500_000));
        assert!(error(&long).contains("alias bomb"));
        let short = format!("x: &a zz\ny: [{copies}]\n");
        load_yaml_guarded(&short).unwrap();
    }

    #[test]
    fn rejects_excessive_action_ref_counts() {
        let repo = temp_repo();
        let mut workflow = String::from(
            "
name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
",
        );
        for idx in 0..=MAX_REFS_PER_SCAN {
            let _ = writeln!(
                workflow,
                "      - uses: octo-org/action-{idx}@0123456789012345678901234567890123456789"
            );
        }
        write(&repo.join(".github/workflows/ci.yml"), &workflow);

        let err = scan_directory(&repo.join(".github/workflows")).unwrap_err();
        assert!(err.to_string().contains("maximum action reference budget"));
    }
}
