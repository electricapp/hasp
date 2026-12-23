//! Small, shared git/repository helpers used by both the launcher and `hasp
//! diff`. Kept here so the two call sites can't drift apart.

use crate::error::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The root of the repo that contains `start`: the nearest directory with a
/// `.git`. Anchors policy loading and other repo-relative resolution.
///
/// Outside a git checkout the root is the nearest directory with a
/// `.hasp.yml`, searched from the directory that holds `.github`, or `start`
/// itself. A `.hasp.yml` never outranks a `.git`: otherwise a nested one could
/// stand in for the reviewed policy at the root.
pub(crate) fn find_repo_root(start: &Path) -> PathBuf {
    const MAX_DEPTH: usize = 10;
    if let Some(root) = start.ancestors().find(|dir| dir.join(".git").exists()) {
        return root.to_path_buf();
    }
    let base = start
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == ".github"))
        .and_then(Path::parent)
        .unwrap_or(start);
    base.ancestors()
        .take(MAX_DEPTH + 1)
        .find(|dir| dir.join(".hasp.yml").exists())
        .unwrap_or(base)
        .to_path_buf()
}

/// Reject obviously hostile git ref strings before passing them to `git`.
/// Bans option-style refs (`-X`), path traversal (`..`), backslashes, null
/// bytes and other control characters.
pub(crate) fn is_sane_git_ref(ref_str: &str) -> bool {
    !ref_str.is_empty()
        && ref_str.len() <= 256
        && !ref_str.starts_with('-')
        && !ref_str.contains('\0')
        && !ref_str.contains("..")
        && !ref_str.contains('\\')
        && !ref_str.bytes().any(|b| b.is_ascii_control())
}

/// Build a `git` `Command` with repo-level hooks disabled, so checking out
/// or otherwise touching attacker-controlled refs cannot run a
/// `post-checkout` / `pre-commit` / ... hook inherited from the local repo.
pub(crate) fn git_cmd() -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-c").arg("core.hooksPath=/dev/null");
    cmd
}

/// `git rev-parse --show-toplevel` from inside `start`.
pub(crate) fn repo_toplevel(start: &Path) -> Result<PathBuf> {
    let out = git_cmd()
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(start)
        .output()
        .context("Failed to run `git rev-parse --show-toplevel`")?;
    if !out.status.success() {
        bail!(
            "`git rev-parse --show-toplevel` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8(out.stdout).context("git rev-parse output was not UTF-8")?;
    Ok(PathBuf::from(text.trim()))
}

/// A full object ID: 40 hex digits, or 64 in SHA-256 repositories.
pub(crate) fn is_full_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resolve `ref_str` to a full hex object ID inside `repo_root`. Errors if the
/// ref doesn't resolve or git returns something unexpected.
pub(crate) fn resolve_ref_sha(repo_root: &Path, ref_str: &str) -> Result<String> {
    let out = git_cmd()
        .args(["rev-parse", "--verify", "--quiet", ref_str])
        .current_dir(repo_root)
        .output()
        .context("Failed to run `git rev-parse`")?;
    if !out.status.success() {
        bail!("ref `{ref_str}` could not be resolved");
    }
    let text = String::from_utf8(out.stdout).context("git rev-parse output was not UTF-8")?;
    let sha = text.trim();
    if !is_full_oid(sha) {
        bail!("git rev-parse returned unexpected ref `{sha}`");
    }
    Ok(sha.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_policy_file_does_not_move_the_repo_root() {
        let root = std::env::temp_dir().join(format!("hasp-root-{}", std::process::id()));
        let workflows = root.join(".github/workflows");
        std::fs::create_dir_all(&workflows).expect("create dirs");
        for dir in [&root, &root.join(".github"), &workflows] {
            std::fs::write(dir.join(".hasp.yml"), "version: 1\n").expect("write policy");
        }
        assert_eq!(find_repo_root(&workflows), root, "outside a git checkout");
        std::fs::remove_file(root.join(".hasp.yml")).expect("remove root policy");
        std::fs::create_dir_all(root.join(".git")).expect("create .git");
        assert_eq!(find_repo_root(&workflows), root, "in a git checkout");
        std::fs::remove_dir_all(&root).expect("clean up");
    }

    #[test]
    fn is_sane_git_ref_accepts_normal_refs() {
        assert!(is_sane_git_ref("main"));
        assert!(is_sane_git_ref("HEAD~1"));
        assert!(is_sane_git_ref("v1.2.3"));
        assert!(is_sane_git_ref("feature/foo"));
    }

    #[test]
    fn is_sane_git_ref_rejects_bad_input() {
        assert!(!is_sane_git_ref(""));
        assert!(!is_sane_git_ref("-x"));
        assert!(!is_sane_git_ref("--upload-pack=evil"));
        assert!(!is_sane_git_ref("../etc/passwd"));
        assert!(!is_sane_git_ref("foo\0bar"));
        assert!(!is_sane_git_ref("foo\tbar"));
        assert!(!is_sane_git_ref("a\\b"));
    }
}
