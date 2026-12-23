#![allow(clippy::tests_outside_test_module, clippy::unwrap_used)]
//! Policy file loading, suppression, drift, malformed-policy rejection.

mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Output;

const INJECTION: &str = "Script injection";

/// Scan `dir/.github/workflows` with `--no-verify` and `extra` flags.
fn scan(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["--allow-unsandboxed", "--no-verify"];
    args.extend(extra);
    run(dir, &args)
}

/// A git repo with one script injection and the given policy files.
fn repo_with(label: &str, policies: &[(&str, &str)]) -> PathBuf {
    let repo = make_git_repo(label);
    write_workflow(
        &repo,
        "ci.yml",
        "on: issue_comment\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    \
         steps:\n      - run: echo \"${{ github.event.comment.body }}\"\n",
    );
    for (path, body) in policies {
        std::fs::write(repo.join(path), format!("version: 1\n{body}")).unwrap();
    }
    repo
}

#[test]
fn policy_switches_a_check_off_unless_paranoid() {
    let dir = copy_fixture_outside_repo("policy_suppress");
    for (flags, found) in [
        (&["--dir", "workflows"][..], false),
        (&["--dir", "workflows", "--no-policy"], true),
        (&["--dir", "workflows", "--paranoid"], true),
    ] {
        let out = combined(&scan(&dir, flags));
        assert_eq!(out.contains(INJECTION), found, "{flags:?}: {out}");
        assert_eq!(
            out.contains("loaded policy"),
            !flags.contains(&"--no-policy"),
            "{flags:?}: {out}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn paranoid_refuses_a_broad_suppression_and_prints_a_narrow_one() {
    let repo = repo_with(
        "broad",
        &[
            (
                ".hasp.yml",
                "ignore:\n  - {check: expression-injection, match: '*', reason: hide}\n",
            ),
            (
                "narrow.yml",
                "ignore:\n  - {check: expression-injection, match: '*', \
                 file: .github/workflows/ci.yml, reason: reviewed}\n",
            ),
        ],
    );
    let normal = scan(&repo, &[]);
    assert_eq!(normal.status.code(), Some(0), "{}", combined(&normal));

    let paranoid = scan(&repo, &["--paranoid"]);
    let out = combined(&paranoid);
    assert_eq!(paranoid.status.code(), Some(1), "{out}");
    assert!(out.contains(INJECTION), "{out}");
    assert!(out.contains("--paranoid refuses the suppression"), "{out}");

    let narrow = scan(&repo, &["--paranoid", "--quiet", "--policy", "narrow.yml"]);
    let out = combined(&narrow);
    assert_eq!(narrow.status.code(), Some(0), "{out}");
    assert!(out.contains("suppressed 1 finding(s)"), "{out}");
    assert!(out.contains("reviewed"), "{out}");
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn nested_policy_file_is_ignored_with_a_warning() {
    let off = "checks: {expression-injection: off}\n";
    for (label, root_policy) in [("nested", true), ("nested_only", false)] {
        let repo = repo_with(label, &[(".github/.hasp.yml", off)]);
        if root_policy {
            std::fs::write(repo.join(".hasp.yml"), "version: 1\n").unwrap();
        }
        let o = scan(&repo, &[]);
        let out = combined(&o);
        assert_eq!(o.status.code(), Some(1), "{out}");
        assert!(out.contains(INJECTION), "{out}");
        assert!(out.contains("WARNING: ignoring"), "{out}");

        let o = scan(&repo, &["--policy", ".github/.hasp.yml"]);
        let out = combined(&o);
        assert_eq!(o.status.code(), Some(0), "{out}");
        assert!(!out.contains("WARNING: ignoring"), "{out}");
        let _ = std::fs::remove_dir_all(&repo);
    }
}

#[test]
fn drift_is_checked_in_the_scanned_repo_from_any_directory() {
    let repo = repo_with("drift", &[(".hasp.yml", "min-sha-age: 48h\n")]);
    commit_all(&repo, "base");
    std::fs::write(repo.join(".hasp.yml"), "version: 1\nmin-sha-age: 1h\n").unwrap();
    // Another repo whose own policy did not change.
    let other = repo_with("drift_other", &[(".hasp.yml", "min-sha-age: 90d\n")]);
    commit_all(&other, "base");

    let workflows = repo.join(".github/workflows");
    let workflows = workflows.to_str().unwrap();
    for cwd in [&repo, &other, &std::env::temp_dir()] {
        let out = combined(&scan(cwd, &["--dir", workflows, "--diff-base", "HEAD"]));
        assert!(
            out.contains("`min-sha-age` shortened from 172800s to 3600s"),
            "from {}: {out}",
            cwd.display()
        );
    }
    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&other);
}

#[test]
fn new_policy_file_is_compared_with_the_defaults() {
    let repo = repo_with("drift_new", &[]);
    commit_all(&repo, "no policy yet");
    std::fs::write(
        repo.join(".hasp.yml"),
        "version: 1\nchecks: {expression-injection: off}\n",
    )
    .unwrap();
    let out = combined(&scan(&repo, &["--diff-base", "HEAD"]));
    assert!(
        out.contains("`expression-injection` weakened from deny to off"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn unreadable_base_policy_is_reported_and_fatal_when_strict() {
    let repo = repo_with("drift_broken", &[(".hasp.yml", "nonsense: 1\n")]);
    commit_all(&repo, "broken policy");
    std::fs::write(repo.join(".hasp.yml"), "version: 1\n").unwrap();

    let lenient = scan(&repo, &["--diff-base", "HEAD"]);
    let out = combined(&lenient);
    assert!(
        out.contains("cannot check whether the policy was weakened"),
        "{out}"
    );
    assert_ne!(lenient.status.code(), Some(2), "{out}");

    let strict = scan(&repo, &["--diff-base", "HEAD", "--strict"]);
    assert_eq!(strict.status.code(), Some(2), "{}", combined(&strict));
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn malformed_policy_exits_two() {
    let tmp = std::env::temp_dir().join(format!("hasp-bad-policy-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let policy_path = tmp.join("bad.yml");
    std::fs::write(&policy_path, "version: 99\n").unwrap();

    let dir = fixture("pin_check");
    let o = run(
        &dir,
        &[
            "--dir",
            ".",
            "--allow-unsandboxed",
            "--no-verify",
            "--policy",
            policy_path.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", combined(&o));

    let _ = std::fs::remove_dir_all(&tmp);
}
