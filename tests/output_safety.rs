//! What hasp prints must stay inert, whatever the scanned files contain.

#![allow(clippy::tests_outside_test_module, clippy::unwrap_used)]

mod common;
use common::{commit_all, hasp_bin, make_git_repo, run, stdout, write_workflow};
use std::process::{Command, Stdio};

const SCAN: &[&str] = &[
    "--no-verify",
    "--no-policy",
    "--paranoid",
    "--allow-unsandboxed",
    "--quiet",
];

#[test]
fn scanned_text_cannot_issue_workflow_commands_or_control_the_terminal() {
    let repo = make_git_repo("inert");
    write_workflow(
        &repo,
        "a.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    container:\n      image: \"x:1\\n::error::spoofed\\n\\e[2Jcleared\"\n    steps:\n      - uses: \"./x\\n::stop-commands::t\"\n",
    );
    let o = run(&repo, SCAN);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(!out.contains('\u{1b}'), "escape sequence reached stdout");
    let command = out.lines().find(|l| l.trim_start().starts_with("::"));
    assert_eq!(command, None, "workflow command reached stdout:\n{out}");
    assert!(
        out.contains("spoofed"),
        "the value is still reported:\n{out}"
    );
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_ends_quietly_and_not_with_success() {
    use std::os::unix::process::ExitStatusExt as _;
    let repo = make_git_repo("pipe");
    for i in 0..60 {
        write_workflow(
            &repo,
            &format!("w{i}.yml"),
            "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
        );
    }
    let mut child = Command::new(hasp_bin())
        .current_dir(&repo)
        .args(SCAN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("this is a bug"), "{err}");
    assert_eq!(
        o.status.signal(),
        Some(13),
        "expected SIGPIPE: {:?}",
        o.status
    );
}

#[test]
fn diff_reports_an_action_that_loses_its_pin() {
    let repo = make_git_repo("unpin");
    let workflow = |r: &str| {
        format!(
            "on: push\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@{r}\n        with:\n          persist-credentials: false\n"
        )
    };
    let sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
    write_workflow(&repo, "a.yml", &workflow(sha));
    commit_all(&repo, "pinned");
    write_workflow(&repo, "a.yml", &workflow("main"));
    commit_all(&repo, "unpinned");
    let o = run(&repo, &["diff", "HEAD~1", "--allow-unsandboxed"]);
    let out = stdout(&o);
    assert!(
        out.contains("Unpinned action `actions/checkout@main`"),
        "{out}"
    );
    assert_eq!(o.status.code(), Some(1), "{out}");

    let back = run(&repo, &["diff", "HEAD", "--allow-unsandboxed"]);
    assert_eq!(back.status.code(), Some(0), "nothing changed since HEAD");
}
