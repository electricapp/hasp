//! `hasp exec` end to end.
//!
//! The `#[ignore]`d tests need the real egress sandbox, which takes root or
//! passwordless `sudo`. CI runs them both ways:
//!
//! ```text
//! cargo test --test exec_sandbox -- --ignored
//! CARGO_TARGET_<TRIPLE>_RUNNER=sudo cargo test --test exec_sandbox -- --ignored
//! ```

#![allow(clippy::tests_outside_test_module, clippy::unwrap_used)]

mod common;
use common::*;
use std::process::{Command, Output, Stdio};

fn exec_command(options: &[&str], command: &[&str]) -> Command {
    let mut cmd = Command::new(hasp_bin());
    cmd.arg("exec").args(options).arg("--").args(command);
    cmd
}

fn exec(options: &[&str], command: &[&str]) -> Output {
    exec_command(options, command)
        .output()
        .expect("failed to run hasp exec")
}

fn unsandboxed(script: &str) -> Output {
    exec(&["--allow-unsandboxed"], &["sh", "-c", script])
}

#[test]
fn exit_status_is_passed_on() {
    assert_eq!(unsandboxed("exit 0").status.code(), Some(0));
    assert_eq!(unsandboxed("exit 7").status.code(), Some(7));
    assert_eq!(unsandboxed("kill -9 $$").status.code(), Some(137));
}

#[test]
fn a_command_that_cannot_be_started_is_reported() {
    let o = exec(&["--allow-unsandboxed"], &["/no/such/command"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        combined(&o).contains("Cannot run `/no/such/command`"),
        "{}",
        combined(&o)
    );
}

#[test]
fn stdin_and_arguments_reach_the_step_unchanged() {
    use std::io::Write;
    let mut child = exec_command(
        &["--allow-unsandboxed"],
        &[
            "sh",
            "-c",
            "cat; printf '[%s]' \"$@\"",
            "sh",
            "--",
            "a b",
            "",
        ],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    child.stdin.take().unwrap().write_all(b"input ").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(stdout(&o), "input [--][a b][]");
}

#[test]
fn the_step_sees_neither_the_secret_nor_the_rest_of_the_environment() {
    let dir = make_git_repo("exec");
    let manifest = dir.join("step.yml");
    std::fs::write(
        &manifest,
        "secrets: {MY_TOKEN: {domains: [localhost]}}\nnetwork: {allow: [LOCALHOST]}\n",
    )
    .unwrap();
    let o = exec_command(
        &["--allow-unsandboxed", "-m", manifest.to_str().unwrap()],
        &["env"],
    )
    .env("MY_TOKEN", "s3cret-value")
    .env("OTHER", "other-value")
    .output()
    .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", combined(&o));
    let env = stdout(&o);
    assert!(!env.contains("value"), "{env}");
    for name in ["HASP_PROXY_MY_TOKEN=", "HASP_PROXY_MY_TOKEN_LOCALHOST="] {
        assert!(env.contains(&format!("{name}http://127.0.0.1:")), "{env}");
    }
}

/// Tests of the real sandbox.
#[cfg(target_os = "linux")]
mod sandboxed {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::{TcpListener, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn step(script: &str) -> Output {
        exec(&[], &["bash", "-c", script])
    }

    fn assert_ok(o: &Output) {
        assert_eq!(o.status.code(), Some(0), "{}", combined(o));
    }

    /// Reads the cgroup a step reports and returns its directory.
    fn cgroup_dir(proc_self_cgroup: &str) -> PathBuf {
        let relative = proc_self_cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))
            .expect("cgroup v2");
        assert!(relative.contains("hasp-"), "not in a sandbox: {relative}");
        Path::new("/sys/fs/cgroup").join(relative)
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn is_running(pid: &str) -> bool {
        // A zombie has ended; it only waits for its parent.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z "))
    }

    fn manifest(dir: &Path, text: &str) -> String {
        let path = dir.join("step.yml");
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn runs_without_a_manifest_and_passes_on_the_exit_status() {
        let o = exec(&[], &["true"]);
        assert_ok(&o);
        assert!(
            combined(&o).contains("kernel egress sandbox active"),
            "{}",
            combined(&o)
        );
        assert_eq!(step("exit 7").status.code(), Some(7));
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn the_step_has_no_direct_network_access() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let (tcp_port, udp_port) = (
            tcp.local_addr().unwrap().port(),
            udp.local_addr().unwrap().port(),
        );
        let o = step(&format!(
            "! echo x > /dev/tcp/127.0.0.1/{tcp_port} && ! echo x > /dev/udp/127.0.0.1/{udp_port}"
        ));
        assert_ok(&o);
        assert!(tcp.accept().is_err(), "the step reached a TCP listener");
        assert!(
            udp.recv(&mut [0; 8]).is_err(),
            "the step reached a UDP socket"
        );
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn the_step_never_runs_outside_its_cgroup() {
        // The very first thing the command does, many times over.
        for _ in 0..10 {
            let o = exec(&[], &["cat", "/proc/self/cgroup"]);
            assert_ok(&o);
            cgroup_dir(&stdout(&o));
        }
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn unix_sockets_are_out_of_reach_but_socket_pairs_work() {
        use std::os::unix::net::{UnixDatagram, UnixListener};

        let dir = make_git_repo("exec");
        let (stream, datagram) = (dir.join("stream.sock"), dir.join("datagram.sock"));
        let stream_service = UnixListener::bind(&stream).unwrap();
        stream_service.set_nonblocking(true).unwrap();
        let datagram_service = UnixDatagram::bind(&datagram).unwrap();
        datagram_service.set_nonblocking(true).unwrap();

        let script = "
import socket, sys
for kind in socket.SOCK_STREAM, socket.SOCK_DGRAM:
    a, b = socket.socketpair(type=kind)
    a.send(b'x')
    assert b.recv(1) == b'x'
def refused(action):
    try:
        action()
    except PermissionError:
        return True
stream = socket.socket(socket.AF_UNIX)
datagram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
print(refused(lambda: stream.connect(sys.argv[1])),
      refused(lambda: datagram.sendto(b'x', sys.argv[2])),
      refused(lambda: datagram.connect(sys.argv[2])))
";
        let o = exec(
            &[],
            &[
                "python3",
                "-c",
                script,
                stream.to_str().unwrap(),
                datagram.to_str().unwrap(),
            ],
        );
        assert_ok(&o);
        if combined(&o).contains("cannot block AF_UNIX sockets") {
            // hasp said so, which is all it can do before kernel 6.7.
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
            let mut parts = release
                .split(['.', '-'])
                .map(|part| part.parse::<u32>().unwrap_or(0));
            let version = (parts.next().unwrap(), parts.next().unwrap());
            assert!(version < (6, 7), "kernel {release} supports the hooks");
            return;
        }
        assert_eq!(stdout(&o), "True True True\n");
        assert!(stream_service.accept().is_err(), "a stream got through");
        assert!(
            datagram_service.recv(&mut [0; 8]).is_err(),
            "a datagram got through"
        );
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn the_step_cannot_read_the_secret_from_a_parent_process() {
        let dir = make_git_repo("exec");
        let manifest = manifest(&dir, "secrets: {MY_TOKEN: {domains: [localhost]}}\n");
        // Walk up from the step to PID 1.
        let script = "pid=$PPID; while [ \"$pid\" -gt 0 ]; do \
                        cat /proc/$pid/environ && echo \"readable: $pid\"; \
                        pid=$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$pid/status); \
                      done; true";
        let o = exec_command(&["-m", &manifest], &["bash", "-c", script])
            .env("MY_TOKEN", "s3cret-value")
            .output()
            .unwrap();
        assert_ok(&o);
        let out = stdout(&o);
        assert!(!out.contains("s3cret-value"), "{out:?}");
        assert!(!out.contains("readable"), "{out:?}");
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn a_root_step_keeps_only_file_ownership_capabilities() {
        const KEPT: u64 = 1 << 0 | 1 << 1 | 1 << 3 | 1 << 4 | 1 << 6 | 1 << 7;
        // Read by a second program, as capabilities can come back on exec.
        let o = step("sh -c 'cat /proc/self/status'");
        assert_ok(&o);
        for field in ["CapPrm:", "CapEff:", "CapInh:", "CapAmb:"] {
            let out = stdout(&o);
            let line = out.lines().find(|l| l.starts_with(field)).unwrap();
            let caps = u64::from_str_radix(line[field.len()..].trim(), 16).unwrap();
            assert_eq!(caps & !KEPT, 0, "{line}");
        }
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn ordinary_tools_work() {
        let dir = make_git_repo("exec");
        let dist = dir.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let o = exec_command(
            &["--writable", dist.to_str().unwrap()],
            &[
                "bash",
                "-e",
                "-c",
                "git -c safe.directory='*' log --oneline > /dev/null
                 git -c safe.directory='*' init -q dist/repo
                 git -c safe.directory='*' -C dist/repo status --short
                 mkdir dist/a dist/b
                 echo built > dist/a/out
                 mv dist/a/out dist/b/out
                 ln dist/b/out dist/a/linked
                 grep -q built dist/a/linked
                 tar -cf dist/out.tar -C dist b
                 seq 3 | sort -r | head -n1 > /dev/stdout",
            ],
        )
        .current_dir(&dir)
        .output()
        .unwrap();
        assert_ok(&o);
        assert_eq!(stdout(&o), "3\n");
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn background_processes_end_with_the_step_and_leave_no_cgroup() {
        let o = step(
            "sleep 300 > /dev/null 2>&1 & echo pid $!; \
             sleep 300 > /dev/null 2>&1 & cat /proc/self/cgroup",
        );
        assert_ok(&o);
        let out = stdout(&o);
        let pid = out.lines().find_map(|l| l.strip_prefix("pid ")).unwrap();
        assert!(!is_running(pid), "background process {pid} is still there");
        let dir = cgroup_dir(&out);
        assert!(!dir.exists(), "{} was left behind", dir.display());
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn a_request_to_stop_goes_through_the_step() {
        for (signal, code) in [("TERM", 15), ("INT", 12), ("HUP", 11)] {
            let mut child = exec_command(
                &[],
                &[
                    "bash",
                    "-c",
                    "trap 'exit 15' TERM; trap 'exit 12' INT; trap 'exit 11' HUP; \
                     cat /proc/self/cgroup; while :; do sleep 0.05; done",
                ],
            )
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
            // The step is up once it has printed its cgroup.
            let mut line = String::new();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            out.read_line(&mut line).unwrap();

            let status = Command::new("kill")
                .args([&format!("-{signal}"), &child.id().to_string()])
                .status()
                .unwrap();
            assert!(status.success(), "kill -{signal}");
            let deadline = Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() > deadline {
                    child.kill().unwrap();
                    panic!("SIG{signal} did not end the step");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.code(), Some(code), "SIG{signal}");
            let dir = cgroup_dir(&line);
            assert!(!dir.exists(), "{} was left behind", dir.display());
        }
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn nothing_outlives_a_killed_hasp() {
        let dir = make_git_repo("exec");
        let manifest = manifest(&dir, "secrets: {MY_TOKEN: {domains: [localhost]}}\n");
        let mut child = exec_command(
            &["-m", &manifest],
            &["bash", "-c", "echo $$; exec sleep 300"],
        )
        .env("MY_TOKEN", "s3cret-value")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let mut pid = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut pid).unwrap();
        let children =
            std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id())).unwrap();
        let direct: Vec<&str> = children.split_whitespace().collect();
        assert!(direct.contains(&pid.trim()), "{direct:?} lacks {pid}");
        assert!(direct.len() >= 2, "no proxy among {direct:?}");

        child.kill().unwrap();
        child.wait().unwrap();
        for pid in direct {
            wait_until(&format!("{pid} has ended"), || !is_running(pid));
        }
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn a_base_url_is_all_a_client_needs() {
        let dir = make_git_repo("exec");
        // Nothing listens on port 443, so the proxy answers 502 for itself. That
        // is enough to show that the step reaches it and the request is accepted.
        let manifest = manifest(
            &dir,
            "secrets: {MY_TOKEN: {domains: [localhost]}}\nnetwork: {allow: [ip6-localhost]}\n",
        );
        let o = exec_command(
            &["-m", &manifest],
            &[
                "bash",
                "-c",
                "for url in $HASP_PROXY_MY_TOKEN $HASP_PROXY_IP6_LOCALHOST; do \
                   curl -sS -m 20 -o /dev/null -w '%{http_code}\n' $url/some/path; \
                 done",
            ],
        )
        .env("MY_TOKEN", "s3cret-value")
        .output()
        .unwrap();
        assert_ok(&o);
        assert_eq!(stdout(&o), "502\n502\n", "{}", combined(&o));
    }

    #[test]
    #[ignore = "needs the egress sandbox: root or passwordless sudo"]
    fn other_users_cannot_use_the_proxy() {
        let dir = make_git_repo("exec");
        let manifest = manifest(&dir, "secrets: {MY_TOKEN: {domains: [localhost]}}\n");
        let mut child = exec_command(
            &["-m", &manifest],
            &["bash", "-c", "echo $HASP_PROXY_MY_TOKEN; read -r _"],
        )
        .env("MY_TOKEN", "s3cret-value")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let mut url = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut url).unwrap();

        let curl = ["curl", "-sS", "-m", "20", "-w", "%{http_code}", url.trim()];
        let same_user = Command::new(curl[0]).args(&curl[1..]).output().unwrap();
        let other_user = Command::new("sudo")
            .args(["-n", "-u", "nobody"])
            .args(curl)
            .output()
            .unwrap();
        drop(child.stdin.take());
        child.wait().unwrap();
        let mut log = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();

        assert!(stdout(&same_user).ends_with("502"), "{same_user:?}");
        assert!(stdout(&other_user).ends_with("403"), "{other_user:?}");
        assert!(log.contains("only serves the user that runs hasp"), "{log}");
    }
}
