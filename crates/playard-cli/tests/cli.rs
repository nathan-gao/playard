use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn playard(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_playard"))
        .args(args)
        .output()
        .expect("failed to run playard")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn propagates_the_exit_code() {
    let output = playard(&["--", "sh", "-c", "exit 3"]);
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn reports_death_by_signal_as_128_plus_the_signal_number() {
    let output = playard(&["--", "sh", "-c", "kill -TERM $$"]);
    assert_eq!(output.status.code(), Some(128 + libc::SIGTERM));
}

#[test]
fn passes_flags_after_double_dash_to_the_command() {
    let output = playard(&["--", "echo", "-n", "hi"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"hi");
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn runs_the_command_in_new_namespaces() {
    for name in ["user", "pid", "mnt", "net", "ipc", "uts"] {
        let path = format!("/proc/self/ns/{name}");
        let output = playard(&["--", "readlink", &path]);
        assert!(output.status.success());
        let outside = std::fs::read_link(&path).unwrap();
        assert_ne!(stdout(&output), outside.to_string_lossy());
    }
}

#[test]
fn has_no_network_interface_besides_loopback() {
    // The first two lines of /proc/net/dev are column headers.
    let output = playard(&["--", "sh", "-c", "tail -n +3 /proc/self/net/dev"]);
    let interfaces: Vec<String> = stdout(&output)
        .lines()
        .map(|line| line.split(':').next().unwrap().trim().to_string())
        .collect();
    assert_eq!(interfaces, ["lo"]);
}

#[test]
fn brings_up_the_loopback_interface() {
    // Nothing listens on port 1, so a working loopback refuses the
    // connection. If it were down, the network would be unreachable.
    let script = "LC_ALL=C; exec 3<>/dev/tcp/127.0.0.1/1";
    let output = playard(&["--", "bash", "-c", script]);
    assert!(stderr(&output).contains("Connection refused"));
}

#[test]
fn cannot_connect_to_a_server_on_the_host() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    // /dev/tcp is a bash feature: redirecting to it opens a connection.
    let connect = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");

    let outside = Command::new("bash").args(["-c", &connect]).output().unwrap();
    assert!(outside.status.success());

    let inside = playard(&["--", "bash", "-c", &connect]);
    assert!(!inside.status.success());
}

#[test]
fn keeps_the_same_uid_and_gid_inside() {
    let uid = playard(&["--", "id", "-u"]);
    let gid = playard(&["--", "id", "-g"]);
    assert_eq!(stdout(&uid), nix::unistd::getuid().to_string());
    assert_eq!(stdout(&gid), nix::unistd::getgid().to_string());
}

#[test]
fn runs_the_command_as_pid_2_under_playards_own_pid_1() {
    let output = playard(&["--", "sh", "-c", "echo $$"]);
    assert_eq!(stdout(&output), "2");
}

#[test]
fn sets_no_new_privs() {
    let output = playard(&["--", "grep", "NoNewPrivs", "/proc/self/status"]);
    assert_eq!(stdout(&output), "NoNewPrivs:\t1");
}

#[test]
fn sees_only_its_own_processes_in_proc() {
    let output = playard(&["--", "sh", "-c", "echo /proc/[0-9]*"]);
    assert_eq!(stdout(&output), "/proc/1 /proc/2");
}

#[test]
fn makes_every_mount_private() {
    // A mount that exchanges changes with another one is tagged "shared:N"
    // (both ways) or "master:N" (incoming only). Private ones have no tag.
    let output = playard(&["--", "cat", "/proc/self/mountinfo"]);
    assert!(output.status.success());
    let mounts = stdout(&output);
    assert!(!mounts.contains(" shared:") && !mounts.contains(" master:"));
}

#[test]
fn reaps_orphaned_processes() {
    // The inner shell is orphaned as soon as the ( ... & ) subshell exits,
    // so PID 1 inherits it and has to reap it when it exits.
    let script = r#"t=$(mktemp)
        ( sh -c 'echo $$ > "$0"; exec sleep 0.2' "$t" & )
        sleep 1
        pid=$(cat "$t"); rm -f "$t"
        if [ -z "$pid" ]; then echo "never started"
        elif [ -e "/proc/$pid" ]; then cut -d' ' -f3 "/proc/$pid/stat"
        else echo gone; fi"#;
    let output = playard(&["--", "sh", "-c", script]);
    assert_eq!(stdout(&output), "gone");
}

#[test]
fn takes_the_command_down_when_playard_is_killed() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_playard"))
        .args(["--", "sh", "-c", "echo started; exec sleep 30"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to run playard");

    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "started\n");
    let pid1 = only_child_of(&child.id().to_string());
    let command = only_child_of(&pid1);

    // SIGKILL, so playard gets no chance to clean up after itself.
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(gone_within(&command, Duration::from_secs(5)), "pid {command} still running");
}

/// The host pid of `pid`'s single child.
fn only_child_of(pid: &str) -> String {
    let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
    let children: Vec<&str> = children.split_whitespace().collect();
    assert_eq!(children.len(), 1, "children of {pid}: {children:?}");
    children[0].to_string()
}

/// True once `pid` no longer exists, or is only a zombie left for some
/// unrelated process to reap.
fn gone_within(pid: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return true,
            Ok(stat) if stat.split(' ').nth(2) == Some("Z") => return true,
            Ok(_) => sleep(Duration::from_millis(50)),
        }
    }
    false
}

#[test]
fn rejects_a_missing_command() {
    let output = playard(&[]);
    assert!(!output.status.success());
}

#[test]
fn reports_an_unknown_command() {
    let output = playard(&["--", "no-such-command-xyz"]);
    assert_eq!(output.status.code(), Some(127));
    assert!(stderr(&output).contains("no-such-command-xyz"));
}

#[test]
fn reports_a_missing_profile_file() {
    let output = playard(&["--profile", "does-not-exist.yaml", "--", "true"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("does-not-exist.yaml"));
}
