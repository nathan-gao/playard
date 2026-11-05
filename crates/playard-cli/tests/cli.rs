use std::process::{Command, Output};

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
fn runs_the_command_in_a_new_user_namespace() {
    let output = playard(&["--", "readlink", "/proc/self/ns/user"]);
    assert!(output.status.success());
    let outside = std::fs::read_link("/proc/self/ns/user").unwrap();
    assert_ne!(stdout(&output), outside.to_string_lossy());
}

#[test]
fn keeps_the_same_uid_and_gid_inside() {
    let uid = playard(&["--", "id", "-u"]);
    let gid = playard(&["--", "id", "-g"]);
    assert_eq!(stdout(&uid), nix::unistd::getuid().to_string());
    assert_eq!(stdout(&gid), nix::unistd::getgid().to_string());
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
