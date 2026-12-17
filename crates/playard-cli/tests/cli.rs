use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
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
fn has_a_private_tmp() {
    let host_file = format!("/tmp/playard-test-host-{}", std::process::id());
    let sandbox_file = format!("/tmp/playard-test-sandbox-{}", std::process::id());
    std::fs::write(&host_file, "").unwrap();

    let script = format!("ls -A /tmp; touch {sandbox_file}");
    let output = playard(&["--", "sh", "-c", &script]);
    std::fs::remove_file(&host_file).unwrap();

    assert!(output.status.success());
    assert_eq!(stdout(&output), "");
    assert!(!Path::new(&sandbox_file).exists());
}

#[test]
fn default_profile_does_not_expose_ssh_keys_or_run() {
    let home = test_dir("default-home");
    std::fs::create_dir(home.join(".ssh")).unwrap();
    assert!(Path::new("/run").exists());

    let output = Command::new(env!("CARGO_BIN_EXE_playard"))
        .args(["--", "sh", "-c", "[ ! -e ~/.ssh ] && [ ! -e /run ]"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(output.status.success());
}

/// Directories for trying out a profile, each containing a `file` to read
/// and a program to `run`. Scripts start in `project`.
struct Playground {
    dir: PathBuf,
}

impl Playground {
    fn new(dir: PathBuf) -> Playground {
        let setup = r#"
            for d in project read read/writable read/hidden read/hidden/nested \
                     write write/hidden unlisted; do
                mkdir -p $d
                echo data > $d/file
                printf '#!/bin/sh\necho ran\n' > $d/run
                chmod +x $d/run
            done
            ln -s read link
            cat > profile.yaml <<END
static:
  filesystem:
    read: [ /usr, /bin, /lib, /lib64, /etc/ld.so.cache, /proc, "$PWD/link", ../read ]
    write: [ ., /tmp, ../read/writable, ../write ]
    devices: [ /dev/null ]
    hide: [ ../read/hidden/nested, ../read/hidden, ../write/hidden, ../missing ]
  syscalls:
    preset: coding-agent
dynamic:
  network:
    default: deny
  resources: {}
END"#;
        let status = Command::new("sh").args(["-c", setup]).current_dir(&dir).status();
        assert!(status.unwrap().success());
        Playground { dir }
    }

    fn outside(&self, script: &str) -> Output {
        self.run(Command::new("sh").args(["-c", script]))
    }

    fn inside(&self, script: &str) -> Output {
        self.run(
            Command::new(env!("CARGO_BIN_EXE_playard"))
                .args(["--profile", "../profile.yaml", "--", "sh", "-c", script]),
        )
    }

    fn run(&self, command: &mut Command) -> Output {
        command.current_dir(self.dir.join("project")).output().unwrap()
    }

    /// Checks that a script is stopped by the sandbox, and by nothing else.
    fn assert_blocked(&self, script: &str) {
        self.assert_allowed("true");
        // Inside first: the script may delete what it needs to work.
        assert!(!self.inside(script).status.success(), "not blocked: {script}");
        assert!(self.outside(script).status.success(), "fails anyway: {script}");
    }

    fn assert_allowed(&self, script: &str) {
        let output = self.inside(script);
        assert!(output.status.success(), "blocked: {script}: {}", stderr(&output));
    }
}

#[test]
fn exposes_what_the_profile_lists() {
    let playground = Playground::new(test_dir("exposed"));
    for dir in ["project", "read", "read/writable", "write", "link"] {
        playground.assert_allowed(&format!("cat ../{dir}/file"));
        playground.assert_allowed(&format!("../{dir}/run"));
    }
}

#[test]
fn writes_go_to_the_real_files() {
    let playground = Playground::new(test_dir("writes"));
    for dir in ["project", "read/writable", "write"] {
        playground.assert_allowed(&format!("echo new > ../{dir}/new"));
        assert!(playground.dir.join(dir).join("new").exists());
    }
}

#[test]
fn cannot_change_read_only_paths() {
    let playground = Playground::new(test_dir("read-only"));
    for script in [
        "echo new > ../read/new",
        "mkdir ../read/new-dir",
        "echo more >> ../read/file",
        "truncate -s 0 ../read/file",
        "chmod +x ../read/file",
        "echo more >> ../link/file",
        "mv ../read/file ../read/moved",
        "rm ../read/moved",
    ] {
        playground.assert_blocked(script);
    }
}

#[test]
fn can_change_writable_paths() {
    let playground = Playground::new(test_dir("writable"));
    for dir in ["project", "read/writable", "write"] {
        playground.assert_allowed(&format!("truncate -s 0 ../{dir}/file"));
        playground.assert_allowed(&format!("rm ../{dir}/file"));
    }
    playground.assert_allowed("echo new > /tmp/new && rm /tmp/new");
    playground.assert_allowed("echo new > /dev/null");
}

#[test]
fn cannot_write_where_it_would_be_lost() {
    let playground = Playground::new(test_dir("lost-writes"));
    playground.assert_blocked("echo new > ../new");
    playground.assert_blocked("echo new > ../read/hidden/new");
    playground.assert_blocked("echo new > ../write/hidden/new");
}

#[test]
fn does_not_expose_anything_else() {
    let playground = Playground::new(test_dir("unlisted"));
    playground.assert_blocked("cat ../unlisted/file");
    playground.assert_blocked("../unlisted/run");
    playground.assert_blocked("ls -d ../unlisted");
    for path in ["/boot", "/run", "/var", "/etc/fstab"] {
        playground.assert_blocked(&format!("ls -d {path}"));
    }
}

#[test]
fn empties_hidden_directories() {
    let playground = Playground::new(test_dir("hidden"));
    for dir in ["read/hidden", "write/hidden"] {
        playground.assert_blocked(&format!("cat ../{dir}/file"));
        playground.assert_blocked(&format!("../{dir}/run"));

        let output = playground.inside(&format!("ls -A ../{dir}"));
        assert!(output.status.success());
        assert_eq!(stdout(&output), "");
    }
}

#[test]
fn warns_about_a_path_that_does_not_exist() {
    let playground = Playground::new(test_dir("missing"));
    let output = playground.inside("true");
    assert!(output.status.success());
    assert!(stderr(&output).contains("skipping ../missing"));
}

#[test]
fn detaches_the_hosts_root() {
    let playground = Playground::new(test_dir("detached"));
    playground.assert_allowed("[ ! -e /.host ]");

    let output = playground.inside("cat /proc/self/mountinfo");
    assert!(output.status.success());
    assert!(!stdout(&output).contains("/.host"));
}

#[test]
fn does_not_pass_on_open_files() {
    let playground = Playground::new(test_dir("open-files"));
    // `script` can use whatever `redirect` opens, unless playard closes it.
    let run = |script: &str, redirect: &str| {
        let playard = env!("CARGO_BIN_EXE_playard");
        let command = format!("{playard} --profile ../profile.yaml -- sh -c '{script}' {redirect}");
        playground.outside(&command)
    };

    // As stdin, it's meant for the command.
    assert_eq!(stdout(&run("cat", "< ../unlisted/file")), "data");
    let output = run("cat <&7", "7< ../unlisted/file");
    assert!(!output.status.success());
    assert_eq!(stdout(&output), "");

    assert!(run("[ ! -e /proc/self/fd/7 ]", "7< ../unlisted").status.success());
}

#[test]
fn refuses_a_directory_as_stdin_stdout_or_stderr() {
    let playground = Playground::new(test_dir("open-directory"));
    let playard = env!("CARGO_BIN_EXE_playard");
    for (fd, name) in [(0, "stdin"), (1, "stdout"), (2, "stderr")] {
        let script = format!("{playard} --profile ../profile.yaml -- touch started {fd}< .");
        let output = playground.outside(&script);
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(!playground.dir.join("project/started").exists(), "{name}");
        // There's nowhere to print it if stderr is the directory.
        if name != "stderr" {
            assert!(stderr(&output).contains(&format!("{name} can't be a directory")));
        }
    }
}

#[test]
fn landlock_blocks_listing_the_root() {
    // The new root exists, but isn't in the profile.
    let playground = Playground::new(test_dir("landlock-root"));
    playground.assert_blocked("ls /");
}

#[test]
fn landlock_blocks_sockets_in_read_only_paths() {
    if landlock_version() < 9 {
        eprintln!("skipped: this kernel's Landlock doesn't cover sockets");
        return;
    }
    let playground = Playground::new(test_dir("landlock-socket"));
    let _read = UnixListener::bind(playground.dir.join("read/socket")).unwrap();
    let _write = UnixListener::bind(playground.dir.join("write/socket")).unwrap();
    let connect = |dir: &str| {
        format!("python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"../{dir}/socket\")'")
    };

    // A read-only mount doesn't prevent this.
    playground.assert_blocked(&connect("read"));
    playground.assert_allowed(&connect("write"));
}

fn landlock_version() -> i64 {
    const GET_VERSION: u32 = 1;
    let (no_attributes, size) = (std::ptr::null::<libc::c_void>(), 0usize);
    // SAFETY: with this flag, the kernel only returns a number.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, no_attributes, size, GET_VERSION) }
}

#[test]
fn provides_the_usual_dev_links() {
    let playground = Playground::new(test_dir("dev-links"));
    playground.assert_allowed("echo hi | cat /dev/stdin > /dev/null");
    playground.assert_allowed("bash -c 'cat <(echo hi)'");
}

#[test]
fn works_in_a_project_under_tmp() {
    let dir = PathBuf::from(format!("/tmp/playard-test-project-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let playground = Playground::new(dir.clone());

    // Absolute paths, because the old working directory could still work
    // through relative ones.
    playground.assert_allowed("cat $PWD/file && echo new > $PWD/new");
    assert!(dir.join("project/new").exists());
    playground.assert_blocked("cat ../unlisted/file");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn refuses_to_start_in_a_hidden_directory() {
    let home = test_dir("hidden-cwd-home");
    std::fs::create_dir_all(home.join(".ssh/keys")).unwrap();

    for cwd in [".ssh", ".ssh/keys"] {
        let output = Command::new(env!("CARGO_BIN_EXE_playard"))
            .args(["--", "echo", "started"])
            .env("HOME", &home)
            .current_dir(home.join(cwd))
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stdout(&output), "");
        assert!(stderr(&output).contains("is hidden by the profile"));
    }
}

#[test]
fn refuses_to_start_if_the_profile_could_be_changed() {
    let playground = Playground::new(test_dir("unsafe-profile"));
    let setup = "cp ../profile.yaml . && cp ../profile.yaml ../write/ &&
        ln -s ../profile.yaml link-to-outside.yaml &&
        ln -s project/profile.yaml ../link-to-inside.yaml";
    assert!(playground.outside(setup).status.success());

    let start = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_playard"));
        playground.run(command.args(args).args(["--", "echo", "started"]))
    };
    for profile in [
        "profile.yaml",
        "../write/profile.yaml",
        // The agent could replace the link itself.
        "link-to-outside.yaml",
        "../link-to-inside.yaml",
    ] {
        let output = start(&["--profile", profile]);
        assert_eq!(output.status.code(), Some(1), "{profile}");
        assert_eq!(stdout(&output), "", "{profile}");
        assert!(stderr(&output).contains("could change"), "{profile}");
    }

    let output = start(&["--profile", "../profile.yaml"]);
    assert_eq!(stdout(&output), "started");

    // It's fine in the working directory, if that's read-only.
    let path = playground.dir.join("project/profile.yaml");
    let rules = std::fs::read_to_string(&path).unwrap();
    let rules = rules.replace("write: [ .,", "write: [").replace("read: [", "read: [ .,");
    std::fs::write(&path, rules).unwrap();
    assert_eq!(stdout(&start(&["--profile", "profile.yaml"])), "started");
}

#[test]
fn refuses_to_start_if_its_config_could_be_changed() {
    let home = test_dir("unsafe-home");
    std::fs::create_dir(home.join("project")).unwrap();
    let start = |cwd: &Path| {
        Command::new(env!("CARGO_BIN_EXE_playard"))
            .args(["--", "echo", "started"])
            .env("HOME", &home)
            .current_dir(cwd)
            .output()
            .unwrap()
    };

    // ~/.config/playard doesn't exist yet, but the agent could create it.
    let output = start(&home);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("could change"));

    assert_eq!(stdout(&start(&home.join("project"))), "started");
}

/// A new, empty directory for one test. Not in /tmp, which the sandbox
/// replaces.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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
