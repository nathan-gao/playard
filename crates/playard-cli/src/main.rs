//! `playard` - runs a command in a child process. The sandboxing around
//! that child is added step by step in M1 (design.md §7.1).

use anyhow::{Context, Result};
use clap::Parser;
use nix::errno::Errno;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{Gid, Pid, Uid, getgid, getuid};
use playard_common::Profile;
use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

/// Run a command, optionally checked against a Playard rule profile.
///
/// Example:
///     playard --profile profiles/default.yaml -- echo hello
#[derive(Parser)]
#[command(name = "playard", about = "A Linux sandbox for AI coding agents")]
struct Cli {
    /// Path to a YAML rule profile (see design.md §6).
    #[arg(short, long)]
    profile: Option<PathBuf>,

    /// The command to run, and its arguments. Everything after `--`.
    // `last = true` hands everything after `--` to this field untouched,
    // so `-- ls -la` doesn't treat `-la` as one of playard's own flags.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Some(profile_path) = &cli.profile {
        let profile = Profile::load_file(profile_path)
            .with_context(|| format!("loading profile {}", profile_path.display()))?;
        println!("playard: loaded profile from {}", profile_path.display());
        println!("{profile:#?}");
        println!("playard: profile is not enforced yet.\n");
    }

    let code = run(&cli.command)?;
    std::process::exit(code);
}

/// Runs `command` in a child process and returns the exit code playard
/// should exit with: the child's own code, or 128 + N if signal N killed it.
fn run(command: &[String]) -> Result<i32> {
    // Built before cloning, so the child has nothing left to do but exec.
    let args: Vec<CString> = command
        .iter()
        .map(|s| CString::new(s.as_str()).context("argument contains a NUL byte"))
        .collect::<Result<_>>()?;

    // The child waits on this pipe until the parent has set up its
    // uid/gid maps (design.md §7.1, steps 1-3). std creates both ends
    // close-on-exec, so neither leaks into the command.
    let (mut reader, mut writer) = io::pipe().context("creating the handshake pipe")?;
    let (uid, gid) = (getuid(), getgid());

    let pid = clone_child()?;
    if pid == 0 {
        drop(writer);
        wait_for_release(&mut reader);
        exec_or_exit(&args);
    }
    let pid = Pid::from_raw(pid);

    drop(reader);
    write_id_maps(pid, uid, gid)?;
    writer.write_all(&[0]).context("releasing the child")?;

    wait_for(pid)
}

/// Clones a child into a new user namespace. Returns 0 in the child and
/// the child's pid in the parent.
fn clone_child() -> Result<libc::pid_t> {
    let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong;

    // SAFETY: with no CLONE_VM and a null stack, the child gets its own
    // copy of the parent's memory and keeps using the same stack address,
    // exactly as with fork(). playard is single-threaded here, so the child
    // can't inherit a lock held by some other thread.
    //
    // The four zeros are `stack` (null: keep the current stack address, as
    // fork() does), then `parent_tid`, `child_tid` and `tls`, which are only
    // read with thread-related flags we don't pass. (aarch64 swaps the
    // order of the last two; with all zeros it doesn't matter.)
    let ret = unsafe { libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0) };
    if ret == -1 {
        return Err(std::io::Error::last_os_error()).context("clone");
    }
    Ok(ret as libc::pid_t)
}

/// Runs in the child: blocks until the parent writes one byte. EOF instead
/// means the parent gave up (or died) before finishing, so stop here.
fn wait_for_release(reader: &mut io::PipeReader) {
    let mut byte = [0u8];
    if reader.read_exact(&mut byte).is_err() {
        // SAFETY: see exec_or_exit.
        unsafe { libc::_exit(1) }
    }
}

/// Runs in the parent: maps the child's uid and gid inside its new user
/// namespace to the same values outside (not to 0 - design.md §7.1 step 3).
/// Also refuses the setgroups() syscall inside the namespace, which the kernel
/// requires before an unprivileged process can write `gid_map`.
fn write_id_maps(pid: Pid, uid: Uid, gid: Gid) -> Result<()> {
    let write = |file: &str, contents: String| {
        let path = format!("/proc/{pid}/{file}");
        fs::write(&path, contents).with_context(|| format!("writing {path}"))
    };
    write("setgroups", "deny".to_string())?;
    write("uid_map", format!("{uid} {uid} 1"))?;
    write("gid_map", format!("{gid} {gid} 1"))
}

/// Runs in the child: replaces it with the command, or exits 127 (the
/// shell convention for "command not found") if that fails.
fn exec_or_exit(args: &[CString]) -> ! {
    // execvp only ever returns on failure.
    let Err(err) = nix::unistd::execvp(&args[0], args);
    eprintln!("playard: exec'ing {}: {err}", args[0].to_string_lossy());

    // SAFETY: _exit just ends the process. It's used instead of
    // std::process::exit so the child doesn't run exit-time cleanup
    // (atexit handlers, stdio flushing) that belongs to the parent.
    unsafe { libc::_exit(127) }
}

fn wait_for(pid: Pid) -> Result<i32> {
    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
            Ok(_) | Err(Errno::EINTR) => continue,
            Err(e) => return Err(e).context("waiting for the command"),
        }
    }
}
