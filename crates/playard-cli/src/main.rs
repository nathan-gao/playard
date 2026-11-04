//! `playard` - runs a command in a child process. The sandboxing around
//! that child is added step by step in M1 (design.md §7.1).

use anyhow::{Context, Result};
use clap::Parser;
use nix::errno::Errno;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use playard_common::Profile;
use std::ffi::CString;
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

    let pid = clone_child()?;
    if pid == 0 {
        exec_or_exit(&args);
    }
    wait_for(Pid::from_raw(pid))
}

/// Like `fork()`, but through `clone` so later steps can add namespace
/// flags, which `fork()` can't take. Returns 0 in the child and the
/// child's pid in the parent.
fn clone_child() -> Result<libc::pid_t> {
    let flags = libc::SIGCHLD as libc::c_ulong;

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
