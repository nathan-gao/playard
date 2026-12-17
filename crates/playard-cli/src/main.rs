//! `playard` - runs a command in a child process. The sandboxing around
//! that child is added step by step in M1 (design.md §7.1).

mod access;
mod mounts;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use mounts::MountPlan;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::prctl;
use nix::sys::signal::Signal;
use nix::sys::stat::{SFlag, fstat};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Gid, Pid, Uid, fork, geteuid, getgid, getuid};
use playard_common::Profile;
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;

/// Run a command under a Playard rule profile.
///
/// Example:
///     playard --profile profiles/default.yaml -- echo hello
#[derive(Parser)]
#[command(name = "playard", about = "A Linux sandbox for AI coding agents")]
struct Cli {
    /// Path to a YAML rule profile (see design.md §6). Without one, the
    /// built-in default applies.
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
    refuse_root(getuid())?;
    // Different if the playard binary is setuid.
    refuse_root(geteuid())?;

    let profile = match &cli.profile {
        Some(path) => Profile::load_file(path)
            .with_context(|| format!("loading profile {}", path.display()))?,
        None => Profile::built_in()?,
    };

    let cwd = env::current_dir().context("finding the working directory")?;
    let home = env::home_dir().context("finding the home directory")?;
    let plan = MountPlan::new(&profile.static_rules.filesystem, &cwd, &home)?;

    // Otherwise the command could give itself more access for next time.
    plan.check_protected(&home.join(".config/playard"))?;
    if let Some(path) = &cli.profile {
        plan.check_protected(&cwd.join(path))?;
    }

    close_inherited_files()?;

    let code = run(&cli.command, &plan)?;
    std::process::exit(code);
}

/// The command gets the same uid inside the sandbox. Any other user loses
/// their capabilities there when the command starts, but root keeps them, and
/// could use them to take over PID 1 (design.md §6).
fn refuse_root(uid: Uid) -> Result<()> {
    ensure!(!uid.is_root(), "playard can't run as root");
    Ok(())
}

/// Closes everything playard inherited except stdin, stdout and stderr, and
/// refuses those if they're directories. The sandbox doesn't limit what's
/// already open, and an open directory leads to the rest of the host's files
/// by way of `..` (design.md §6).
fn close_inherited_files() -> Result<()> {
    for (fd, name) in [(0, "stdin"), (1, "stdout"), (2, "stderr")] {
        let mode = fstat(fd).with_context(|| format!("checking {name}"))?.st_mode;
        let kind = SFlag::from_bits_truncate(mode) & SFlag::S_IFMT;
        ensure!(kind != SFlag::S_IFDIR, "{name} can't be a directory");
    }

    // SAFETY: playard has nothing of its own open yet, so this can't close
    // something that's still in use.
    let ret = unsafe { libc::close_range(3, libc::c_uint::MAX, 0) };
    if ret == -1 {
        return Err(io::Error::last_os_error()).context("closing inherited files");
    }
    Ok(())
}

/// Runs `command` in a child process and returns the exit code playard
/// should exit with: the child's own code, or 128 + N if signal N killed it.
fn run(command: &[String], plan: &MountPlan) -> Result<i32> {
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
        run_pid1(&mut reader, &args, plan);
    }
    let pid = Pid::from_raw(pid);

    drop(reader);
    write_id_maps(pid, uid, gid)?;
    writer.write_all(&[0]).context("releasing the child")?;

    wait_for(pid)
}

/// Clones a child into a new set of namespaces, where it is PID 1.
/// Returns 0 in the child and the child's pid in the parent.
fn clone_child() -> Result<libc::pid_t> {
    let flags = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNS // mounts
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS // hostname
        | libc::SIGCHLD) as libc::c_ulong;

    // SAFETY: with no CLONE_VM and a null stack, the child gets its own
    // copy of the parent's memory and keeps using the same stack address,
    // exactly as with fork(). playard is single-threaded here, so the child
    // can't inherit a lock held by some other thread.
    //
    // The four zeros are `stack` (null: keep the current stack address, as
    // fork() does), then `parent_tid`, `child_tid` and `tls`, which are only
    // read with thread-related flags we don't pass. (aarch64 swaps the
    // order of the last two; with all zeros it doesn't matter.) They're
    // `usize` because the kernel reads whole registers, and a plain `0`
    // would only set the lower half.
    let ret = unsafe { libc::syscall(libc::SYS_clone, flags, 0usize, 0usize, 0usize, 0usize) };
    if ret == -1 {
        return Err(std::io::Error::last_os_error()).context("clone");
    }
    Ok(ret as libc::pid_t)
}

/// Runs as PID 1 of the new PID namespace: forks the command, reaps every
/// child, and exits with the command's status (design.md §7.1, §7.3).
///
/// A dedicated PID 1 is needed because PID 1 inherits every orphaned
/// process in the namespace, and the whole namespace dies when it exits.
/// The command itself was never written to take on either job.
fn run_pid1(reader: &mut io::PipeReader, args: &[CString], plan: &MountPlan) -> ! {
    // Set before waiting on the pipe: if outer dies after this, the kernel
    // kills us; if it had already died, wait_for_release notices.
    if let Err(e) = prctl::set_pdeathsig(Signal::SIGKILL) {
        exit_child(1, &format!("setting the parent-death signal: {e}"));
    }
    if let Err(e) = prctl::set_no_new_privs() {
        exit_child(1, &format!("setting no_new_privs: {e}"));
    }

    if !wait_for_release(reader) {
        // Outer died, or failed to write the uid/gid maps and reports why.
        exit_child(1, "");
    }

    if let Err(e) = mounts::set_up(plan) {
        exit_child(1, &format!("setting up mounts: {e:#}"));
    }
    if let Err(e) = bring_up_loopback() {
        exit_child(1, &format!("bringing up the loopback interface: {e}"));
    }
    // After the mounts: Landlock forbids any more of them.
    if let Err(e) = access::restrict(plan) {
        exit_child(1, &format!("setting up Landlock: {e:#}"));
    }

    // SAFETY: PID 1 is single-threaded, so the forked child can't inherit
    // a lock held by another thread.
    let agent = match unsafe { fork() } {
        Ok(ForkResult::Child) => exec_or_exit(args),
        Ok(ForkResult::Parent { child }) => child,
        Err(e) => exit_child(1, &format!("forking the command: {e}")),
    };

    loop {
        match waitpid(None, None) {
            Ok(status) if status.pid() == Some(agent) => {
                if let Some(code) = exit_code(status) {
                    exit_child(code, "");
                }
            }
            // Any other child is an orphan we've just reaped.
            Ok(_) | Err(Errno::EINTR) => continue,
            Err(e) => exit_child(1, &format!("waiting for the command: {e}")),
        }
    }
}

/// Waits for outer's go-ahead byte. Returns false if outer is gone, even if
/// it sent the byte first: it holds its end of the pipe open until it exits.
fn wait_for_release(reader: &mut io::PipeReader) -> bool {
    let mut byte = [0u8];
    if reader.read_exact(&mut byte).is_err() {
        return false;
    }

    // POLLHUP means the write end is closed. poll always reports it, so
    // there are no events to ask for.
    let mut fds = [PollFd::new(reader.as_fd(), PollFlags::empty())];
    if poll(&mut fds, PollTimeout::ZERO).is_err() {
        return false;
    }
    let hung_up = fds[0]
        .revents()
        .is_some_and(|events| events.contains(PollFlags::POLLHUP));
    !hung_up
}

/// Turns on `lo`, which starts out down in a new network namespace. The
/// kernel then gives it 127.0.0.1 and ::1 by itself.
fn bring_up_loopback() -> io::Result<()> {
    // The ioctl has to be made on a socket, but any kind will do.
    let socket = UdpSocket::bind("0.0.0.0:0")?;

    // SAFETY: ifreq is a plain C struct, for which all zeros is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_name[0] = b'l' as libc::c_char;
    request.ifr_name[1] = b'o' as libc::c_char;
    request.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;

    // SAFETY: SIOCSIFFLAGS reads an ifreq, and `request` is a valid one.
    let ret = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &request) };
    if ret == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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
    exit_child(127, &format!("exec'ing {}: {err}", args[0].to_string_lossy()))
}

/// Ends a forked process, printing `message` first if it isn't empty.
fn exit_child(code: i32, message: &str) -> ! {
    if !message.is_empty() {
        eprintln!("playard: {message}");
    }
    // SAFETY: _exit just ends the process. It's used instead of
    // std::process::exit so a forked process doesn't run exit-time cleanup
    // (atexit handlers, stdio flushing) that belongs to the original one.
    unsafe { libc::_exit(code) }
}

fn wait_for(pid: Pid) -> Result<i32> {
    loop {
        match waitpid(pid, None) {
            Ok(status) => {
                if let Some(code) = exit_code(status) {
                    return Ok(code);
                }
            }
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e).context("waiting for the command"),
        }
    }
}

/// The shell-style exit code for a finished process: its own code, or
/// 128 + N if signal N killed it. None if it hasn't actually finished.
fn exit_code(status: WaitStatus) -> Option<i32> {
    match status {
        WaitStatus::Exited(_, code) => Some(code),
        WaitStatus::Signaled(_, signal, _) => Some(128 + signal as i32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_root() {
        assert!(refuse_root(Uid::from_raw(0)).is_err());
        assert!(refuse_root(Uid::from_raw(1000)).is_ok());
    }

    #[test]
    fn released_while_outer_is_alive() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&[0]).unwrap();
        assert!(wait_for_release(&mut reader));
    }

    #[test]
    fn not_released_if_outer_dies_without_sending_the_byte() {
        let (mut reader, writer) = io::pipe().unwrap();
        drop(writer);
        assert!(!wait_for_release(&mut reader));
    }

    #[test]
    fn not_released_if_outer_dies_after_sending_the_byte() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&[0]).unwrap();
        drop(writer);
        assert!(!wait_for_release(&mut reader));
    }
}
