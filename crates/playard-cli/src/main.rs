//! `playard` - M0.
//!
//! This milestone proves two things end to end: that we can parse the CLI
//! UX from design.md §1 (`playard -- <cmd> [args...]`), and that we can
//! load a YAML rule profile into the types in `playard-common`. It does
//! *not* sandbox anything yet - no namespaces, no Landlock, no seccomp.
//! Those start in M1. Right now `playard` just runs whatever command you
//! give it, after (optionally) printing the profile it would eventually
//! enforce.

use anyhow::{Context, Result};
use clap::Parser;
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
    //
    // `last = true` tells clap "don't try to interpret any of this as
    // playard's own flags - it all belongs to this field." That's what
    // lets `playard --profile p.yaml -- ls -la` hand `ls -la` through
    // untouched, including the `-la` that would otherwise look like a
    // flag meant for playard itself.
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
        println!("playard: M0 doesn't enforce this yet - just running the command.\n");
    }

    exec_command(&cli.command)
}

/// Replace the current process with the target command - the same thing a
/// shell does for the last command in a pipeline. After this succeeds,
/// `playard` is gone; the command *is* the process (same pid, same
/// stdin/stdout/stderr, same exit code the user would have gotten running
/// it directly). That's deliberate: design.md §1 wants sandboxing to be
/// invisible when nothing is denied, and that starts with not leaving an
/// extra wrapper process sitting around.
fn exec_command(command: &[String]) -> Result<()> {
    // execvp (and most other exec* functions) want C-style strings: a
    // sequence of bytes ending in a single zero byte. `CString::new` does
    // that conversion and fails if the input already contains a zero byte
    // somewhere in the middle (which would be ambiguous).
    let program = CString::new(command[0].as_str()).context("command name contains a NUL byte")?;
    let args: Vec<CString> = command
        .iter()
        .map(|s| CString::new(s.as_str()).context("argument contains a NUL byte"))
        .collect::<Result<_>>()?;

    // `execvp` searches $PATH for `program`, same as typing it at a shell
    // prompt. On success it never returns - this line of code simply
    // stops existing, replaced by the new program. It only returns at all
    // if something went wrong (command not found, not executable, ...),
    // which `?` propagates as our error.
    nix::unistd::execvp(&program, &args).with_context(|| format!("exec'ing {}", command[0]))?;

    unreachable!("execvp only returns if it failed, and that's handled above")
}
