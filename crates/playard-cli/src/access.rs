//! A second check on file access, independent of the mounts, using Landlock
//! (design.md §5.1).

use crate::mounts::{Access, MountPlan};
use anyhow::{Context, Result};
use landlock::{
    ABI, Access as _, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};
use std::io::{self, IsTerminal};
use std::os::fd::AsFd;

/// The newest Landlock version we use. An older kernel enforces what it can.
const VERSION: ABI = ABI::V9;

/// The operations that each kind of access allows.
fn operations(access: &Access) -> BitFlags<AccessFs> {
    match access {
        Access::Read => AccessFs::from_read(VERSION),
        Access::Write => {
            let no_devices = AccessFs::MakeChar | AccessFs::MakeBlock | AccessFs::IoctlDev;
            AccessFs::from_all(VERSION) & !no_devices
        }
        Access::Device => {
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev
        }
    }
}

/// Limits this thread, and every process it starts, to what the plan allows.
/// This can't be undone.
pub fn restrict(plan: &MountPlan) -> Result<()> {
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(VERSION))?
        .create()?;

    for (path, access) in plan.accessible() {
        // It can be missing if it's inside a hidden directory.
        let exists = path.try_exists();
        if !exists.with_context(|| format!("checking {}", path.display()))? {
            continue;
        }
        ruleset = ruleset
            .add_rule(PathBeneath::new(PathFd::new(path)?, operations(access)))
            .with_context(|| format!("allowing {}", path.display()))?;
    }

    // The command already has the terminal, but may open it again by way of
    // /dev/stdout and the like.
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    for fd in [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()] {
        if fd.is_terminal() {
            let rule = PathBeneath::new(fd, operations(&Access::Device));
            ruleset = ruleset.add_rule(rule).context("allowing the terminal")?;
        }
    }

    let status = ruleset.restrict_self()?;
    if status.ruleset == RulesetStatus::NotEnforced {
        eprintln!("playard: this kernel doesn't support Landlock, continuing without it");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use playard_common::FilesystemRules;
    use std::fs::{self, File, OpenOptions};
    use std::path::Path;
    use std::process::Command;
    use std::thread;

    /// Runs `check` under Landlock but without the mounts, in a directory
    /// with subdirectories that the rules allow reading, writing, or neither.
    fn with_landlock(name: &str, check: fn(&Path)) {
        let dir = format!("playard-landlock-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(dir);
        for sub in ["read", "write", "unlisted"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
            fs::write(dir.join(sub).join("file"), "data").unwrap();
        }
        let dir = fs::canonicalize(dir).unwrap();

        let list = |paths: &[&str]| paths.iter().map(|path| path.to_string()).collect();
        let rules = FilesystemRules {
            read: list(&["~/read", "/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"]),
            write: list(&["~/write"]),
            devices: list(&["/dev/null"]),
            hide: vec![],
        };
        // With `dir` as the home directory, `~` refers to it.
        let plan = MountPlan::new(&rules, &dir.join("write"), &dir).unwrap();

        // Landlock only affects the thread that asks for it.
        let in_thread = dir.clone();
        let result = thread::spawn(move || {
            restrict(&plan).unwrap();
            check(&in_thread);
        })
        .join();
        fs::remove_dir_all(&dir).unwrap();
        result.unwrap();
    }

    fn assert_denied<T>(result: io::Result<T>) {
        assert_eq!(result.err().map(|e| e.kind()), Some(io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn read_paths_can_be_read_but_not_changed() {
        with_landlock("read", |dir| {
            let dir = dir.join("read");
            assert_eq!(fs::read_to_string(dir.join("file")).unwrap(), "data");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

            assert_denied(fs::write(dir.join("file"), "changed"));
            assert_denied(fs::write(dir.join("new"), ""));
            assert_denied(fs::create_dir(dir.join("new")));
            assert_denied(fs::remove_file(dir.join("file")));
        });
    }

    #[test]
    fn write_paths_can_be_changed() {
        with_landlock("write", |dir| {
            let dir = dir.join("write");
            fs::write(dir.join("file"), "changed").unwrap();
            fs::create_dir(dir.join("new")).unwrap();
            fs::rename(dir.join("file"), dir.join("new/file")).unwrap();
            assert_eq!(fs::read_to_string(dir.join("new/file")).unwrap(), "changed");
            fs::remove_dir_all(dir.join("new")).unwrap();
        });
    }

    #[test]
    fn unlisted_paths_cannot_be_used() {
        with_landlock("unlisted", |dir| {
            let dir = dir.join("unlisted");
            assert_denied(fs::read(dir.join("file")));
            assert_denied(fs::read_dir(&dir));
            assert_denied(fs::write(dir.join("new"), ""));
        });
    }

    #[test]
    fn only_listed_devices_can_be_used() {
        with_landlock("devices", |_| {
            OpenOptions::new().read(true).write(true).open("/dev/null").unwrap();
            assert_denied(File::open("/dev/zero"));
        });
    }

    #[test]
    fn programs_it_starts_are_limited_too() {
        with_landlock("child", |dir| {
            let cat = |path: &str| {
                let status = Command::new("cat").arg(dir.join(path)).output().unwrap().status;
                status.success()
            };
            assert!(cat("read/file"));
            assert!(!cat("unlisted/file"));
        });
    }
}
