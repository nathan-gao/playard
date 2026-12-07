//! The sandbox's view of the filesystem (design.md §7.1 step 5).

use anyhow::{Context, Result, ensure};
use nix::mount::{MsFlags, mount};
use playard_common::FilesystemRules;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{env, fs, io};

const NONE: Option<&str> = None;

#[derive(Debug, PartialEq)]
pub enum Access {
    Read,
    Write,
}

/// What to mount, worked out from the profile before anything is mounted.
/// All paths are absolute, with symlinks resolved.
#[derive(Debug)]
pub struct MountPlan {
    /// The paths to expose. The map keeps them sorted, so a directory always
    /// comes before anything inside it.
    #[allow(dead_code)] // Until the next step mounts them.
    binds: BTreeMap<PathBuf, Access>,
    /// The directories to replace with empty ones. The set keeps them sorted
    /// and without duplicates.
    hidden: BTreeSet<PathBuf>,
    cwd: PathBuf,
}

impl MountPlan {
    pub fn new(rules: &FilesystemRules, cwd: &Path, home: &Path) -> Result<MountPlan> {
        let hidden = BTreeSet::from_iter(resolve_all(&rules.hide, cwd, home)?);
        for path in &hidden {
            ensure!(
                path != "/" && path != "/tmp" && !path.starts_with("/proc"),
                "the profile can't hide {}",
                path.display()
            );
        }
        check_cwd(cwd, &hidden)?;

        // Inserting a path again replaces its access, so `write` wins over
        // `read` if a path is in both.
        let mut binds = BTreeMap::new();
        for path in resolve_all(&rules.read, cwd, home)? {
            binds.insert(path, Access::Read);
        }
        for path in resolve_all(&rules.write, cwd, home)? {
            binds.insert(path, Access::Write);
        }
        for path in resolve_all(&rules.devices, cwd, home)? {
            binds.insert(path, Access::Write);
        }
        binds.insert(cwd.to_path_buf(), Access::Write);

        // The sandbox gets its own /proc and /tmp, never the host's.
        binds.remove(Path::new("/proc"));
        binds.remove(Path::new("/tmp"));
        for path in binds.keys() {
            ensure!(
                path != "/" && !path.starts_with("/proc"),
                "the profile can't expose {}",
                path.display()
            );
        }

        let cwd = cwd.to_path_buf();
        Ok(MountPlan { binds, hidden, cwd })
    }
}

/// Refuses a working directory that the sandbox can't provide safely.
fn check_cwd(cwd: &Path, hidden: &BTreeSet<PathBuf>) -> Result<()> {
    let refused = cwd == "/" || cwd == "/tmp" || cwd.starts_with("/proc");
    ensure!(!refused, "can't use {} as the working directory", cwd.display());

    for path in hidden {
        ensure!(
            !cwd.starts_with(path),
            "the working directory {} is hidden by the profile",
            cwd.display()
        );
    }
    Ok(())
}

/// Resolves a list of paths from a profile, leaving out any that don't exist.
fn resolve_all(paths: &[String], cwd: &Path, home: &Path) -> Result<Vec<PathBuf>> {
    let mut resolved = Vec::new();
    for path in paths {
        match resolve(path, cwd, home)? {
            Some(path) => resolved.push(path),
            None => eprintln!("playard: skipping {path}, which doesn't exist"),
        }
    }
    Ok(resolved)
}

/// Turns a path from a profile into an absolute one, with `~` expanded and
/// symlinks resolved. None if it doesn't exist.
fn resolve(path: &str, cwd: &Path, home: &Path) -> Result<Option<PathBuf>> {
    let full = match Path::new(path).strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => cwd.join(path), // just `path`, if it's absolute
    };
    match fs::canonicalize(&full) {
        Ok(path) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("resolving {}", full.display())),
    }
}

/// Mounts everything. Runs in PID 1, before the command starts.
pub fn set_up(plan: &MountPlan) -> Result<()> {
    // Cut the link to the host's mounts, so changes to either side's mounts
    // don't show up on the other.
    let private = MsFlags::MS_PRIVATE | MsFlags::MS_REC;
    mount(NONE, "/", NONE, private, NONE).context("making mounts private")?;

    // The /proc we start with still shows the host's processes.
    let proc_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("proc"), "/proc", Some("proc"), proc_flags, NONE).context("mounting /proc")?;

    mount_empty(Path::new("/tmp"))?;
    for path in &plan.hidden {
        // It can be gone already, if it's inside another hidden path.
        let exists = path.try_exists();
        if exists.with_context(|| format!("checking {}", path.display()))? {
            mount_empty(path)?;
        }
    }

    // Our working directory is still the one from before the mounts, even if
    // it's now hidden. Entering it again by path fails in that case.
    env::set_current_dir(&plan.cwd)
        .with_context(|| format!("entering the working directory {}", plan.cwd.display()))
}

/// Mounts a tmpfs, an empty directory kept in memory, over `path`.
fn mount_empty(path: &Path) -> Result<()> {
    mount(Some("tmpfs"), path, Some("tmpfs"), MsFlags::empty(), NONE)
        .with_context(|| format!("mounting an empty {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| path.to_string()).collect()
    }

    /// The plan for a working directory of /usr/share.
    fn plan(rules: &FilesystemRules) -> Result<MountPlan> {
        MountPlan::new(rules, Path::new("/usr/share"), Path::new("/usr"))
    }

    fn binds(rules: &FilesystemRules) -> Vec<(PathBuf, Access)> {
        plan(rules).unwrap().binds.into_iter().collect()
    }

    #[test]
    fn exposes_directories_before_their_contents() {
        let rules = FilesystemRules {
            read: paths(&["/usr/bin", "/etc"]),
            write: paths(&["/usr"]),
            devices: paths(&["/dev/null"]),
            ..Default::default()
        };
        let expected = [
            ("/dev/null".into(), Access::Write),
            ("/etc".into(), Access::Read),
            ("/usr".into(), Access::Write),
            ("/usr/bin".into(), Access::Read),
            ("/usr/share".into(), Access::Write),
        ];
        assert_eq!(binds(&rules), expected);
    }

    #[test]
    fn the_working_directory_is_always_writable() {
        let rules = FilesystemRules {
            read: paths(&["."]),
            ..Default::default()
        };
        assert_eq!(binds(&rules), [("/usr/share".into(), Access::Write)]);
    }

    #[test]
    fn write_wins_over_read_for_the_same_path() {
        let rules = FilesystemRules {
            read: paths(&["/etc"]),
            write: paths(&["/etc"]),
            ..Default::default()
        };
        assert_eq!(plan(&rules).unwrap().binds[Path::new("/etc")], Access::Write);
    }

    #[test]
    fn never_exposes_the_hosts_proc_or_tmp() {
        let rules = FilesystemRules {
            read: paths(&["/proc"]),
            write: paths(&["/tmp"]),
            ..Default::default()
        };
        assert_eq!(binds(&rules), [("/usr/share".into(), Access::Write)]);
    }

    #[test]
    fn refuses_to_expose_the_whole_root_or_part_of_proc() {
        for path in ["/", "/usr/..", "/proc/sys"] {
            let rules = FilesystemRules {
                read: paths(&[path]),
                ..Default::default()
            };
            assert!(plan(&rules).is_err(), "{path}");
        }
    }

    #[test]
    fn refuses_to_hide_the_root_tmp_or_proc() {
        for path in ["/", "/tmp", "/proc", "/proc/sys"] {
            let rules = FilesystemRules {
                hide: paths(&[path]),
                ..Default::default()
            };
            let error = plan(&rules).unwrap_err().to_string();
            assert_eq!(error, format!("the profile can't hide {path}"));
        }
    }

    #[test]
    fn hides_each_directory_only_once() {
        let rules = FilesystemRules {
            hide: paths(&["/usr/bin", "/etc", "/usr/share/../bin"]),
            ..Default::default()
        };
        let expected = BTreeSet::from(["/etc".into(), "/usr/bin".into()]);
        assert_eq!(plan(&rules).unwrap().hidden, expected);
    }

    #[test]
    fn refuses_unsafe_working_directories() {
        let hidden = BTreeSet::from([PathBuf::from("/home/me/.ssh")]);
        let check = |cwd: &str| check_cwd(Path::new(cwd), &hidden);

        for cwd in ["/", "/tmp", "/proc", "/proc/sys"] {
            assert!(check(cwd).is_err(), "{cwd}");
        }
        for cwd in ["/home/me/.ssh", "/home/me/.ssh/keys"] {
            assert!(check(cwd).is_err(), "{cwd}");
        }
        for cwd in ["/home/me", "/home/me/.ssh2", "/tmp/project"] {
            assert!(check(cwd).is_ok(), "{cwd}");
        }
    }

    #[test]
    fn resolves_paths() {
        let resolve = |path| {
            resolve(path, Path::new("/usr/share"), Path::new("/usr")).unwrap()
        };
        assert_eq!(resolve("/etc"), Some("/etc".into()));
        assert_eq!(resolve("."), Some("/usr/share".into()));
        assert_eq!(resolve("~"), Some("/usr".into()));
        assert_eq!(resolve("~/bin"), Some("/usr/bin".into()));
        // Only a leading `~` by itself is special.
        assert_eq!(resolve("/usr/~"), None);
        assert_eq!(resolve("~bin"), None);
        // A symlink.
        assert_eq!(resolve("/proc/self/cwd"), env::current_dir().ok());
    }
}
