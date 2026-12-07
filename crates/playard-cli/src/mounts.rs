//! The sandbox's view of the filesystem (design.md §7.1 step 5).

use anyhow::{Context, Result};
use nix::mount::{MsFlags, mount};
use playard_common::FilesystemRules;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

const NONE: Option<&str> = None;

/// Mounts everything. Runs in PID 1, before the command starts.
pub fn set_up(hidden: &[PathBuf]) -> Result<()> {
    let cwd = env::current_dir().context("finding the working directory")?;

    // Cut the link to the host's mounts, so changes to either side's mounts
    // don't show up on the other.
    let private = MsFlags::MS_PRIVATE | MsFlags::MS_REC;
    mount(NONE, "/", NONE, private, NONE).context("making mounts private")?;

    // The /proc we start with still shows the host's processes.
    let proc_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("proc"), "/proc", Some("proc"), proc_flags, NONE).context("mounting /proc")?;

    for path in hidden {
        // A new tmpfs is an empty directory kept in memory.
        mount(Some("tmpfs"), path, Some("tmpfs"), MsFlags::empty(), NONE)
            .with_context(|| format!("hiding {}", path.display()))?;
    }

    // Our working directory is still the one from before the mounts, even if
    // it's now hidden. Entering it again by path fails in that case.
    env::set_current_dir(&cwd)
        .with_context(|| format!("entering the working directory {}", cwd.display()))
}

/// The directories to replace with empty ones: the profile's `hide` list,
/// plus /tmp (design.md §5.7).
pub fn hidden_paths(rules: &FilesystemRules) -> Result<Vec<PathBuf>> {
    let home = env::home_dir().context("finding the home directory")?;

    let mut paths = vec![PathBuf::from("/tmp")];
    for path in &rules.hide {
        match resolve(path, &home)? {
            Some(path) => paths.push(path),
            None => eprintln!("playard: skipping {path}, which doesn't exist"),
        }
    }

    // Hiding a directory hides everything below it, so drop paths inside
    // another one. Sorting puts a directory right before its contents.
    paths.sort();
    paths.dedup_by(|path, previous| path.starts_with(previous));
    Ok(paths)
}

/// Turns a path from a profile into an absolute one, with `~` expanded and
/// symlinks resolved. None if it doesn't exist.
fn resolve(path: &str, home: &Path) -> Result<Option<PathBuf>> {
    let full = match Path::new(path).strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => PathBuf::from(path),
    };
    match fs::canonicalize(&full) {
        Ok(path) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("resolving {}", full.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hiding(paths: &[&str]) -> Vec<PathBuf> {
        let rules = FilesystemRules {
            hide: paths.iter().map(|path| path.to_string()).collect(),
            ..Default::default()
        };
        hidden_paths(&rules).unwrap()
    }

    #[test]
    fn always_hides_tmp() {
        assert_eq!(hiding(&[]), [Path::new("/tmp")]);
    }

    #[test]
    fn drops_paths_inside_another_hidden_path() {
        let expected = [Path::new("/tmp"), Path::new("/usr")];
        assert_eq!(hiding(&["/usr/bin", "/usr", "/usr/lib", "/usr"]), expected);
    }

    #[test]
    fn expands_a_leading_tilde() {
        let resolve = |path| resolve(path, Path::new("/usr")).unwrap();
        assert_eq!(resolve("~"), Some(PathBuf::from("/usr")));
        assert_eq!(resolve("~/bin"), Some(PathBuf::from("/usr/bin")));
        // Not a home directory: only `~` by itself is special.
        assert_eq!(resolve("/usr/~"), None);
        assert_eq!(resolve("~bin"), None);
    }

    #[test]
    fn resolves_symlinks() {
        let resolved = resolve("/proc/self/cwd", Path::new("/")).unwrap();
        assert_eq!(resolved, Some(env::current_dir().unwrap()));
    }
}
