//! The sandbox's view of the filesystem (design.md §7.1 step 5).

use anyhow::{Context, Result, ensure};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::pivot_root;
use playard_common::FilesystemRules;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};
use std::{env, fs, io};

const NONE: Option<&str> = None;

/// Where the host's root is kept while we mount things from it.
const HOST: &str = "/.host";

/// Symlinks programs expect to find in /dev.
const DEV_LINKS: [(&str, &str); 4] = [
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
];

#[derive(Debug, PartialEq)]
pub enum Access {
    Read,
    Write,
    /// Read, write and send commands to the device, but not replace it.
    Device,
}

/// What to mount, worked out from the profile before anything is mounted.
/// All paths are absolute, with symlinks resolved.
#[derive(Debug)]
pub struct MountPlan {
    /// The paths to expose. The map keeps them sorted, so a directory always
    /// comes before anything inside it.
    binds: BTreeMap<PathBuf, Access>,
    /// The same for /proc and /tmp, if the profile lists them. These don't
    /// come from the host.
    own: BTreeMap<PathBuf, Access>,
    /// The symlinks to create, and what each one points to.
    links: BTreeMap<PathBuf, PathBuf>,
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
            binds.insert(path, Access::Device);
        }

        // The sandbox gets its own /proc and /tmp, never the host's.
        let mut own = BTreeMap::new();
        for path in ["/proc", "/tmp"] {
            own.extend(binds.remove_entry(Path::new(path)));
        }
        for path in binds.keys() {
            ensure!(
                path != "/" && !path.starts_with("/proc"),
                "the profile can't expose {}",
                path.display()
            );
        }
        ensure!(
            binds.keys().any(|path| cwd.starts_with(path)),
            "the profile doesn't expose the working directory {}",
            cwd.display()
        );

        let mut links = BTreeMap::new();
        for path in [&rules.read, &rules.write, &rules.devices].into_iter().flatten() {
            // A path that leads nowhere is skipped, and so are its links.
            if resolve(path, cwd, home)?.is_some() {
                find_links(&expand(path, cwd, home), &mut links)?;
            }
        }
        // The sandbox provides these two itself.
        links.retain(|link, _| link != "/tmp" && !link.starts_with("/proc"));
        for (link, target) in DEV_LINKS {
            links.insert(link.into(), target.into());
        }

        let cwd = cwd.to_path_buf();
        Ok(MountPlan { binds, own, links, hidden, cwd })
    }

    /// Every path the sandbox may use, and how.
    pub fn accessible(&self) -> impl Iterator<Item = (&PathBuf, &Access)> {
        self.binds.iter().chain(&self.own)
    }

    /// Fails if the sandbox could change what's at `path` on the host, which
    /// doesn't have to exist (design.md §5.6).
    pub fn check_protected(&self, path: &Path) -> Result<()> {
        // Replacing a symlink on the way there would be enough, so those
        // need protecting too.
        let mut links = BTreeMap::new();
        let real = find_links(path, &mut links)?;

        for protected in links.keys().chain([&real]) {
            for (writable, access) in &self.binds {
                let overlaps = protected.starts_with(writable) || writable.starts_with(protected);
                ensure!(
                    *access == Access::Read || !overlaps,
                    "the command could change {}, because {} is writable",
                    path.display(),
                    writable.display()
                );
            }
        }
        Ok(())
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
    let full = expand(path, cwd, home);
    match fs::canonicalize(&full) {
        Ok(path) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("resolving {}", full.display())),
    }
}

fn expand(path: &str, cwd: &Path, home: &Path) -> PathBuf {
    match Path::new(path).strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => cwd.join(path), // just `path`, if it's absolute
    }
}

/// Follows `path`, adding every symlink on the way to `links`. Returns where
/// it leads.
fn find_links(path: &Path, links: &mut BTreeMap<PathBuf, PathBuf>) -> Result<PathBuf> {
    fn follow(path: &Path, links: &mut BTreeMap<PathBuf, PathBuf>) -> Result<PathBuf> {
        let mut real = PathBuf::from("/");
        for component in path.components() {
            match component {
                Component::Normal(name) => real.push(name),
                Component::ParentDir => {
                    real.pop();
                }
                _ => {}
            }
            if real.is_symlink() {
                let target = fs::read_link(&real)
                    .with_context(|| format!("reading the symlink {}", real.display()))?;
                links.insert(real.clone(), target.clone());
                real.pop();
                real = follow(&real.join(target), links)?;
            }
        }
        Ok(real)
    }

    // Fails on a symlink loop, which we'd otherwise follow forever.
    if let Err(e) = fs::canonicalize(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e).with_context(|| format!("resolving {}", path.display()));
    }
    follow(path, links)
}

/// Mounts everything. Runs in PID 1, before the command starts.
pub fn set_up(plan: &MountPlan) -> Result<()> {
    // Cut the link to the host's mounts, so changes to either side's mounts
    // don't show up on the other.
    let private = MsFlags::MS_PRIVATE | MsFlags::MS_REC;
    mount(NONE, "/", NONE, private, NONE).context("making mounts private")?;

    enter_new_root().context("switching to the new root")?;

    // The host's /proc shows the host's processes.
    fs::create_dir("/proc").context("creating /proc")?;
    let proc_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("proc"), "/proc", Some("proc"), proc_flags, NONE).context("mounting /proc")?;

    fs::create_dir("/tmp").context("creating /tmp")?;
    mount_empty(Path::new("/tmp"), MsFlags::empty())?;

    // Before the first bind mount, so this can't create anything on the host.
    for (link, target) in &plan.links {
        create_link(link, target).with_context(|| format!("creating {}", link.display()))?;
    }
    for path in plan.binds.keys() {
        create_mount_point(path).with_context(|| format!("creating {}", path.display()))?;
    }

    for (path, access) in &plan.binds {
        let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
        mount(Some(&on_host(path)), path, NONE, flags, NONE)
            .with_context(|| format!("exposing {}", path.display()))?;
        if *access == Access::Read {
            make_read_only(path, libc::AT_RECURSIVE)?;
        }
    }
    for path in &plan.hidden {
        // Usually it doesn't: it wasn't exposed in the first place.
        let exists = path.try_exists();
        if exists.with_context(|| format!("checking {}", path.display()))? {
            mount_empty(path, MsFlags::MS_RDONLY)?;
        }
    }

    umount2(HOST, MntFlags::MNT_DETACH).context("detaching the host's root")?;
    fs::remove_dir(HOST).context("removing the host root's mount point")?;

    // Not recursive, so this leaves everything mounted inside it alone.
    make_read_only(Path::new("/"), 0)?;

    env::set_current_dir(&plan.cwd)
        .with_context(|| format!("entering the working directory {}", plan.cwd.display()))
}

/// Makes an empty directory the root, with the host's root moved to `HOST`.
fn enter_new_root() -> Result<()> {
    // The new root has to be mounted somewhere first. It leaves /tmp again
    // when it becomes the root.
    mount_empty(Path::new("/tmp"), MsFlags::empty())?;
    let host = format!("/tmp{HOST}");
    fs::create_dir(&host)?;
    pivot_root("/tmp", host.as_str())?;
    env::set_current_dir("/")?;
    Ok(())
}

/// Where the host's `path` is, while the host's root is still around.
fn on_host(path: &Path) -> PathBuf {
    let mut full = OsString::from(HOST);
    full.push(path); // `path` is absolute, so this can't use Path::join
    full.into()
}

fn create_link(link: &Path, target: &Path) -> io::Result<()> {
    create_parent(link)?;
    symlink(target, link)
}

/// Creates what a bind mount of `path` needs to exist: a directory for a
/// directory, and a file for anything else.
fn create_mount_point(path: &Path) -> io::Result<()> {
    if on_host(path).is_dir() {
        return fs::create_dir_all(path);
    }
    create_parent(path)?;
    fs::File::create(path)?;
    Ok(())
}

fn create_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) => fs::create_dir_all(parent),
        None => Ok(()),
    }
}

/// Mounts a tmpfs, an empty directory kept in memory, over `path`.
fn mount_empty(path: &Path, flags: MsFlags) -> Result<()> {
    mount(Some("tmpfs"), path, Some("tmpfs"), flags, NONE)
        .with_context(|| format!("mounting an empty {}", path.display()))
}

/// Makes the mount at `path` read-only. With AT_RECURSIVE in `flags`, that
/// includes every mount inside it.
fn make_read_only(path: &Path, flags: libc::c_int) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };

    // SAFETY: `c_path` is a valid C string, and `attr` is a valid mount_attr
    // of the size given. The kernel only reads them.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            flags,
            &attr,
            size_of_val(&attr),
        )
    };
    if ret == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("making {} read-only", path.display()));
    }
    Ok(())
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
            ("/dev/null".into(), Access::Device),
            ("/etc".into(), Access::Read),
            ("/usr".into(), Access::Write),
            ("/usr/bin".into(), Access::Read),
        ];
        assert_eq!(binds(&rules), expected);
    }

    #[test]
    fn records_the_symlinks_on_the_way_to_a_path() {
        let dir = env::temp_dir().join(format!("playard-links-{}", std::process::id()));
        fs::create_dir_all(dir.join("real")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        // A chain of relative links, one broken link, and one that works but
        // is followed by something missing.
        for (link, target) in [("a", "b"), ("b", "real"), ("broken", "gone"), ("c", "real")] {
            symlink(target, dir.join(link)).unwrap();
        }
        let path = |name: &str| dir.join(name).display().to_string();
        let rules = FilesystemRules {
            read: vec![path("a"), path("broken"), path("c/missing")],
            write: paths(&["."]),
            ..Default::default()
        };

        let mut links = plan(&rules).unwrap().links;
        fs::remove_dir_all(&dir).unwrap();

        links.retain(|link, _| link.starts_with(&dir));
        let expected = BTreeMap::from([
            (dir.join("a"), PathBuf::from("b")),
            (dir.join("b"), PathBuf::from("real")),
        ]);
        assert_eq!(links, expected);
    }

    #[test]
    fn rejects_a_symlink_loop() {
        let dir = env::temp_dir().join(format!("playard-loop-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        symlink("b", dir.join("a")).unwrap();
        symlink("a", dir.join("b")).unwrap();

        let result = find_links(&dir.join("a"), &mut BTreeMap::new());
        fs::remove_dir_all(&dir).unwrap();

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("Too many levels of symbolic links"));
    }

    #[test]
    fn the_profile_decides_access_to_the_working_directory() {
        let rules = FilesystemRules {
            read: paths(&["."]),
            ..Default::default()
        };
        assert_eq!(binds(&rules), [("/usr/share".into(), Access::Read)]);

        let rules = FilesystemRules {
            read: paths(&["/usr"]),
            ..Default::default()
        };
        assert_eq!(binds(&rules), [("/usr".into(), Access::Read)]);

        let rules = FilesystemRules {
            read: paths(&["/usr/bin"]),
            ..Default::default()
        };
        let error = plan(&rules).unwrap_err().to_string();
        assert!(error.contains("doesn't expose the working directory"));
    }

    #[test]
    fn write_wins_over_read_for_the_same_path() {
        let rules = FilesystemRules {
            read: paths(&["/etc"]),
            write: paths(&["/etc", "."]),
            ..Default::default()
        };
        assert_eq!(plan(&rules).unwrap().binds[Path::new("/etc")], Access::Write);
    }

    #[test]
    fn never_exposes_the_hosts_proc_or_tmp() {
        let rules = FilesystemRules {
            read: paths(&["/proc"]),
            write: paths(&["/tmp", "."]),
            ..Default::default()
        };
        let plan = plan(&rules).unwrap();
        assert_eq!(Vec::from_iter(plan.binds), [("/usr/share".into(), Access::Write)]);

        // Their access is kept, for Landlock.
        let expected = [("/proc".into(), Access::Read), ("/tmp".into(), Access::Write)];
        assert_eq!(Vec::from_iter(plan.own), expected);
    }

    #[test]
    fn refuses_to_expose_the_whole_root_or_part_of_proc() {
        for path in ["/", "/usr/..", "/proc/sys"] {
            let rules = FilesystemRules {
                read: paths(&[path]),
                write: paths(&["."]),
                ..Default::default()
            };
            let error = plan(&rules).unwrap_err().to_string();
            assert!(error.contains("can't expose"), "{path}");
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
    fn protects_paths_the_agent_could_change() {
        let plan = plan(&FilesystemRules {
            read: paths(&["/etc"]),
            write: paths(&["."]),
            ..Default::default()
        })
        .unwrap();
        let check = |path: &str| plan.check_protected(Path::new(path));

        // /usr/share is writable: it can't contain the path, be the path, or
        // be inside it.
        for path in ["/usr/share/a/b", "/usr/share", "/usr"] {
            assert!(check(path).is_err(), "{path}");
        }
        for path in ["/usr/shared", "/usr/bin", "/etc/passwd"] {
            assert!(check(path).is_ok(), "{path}");
        }
    }

    #[test]
    fn hides_each_directory_only_once() {
        let rules = FilesystemRules {
            hide: paths(&["/usr/bin", "/etc", "/usr/share/../bin"]),
            write: paths(&["."]),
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
