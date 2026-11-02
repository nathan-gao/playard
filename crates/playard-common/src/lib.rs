//! Shared types for Playard's YAML rule profiles.
//!
//! See `design.md` §6 for the full schema and rationale. The short version:
//! a profile has two top-level sections, and which one a rule lives in is
//! not a naming convention - it's enforced by the types below.
//!
//! - `static`: Landlock (filesystem) + seccomp (syscalls). The kernel only
//!   lets these be set once, right before a process starts - there's no
//!   syscall to loosen *or even tighten* them from outside afterwards. So
//!   changing anything here means restarting the session.
//! - `dynamic`: the eBPF network policy + cgroup resource limits. Both of
//!   these genuinely can be updated on a running session (map writes / cgroup
//!   file writes), so they get their own section.
//!
//! `#[serde(deny_unknown_fields)]` on both sections means putting (say)
//! `network:` under `static:` by mistake is a parse error, not a silent
//! no-op - the type system is doing the enforcing, not a code review.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

/// A full rule profile, loaded from one YAML file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    // `static` is a reserved keyword in Rust, so the field is named
    // `static_rules` and `rename` tells serde what to call it in the YAML.
    #[serde(rename = "static")]
    pub static_rules: StaticRules,
    pub dynamic: DynamicRules,
}

/// Rules read once, at session start, and never updated after that.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRules {
    pub filesystem: FilesystemRules,
    pub syscalls: SyscallRules,
    /// Environment allow-list for the agent's exec (design.md §5.7, §7.1).
    /// Optional in the YAML - a profile that omits it entirely just gets
    /// the built-in default list with nothing extra.
    #[serde(default)]
    pub env: EnvRules,
}

/// What gets added to the agent's environment, on top of the built-in
/// default (`PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `COLORTERM`, `LANG`,
/// `LC_*`, `TZ` - design.md §7.1's implementation notes). Credentials are
/// never passed unless named here explicitly.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvRules {
    #[serde(default)]
    pub pass: Vec<String>,
}

/// Landlock filesystem rules. All four lists are plain paths (`~` is not
/// expanded here - that's a job for whoever consumes this struct later).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemRules {
    /// Read-write access, in addition to the current directory (which is
    /// always implicitly read-write - see design.md §5.1).
    #[serde(default)]
    pub write: Vec<String>,
    /// Read-only access.
    #[serde(default)]
    pub read: Vec<String>,
    /// Read-WRITE device nodes (e.g. `/dev/null`, `/dev/tty`). Kept
    /// separate from `read`/`write` rather than folded into either: an
    /// earlier draft put these under `read`, which broke anything doing
    /// `2>/dev/null` (that's a write) - see design.md §6.
    #[serde(default)]
    pub devices: Vec<String>,
    /// Never mounted into the sandbox's filesystem view at all - not just
    /// access-denied, but not even visible. Empty tmpfs over-mount, same
    /// mechanism used for `/tmp` and the pathname-socket directories
    /// (`/run`, `/var/run`, `$XDG_RUNTIME_DIR`) - see design.md §5.7.
    #[serde(default)]
    pub hide: Vec<String>,
}

/// seccomp syscall policy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyscallRules {
    /// Name of a built-in seccomp profile (e.g. "coding-agent"). The actual
    /// syscall allow/deny list lives in code, not in this YAML file - see
    /// design.md §5.2.
    pub profile: String,
    #[serde(default)]
    pub on_violation: OnViolation,
}

/// What happens when the sandboxed process hits a denied syscall.
///
/// `log` was an earlier draft's default here and it was wrong:
/// `SECCOMP_RET_LOG` *allows* the syscall to run and only records that it
/// happened, so it isn't a deny mode at all - a profile relying on it as
/// the default wasn't actually denying anything. `errno` is the real
/// default; `log_and_allow` is what the old `log` meant, kept as an
/// explicit, clearly-not-a-default opt-in (see design.md §6).
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnViolation {
    /// Deny with a plain `EPERM`-style error. The actual deny mode.
    #[default]
    Errno,
    /// Kill the whole process on the first violation.
    Kill,
    /// Allow the syscall and only record that it happened - the sandbox
    /// is *not* enforcing syscalls in this mode. Must print a startup
    /// warning when selected, precisely because it's easy to mistake for
    /// a deny mode (that mistake is what this enum is fixing).
    LogAndAllow,
}

/// Rules that CAN be pushed into a running session without a restart.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicRules {
    pub network: NetworkRules,
    pub resources: ResourceRules,
}

/// eBPF network policy: a default action plus a destination allow-list.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRules {
    pub default: NetworkDefault,
    #[serde(default)]
    pub allow: Vec<NetworkAllowEntry>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NetworkDefault {
    Allow,
    Deny,
}

#[derive(Debug, Deserialize)]
pub struct NetworkAllowEntry {
    pub host: String,
    pub port: u16,
}

/// cgroup v2 resource limits. Each one is optional - leaving it out means
/// "don't set a limit for this," not "zero."
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRules {
    #[serde(default)]
    pub pids_max: Option<u32>,
    /// Kept as a string for now ("4G") rather than parsed into bytes -
    /// parsing human-readable sizes is a separate, later concern.
    #[serde(default)]
    pub memory_max: Option<String>,
    #[serde(default)]
    pub cpu_max: Option<String>,
}

impl Profile {
    /// Read a profile from a YAML file on disk.
    pub fn load_file(path: &Path) -> Result<Profile> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading profile file {}", path.display()))?;
        Self::parse(&text)
    }

    /// Parse a profile from a YAML string directly (handy for tests).
    pub fn parse(yaml: &str) -> Result<Profile> {
        serde_yaml::from_str(yaml).context("parsing YAML profile")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_example_profile_from_design_md() {
        let yaml = r#"
static:
  filesystem:
    write: [ "." ]
    read: [ "/usr", "/etc/ssl", "~/.cargo" ]
    hide: [ "~/.ssh", "~/.aws" ]
  syscalls:
    profile: coding-agent
    on_violation: errno

dynamic:
  network:
    default: deny
    allow:
      - host: api.anthropic.com
        port: 443
      - host: github.com
        port: 443
  resources:
    pids_max: 512
    memory_max: 4G
    cpu_max: 200%
"#;
        let profile = Profile::parse(yaml).expect("should parse");

        assert_eq!(profile.static_rules.filesystem.write, vec!["."]);
        assert_eq!(profile.static_rules.syscalls.on_violation, OnViolation::Errno);
        assert_eq!(profile.dynamic.network.default, NetworkDefault::Deny);
        assert_eq!(profile.dynamic.network.allow.len(), 2);
        assert_eq!(profile.dynamic.resources.pids_max, Some(512));
    }

    #[test]
    fn rejects_a_rule_in_the_wrong_bucket() {
        // `network` under `static` instead of `dynamic` - this should be a
        // parse error, not silently ignored (see design.md §6).
        let yaml = r#"
static:
  filesystem:
    write: [ "." ]
  syscalls:
    profile: coding-agent
  network:
    default: deny
dynamic:
  network:
    default: deny
  resources: {}
"#;
        assert!(Profile::parse(yaml).is_err());
    }
}
