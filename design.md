# Playard — Design Document

Status: **DRAFT — architecture settled through discussion. M0 (CLI + YAML
profile parsing, no enforcement) is implemented and tested; M1 onward is
not started.**

## 1. Pitch

```
% playard -- claude
% playard -- claude --resume
% playard run --profile strict.yaml -- claude
% playard ps
% playard logs <session-id>
% playard restart <session-id>
```

`playard -- <cmd> [args...]` wraps an arbitrary command, applies a YAML
policy, and runs it with the user's TTY attached as if it weren't sandboxed
— stdin/stdout/stderr, exit code, Ctrl-C, job control all behave normally.
Sandboxing is invisible until the agent tries something the policy forbids.

## 2. Goals / non-goals

**Goals**
- Confine filesystem access to an explicit allow-list via a minimal root
  filesystem, with Landlock as a second layer — in principle "deny by
  default, only what's listed"; the actual shipped default list (§6) grants more than bare cwd, because bare cwd can't
  run anything (no linker, no libc, no shell).
- Confine syscalls to what an agent and its subprocess tree actually need,
  via seccomp-bpf.
- Confine network access to an explicit destination allow-list (default:
  deny all) via eBPF at the cgroup/connect hook — the one control
  Landlock/seccomp can't express, and the reason this project touches eBPF
  at all.
- Give the user an audit trail of what the agent tried to do, denied or
  not.
- Support rule changes without restarting a running session, **wherever
  the kernel actually allows it** (network, resource limits) — and be
  explicit about the mechanisms where it doesn't (filesystem, syscalls).
- Zero standing privilege when nothing is sandboxed: no permanently-running
  root process.
- One YAML file that exposes each kernel feature as it is, section by
  section (§6), rather than an abstraction that decides for the user.

**Non-goals**
- Not an interactive permission system. There is no "ask to allow this
  one denied thing" prompt, and never will be — denied means denied, full
  stop. The policy is a hard boundary decided *before* the agent runs,
  not something negotiated with the agent mid-session. If the agent needs
  more, a human edits the YAML and restarts; the sandbox itself doesn't
  bargain.
- Not a container runtime, no image management, no OCI compatibility.
  The profile borrows OCI's style and some of its formats (§6), but an
  OCI `config.json` isn't a profile.
- Not cross-platform — Linux only, and a recent kernel (≥ 6.1) at that.
  The default profile needs 7.1, for Landlock (§5.1).
- Not a VM/syscall-emulation sandbox (no gVisor/Firecracker-style
  boundary) — namespaces + LSM + eBPF, not virtualization.
- Not hardened against a cooperating local root attacker. Threat model is
  a misbehaving/compromised *agent process*, not a hostile root user on
  the same box.

## 3. Threat model

In scope — the agent (or anything it execs/spawns) attempting to:
read files outside the project dir (SSH keys, cloud creds, other
projects); write/delete outside the project dir; connect to anything not
explicitly allow-listed (exfiltration, C2, calling home with secrets),
**including reaching credential-bearing services through pathname UNIX
sockets or inherited environment variables rather than TCP/IP** (§5.7 —
`ssh-agent`, the Docker daemon socket, D-Bus, ambient tokens like
`AWS_*`/`GITHUB_TOKEN` are all reachable this way and none of them go
through the eBPF network layer at all); use syscalls irrelevant to a
coding agent to attack the kernel or escape (`ptrace`, `mount`, raw
sockets, module loading, re-entering/escaping namespaces); exhaust host
resources (fork bomb, memory, disk).

Named gap, not covered: **what the agent leaves behind.** A file the
agent was allowed to write *during* a sandboxed session — `.git/hooks`,
`core.hooksPath` in `.git/config`, `~/.claude/settings.json` if it
supports hooks, a project's `.envrc` — can be executed with the user's
*full, unsandboxed* privilege later, by something that trusts it and has
no idea it was touched by a sandboxed process. M1's enforcement is
scoped to the session; it says nothing about artifacts the session
leaves behind for later, unsandboxed trust. See §13.

Out of scope: kernel 0-days / LSM-bypassing exploits; a user who disables
their own sandbox; supply-chain attacks on the agent binary itself (we
sandbox what it does, not what it is).

## 4. Architecture

**No standing daemon.** Settled after working through the alternatives: a
persistent root process sitting on the host whether or not anything is
sandboxed is the wrong attack surface for a tool whose entire point is
*reducing* blast radius. Everything that needs privilege is scoped to a
single session's lifetime instead.

**The diagram and §4.1 below are the M2+ picture — a privileged
`playard-helper` the CLI `exec`s into, holding file capabilities.** M1
does not have this at all: no helper binary, no capabilities, no
`setcap`, no `exec` from the CLI into anything. M1 is one unprivileged
binary doing its own `clone()`-based setup directly — see §7.1 for the
actual M1 shape, and §10 for why there's no second binary until M2.
This section describes where the architecture is *going*; don't read it
as what M1 builds.

```
% playard -- claude
   │
   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│ playard (CLI, unprivileged)                                              │
│  - parses args, loads YAML profile                                       │
│  - execs the privileged helper, passing: argv, cwd,                      │
│    profile, and its own stdin/stdout/stderr/tty fd                       │
└───────────────────────────┬──────────────────────────────────────────────┘
                            │ exec (not fork — one process, caps via setcap)
                            ▼
┌──────────────────────────────────────────────────────────────────────────┐
│ playard-helper (per-session, holds file capabilities:                    │
│  CAP_BPF, CAP_NET_ADMIN, CAP_SYS_ADMIN)                                  │
│  - creates cgroup, sets resource limits                                  │
│  - loads eBPF network-filter program if not already pinned               │
│    in bpffs; attaches it to the cgroup; populates its map                │
│    from the profile's network rules                                      │
│  - creates a veth pair for the session's future netns, and runs          │
│    a stub DNS resolver bound on the host-side veth end — this            │
│    helper process stays in the HOST netns throughout, so it can          │
│    actually reach the real internet to resolve names (§5.3)              │
│  - builds mount namespace per profile (new root, profile paths only)     │
│  - fork()s the child                                                     │
│    child: unshare(NEWUSER|NEWPID|NEWNS|NEWNET|NEWIPC|NEWUTS) —           │
│           only the CHILD moves into the fresh netns (plugged into        │
│           the veth pair above, resolv.conf -> the veth's host-side       │
│           address); landlock_restrict_self(), install seccomp filter,    │
│           join cgroup, exec(claude ...)                                  │
│  - parent (still the helper, in the host netns): waits on child          │
│    (Ctrl-C handled by shared process-group delivery, not manual          │
│    forwarding - §7.3), watches the profile file (inotify) for            │
│    network/resource rule changes and pushes live updates into            │
│    the BPF map / cgroup files / resolver allow-list                      │
│  - on child exit: writes final audit events, removes session state file, │
│    exits — all privilege gone, nothing left running                      │
└──────────────────────────────────────────────────────────────────────────┘
```

Why the helper does the fork/exec itself (rather than splitting setup
across two unprivileged/privileged processes): namespaces, cgroup join,
Landlock, and seccomp all have to happen in a strict order on *one*
process tree right before exec. Splitting that across two processes means
handing privileged resources (cgroup fd, program fd) across a socket
mid-setup and reconciling partial failure in two places. One process doing
it linearly is simpler and more obviously correct — which matters more
here than usual, since getting this sequence right is the actual point of
the exercise.

Why `exec` from the CLI into the helper, not `fork`+something fancier:
the CLI's only job is to resolve args/profile and then get out of the way;
there's no reason for it to stay alive as a separate process once the
helper has everything it needs, so a straight `execve()` replacing the CLI
process with the helper is simplest.

### 4.1 Privilege: file capabilities, not setuid, not sudo

The helper binary carries Linux file capabilities, set once at install
time:

```
sudo setcap cap_bpf,cap_net_admin,cap_sys_admin+eip /usr/local/bin/playard-helper
```

This is a one-time manual step (documented, not automated for this
project). After that, `playard -- claude` just runs — no `sudo` per
invocation, and the capability grant is scoped to exactly what's needed
rather than full root (as classic setuid-root would give), so a bug in the
helper doesn't hand out the whole machine.

### 4.2 Future: optional unprivileged collector

Not built now. If cross-session, real-time behavior correlation ever
becomes interesting (as opposed to the historical/offline audit the
per-session model already supports — see §9), it's a separate,
**unprivileged** long-running process that tails the shared audit event
store or receives a stream from session helpers. It never touches
eBPF/cgroups/root, so adding it later doesn't change the privilege model
above at all — purely additive.

## 5. Security mechanisms

### 5.1 Filesystem — minimal root and Landlock

The governing principle is deny-by-default: nothing is exposed unless a
profile entry grants it. The shipped default profile (§6) grants the
minimum that's actually needed to run anything at all (linker, libc,
shell).

Two kernel features, each with its own profile section:

| Question | Section | Kernel feature |
|---|---|---|
| What exists? | `mounts` | a new root (`pivot_root`) containing only the listed paths |
| Exceptions inside an exposed path? | `mounts.maskedPaths` | an empty, read-only tmpfs mounted over it |
| What may be done with it? | `landlock` | Landlock rules, one right at a time |

**The root starts empty and paths are added to it**, rather than starting
from the host's root and covering what shouldn't be seen. A path nobody
thought of is therefore absent, not exposed. This matters most for UNIX
sockets (§5.7), which Landlock only covers since ABI v9, and only if the
profile uses it.

**The two sections are independent, and playard doesn't fill one in from
the other.** With a `landlock` section, a mounted path that no rule
covers, directly or through a parent, is visible but can't be read,
written or run: that's how Landlock itself works. A rule for a path that
isn't mounted does nothing. The default profile lists a path in both, so
that read-only is enforced twice, and a mistake in one layer is still
caught by the other.
File permission bits can't do this job: the agent runs as the invoking
user, who owns the files and could change the bits back, and the bits
belong to the real files, so changing them would affect the host too.

**Without a `landlock` section, Landlock limits nothing.** With one, it
denies everything the rules don't allow, so a section with no rules
denies everything. The sandbox has to hold without Landlock, so nothing
in the safety floor (§6) may depend on it. What a profile without it
gives up is what mounts can't express: a UNIX socket inside a
`readonlyPaths` entry can be connected to, for example.

**`abi` is set once, for the whole section**, and is required, so an
empty `landlock:` is an error. Landlock only denies the rights it's told
to handle, and `abi` decides which: every filesystem right of that
version, on every path. (TCP ports and scopes aren't supported yet,
§13.) The profile states it so that its meaning doesn't change when the
kernel or playard is upgraded and newer rights exist.

**The `landlock` section names every right Landlock has** (`execute`,
`read_file`, `write_file`, `truncate`, `make_sym`, `ioctl_dev`,
`resolve_unix` and the rest), so the profile can express anything a
program using Landlock directly could, such as allowing edits but not
deletion. It's unprivileged (`landlock_create_ruleset` +
`landlock_restrict_self`, kernel ≥ 5.13).

**There's no fallback to an older ABI.** If the kernel has no Landlock, or
an older version than the profile's `abi`, playard refuses to start and
names both versions, rather than enforce only part of what the profile
says. Outer checks this before `clone()`. One thing is still adjusted:
rights that only make sense for a directory, such as `read_dir`, are
left out for a path that's a file. The kernel would reject them there,
and this way one rule can list both. Coverage grows by version: v2 (Linux 5.19) covers the base
filesystem operations; v3 (6.2) adds `truncate(2)`; v4 (6.7) adds TCP
bind/connect; v5 (6.10) adds `ioctl`; v6 (6.12) adds scoped signals and
abstract unix sockets; v9 (7.1) adds connecting to UNIX sockets by path
(`resolve_unix`). The default profile uses 9, so it needs Linux 7.1. On
an older kernel, use a profile with a lower `abi`.

**Ratchet, not updatable**: `landlock_restrict_self()` only ever adds
restriction and only to the calling process — there's no syscall for an
external process to loosen *or even tighten* another process's ruleset.
So this is fixed for the life of a session, set once right before exec.
Changing fs rules requires `playard restart`.

### 5.2 Syscalls — seccomp-bpf

The `seccomp` section is the OCI runtime spec's `linux.seccomp` format
(`defaultAction`, `syscalls[].names`, `action`, `errnoRet`, `args`),
built with libseccomp, whose concepts it maps one to one: `SCMP_ACT_*`
actions, `SCMP_CMP_*` comparisons, one default action plus rules each
with their own action. Existing OCI profiles, Docker's default
allow-list among them, can be used as a starting point. Fields playard
doesn't support yet (`architectures`, `flags`, `listenerPath`) are
refused, not ignored.

**The default profile is a deny-list, not an allow-list**:
`defaultAction: SCMP_ACT_ALLOW`, and these fail with `EPERM`. An
allow-list would mean guessing every syscall a shell, git and every
language toolchain makes, and a wrong guess breaks a tool in a confusing
way; the namespaces and Landlock already do the confining, and seccomp
closes specific gaps they leave. A profile that wants an allow-list can
set `defaultAction: SCMP_ACT_ERRNO` and list what's allowed.

- `ptrace`, and `process_vm_readv`/`process_vm_writev` (cross-process
  memory access — no reason a coding agent needs this, and it's a direct
  route to reading a sibling process's secrets).
- `bpf`, `keyctl`, `add_key`, `request_key`, `init_module`,
  `finit_module`, `delete_module`, `kexec_load`, `reboot`.
- `io_uring_setup`/`io_uring_enter`/`io_uring_register` (io_uring queues
  many file/socket operations through a shared ring buffer behind a
  single syscall; once submitted, those sub-operations aren't separate
  syscalls, so they'd slip past a filter that only ever sees
  `io_uring_enter` itself — denying setup outright is the standard
  mitigation).
- Raw sockets: `socket` whose type, masked with `SOCK_TYPE_MASK`, is
  `SOCK_RAW`.

**Always denied, whatever the profile says** — the escape hatches that
would let a child undo the confinement §5.5 relies on, or reach outside
the sandbox. Playard installs them as a separate filter, and the kernel
applies the stricter result of every filter, so a profile can't allow
them back. They're part of the safety floor (§6):

- `mount`, `umount2`, `pivot_root`, the newer mount API (`open_tree`,
  `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`,
  `mount_setattr`), `unshare`, `setns`, and `clone` with any namespace
  flag (`EPERM`).
- `clone3` (`ENOSYS`, see below).
- `ioctl` with `TIOCSTI` or `TIOCLINUX`, comparing only the low 32 bits
  of the request (see below).
- Any syscall made through a non-native ABI (32-bit x86 or x32 on
  x86-64), whose numbers differ from the native ones a filter is written
  against; libseccomp kills these by default.

**The filter goes on in the agent's process, just before `exec`, not in
PID 1** (§7.1). PID 1 still has to fork, wait and handle signals, so a
profile allow-list would otherwise have to cover PID 1's own syscalls
too. The agent can't take over the unfiltered PID 1 with `ptrace` or
`/proc/1/mem`: PID 1 keeps its capabilities in the new user namespace,
the agent loses them when it execs as the invoking user's uid, and the
kernel's ptrace check refuses access to a process holding capabilities
the caller doesn't have. (`PR_SET_DUMPABLE 0` was planned for this and
turned out to add nothing.)

Playard's filter is installed before the profile's, so an allow-list
profile can't block installing it. The kernel applies the stricter
result of the two; when both return an error, the profile's error code
wins, so an allow-list profile should return `ENOSYS` for `clone3`
itself, as Docker's does.

**`clone3` can't be filtered the way `clone` can, so it's denied
outright.** `clone`'s namespace flags are plain integer arguments,
directly inspectable by a seccomp filter. `clone3`'s flags live inside a
`struct clone_args`, passed by pointer — and a plain seccomp-bpf filter
has **no instruction capable of dereferencing any pointer argument at
all**. That's a flat limitation of the instruction set, not a race to
guard against; it's not that reading the struct is risky (a TOCTOU
hazard, like a *separate* userspace broker reading traced-process memory
would face), it's that reading it is simply not an operation the filter
can perform, full stop. So "deny `clone` with namespace flags" has no
`clone3` equivalent to write, and the fix is to return `ENOSYS` for
`clone3` unconditionally instead. glibc already falls back to the older
`clone` when `clone3` isn't available, and `clone`'s flags *are*
filterable, so nothing real is lost.

**`ioctl(fd, TIOCSTI/TIOCLINUX, ...)` is denied too — a terminal-input-
injection escape, not a gap we're choosing to accept.** The sandboxed
process shares the user's real terminal (§1's "feels unsandboxed" goal
depends on that). `TIOCSTI` pushes bytes directly into the terminal's
input queue, to be read back out by whatever controls that terminal
next — including the user's own shell, after the sandbox exits. That's
enough for a sandboxed process to effectively type commands into the
user's shell (the mechanism behind bubblewrap's CVE-2017-5226). A kernel
`sysctl` (`dev.tty.legacy_tiocsti`) can disable this globally, but only
from kernel 6.2 — our floor is 6.1, so it can't be relied on, and the
specific `ioctl` request codes are denied directly instead. (Like
`clone`'s flags and unlike `clone3`'s struct, `ioctl`'s request argument
is a plain integer in a register — filterable cleanly, no TOCTOU issue.)

The comparison has to cover only the low 32 bits. The filter sees the
whole 64-bit register, but the kernel's `ioctl` ignores the upper half,
so junk there would get a real `TIOCSTI` past a plain equality check (a
known kind of bypass, cf. CVE-2019-10063). The same goes for a profile's
own rules on `ioctl` requests: use `SCMP_CMP_MASKED_EQ` with the mask
`0xffffffff`.

A dedicated pty allocated and proxied by the parent would close this
more thoroughly; that's real future work, not done for M1 (§13).

**`memfd_create` is allowed, not denied** — decided, not left open. The
case for denying it was "fileless exec is a way to run a payload
Landlock can't see," which is true, but our threat model already
assumes the agent can run arbitrary code it was given — that's the
premise of sandboxing it at all — so fileless exec isn't a new
*escalation* the way cross-process memory access or a PID-namespace
escape would be. Denying it also has a real cost: runtimes a coding
agent's subprocess tree might touch (Electron/Chromium, some JIT
engines) use `memfd_create` for normal operation, and blocking it can
break them outright for no corresponding security gain in *this* threat
model. Allowed.

**Same ratchet as Landlock**: filters stack per-thread, inherited through
fork/exec, can only be added to from *inside* the process, never updated
from outside. Fixed at session start; `playard restart` to change.

Built with the `libseccomp` crate, a safe wrapper around the C library
— a different BPF subsystem from the eBPF used for networking below; no
overlap in tooling. Building playard needs the library's development
files (`libseccomp-devel` on Fedora, `libseccomp-dev` on Debian);
running it only needs `libseccomp.so.2`, which every systemd
distribution ships. `seccompiler` (pure Rust) was considered: it has a
single match action per filter and no user notification, so it can't
express everything the kernel can.

### 5.3 Network — eBPF (`cgroup/connect4`, `connect6`)

Default: deny all outbound. The profile's `ebpf` section describes what
this program does, and will be designed with it. The allowed hostnames
live in `playard.dnsResolver` instead, since resolving names is
playard's own feature, not the kernel's (§6). They resolve to
`(addr, port)` entries in a `BPF_MAP_TYPE_HASH` keyed by cgroup id, read
by a small `cgroup/connect4`/`connect6` program attached to the session's
cgroup. One program instance (loaded once, pinned in bpffs, reused across
every session via `BPF_OBJ_GET` — no re-verification cost after the
first-ever run on a box) serves every session; each session just owns its
own map entries.

**This is the one layer that genuinely hot-reloads**: map updates
(`BPF_MAP_UPDATE_ELEM`) take effect on the next `connect()` from any
process in the cgroup — including children — with no restart. Revoking an
entry blocks new connects; already-open sockets are left alone for v1 (no
forced teardown — see §13).

A `BPF_MAP_TYPE_RINGBUF` records each allow/deny decision for the audit
log, drained by the helper while the session is alive.

Rust side: `aya` + `aya-ebpf` — pure-Rust eBPF load/attach and kernel-side
program, no C toolchain / libbpf-sys dependency.

**Hostname-vs-IP, solved by owning DNS, not by guessing at `connect()`
time.** `connect()` only ever sees an IP — the hostname is already gone by
the time either an eBPF hook or any other connect-time mechanism could see
the call. Pre-resolving once at session start and hoping the IP doesn't
rotate isn't good enough, so instead the sandbox's netns gets no real DNS
server at all: `resolv.conf` inside points at the helper's stub resolver
(§4, reached over the veth pair, since the child's netns has its own
loopback distinct from the helper's). When the agent resolves
`api.anthropic.com`:

1. The query lands on the helper's stub resolver (the helper is still in
   the host netns, so it has real connectivity to do the actual lookup).
2. The resolver checks the hostname against `playard.dnsResolver.allow`. Not allowed
   → `NXDOMAIN`, no IP is ever handed back.
3. Allowed → the resolver performs the real upstream lookup and, in the
   same moment it learns the answer, writes that exact IP into the
   session's eBPF map — *before* returning the answer to the agent.
4. The agent's subsequent `connect()` to that IP matches what the
   resolver just injected. No polling, no staleness window: the map entry
   and the answer the agent received are written by the same process in
   the same instant.

This also forecloses the obvious bypass attempt: hardcoding a raw IP
instead of going through DNS doesn't work either, because an IP only ever
enters the map by passing through this resolver — an unresolved IP is
simply not present, and the default is deny.

### 5.4 Resource limits — cgroups v2

The `cgroup` section's keys are file names in the session's cgroup
(`pids.max`, `memory.max`, `cpu.max`, ...), and each value is written to
its file as given, so any control the kernel has can be set without
playard knowing about it. Plain file writes,
no eBPF, no kernel ratchet — **this is why it joins network in the
hot-reload bucket**: nothing stops the helper from rewriting these files
on a live cgroup while the session runs, loosen or tighten, any time the
profile file changes.

### 5.5 Namespaces

The profile's `namespaces` section lists them, in OCI's
`linux.namespaces` form. `user`, `mount` and `pid` are required and a
profile without them is refused: everything else depends on the first
two, and the fresh `/proc` on the third. `network`, `ipc` and `uts` are
the user's choice. Leaving out `network` shares the host's network
stack, and in M1 nothing filters it. The default profile lists all six,
`CLONE_NEWUSER|NEWPID|NEWNS|NEWNET|NEWIPC|NEWUTS` — the same set of
flags in both milestones, but created differently depending on which:

- **M1 (§7.1)**: outer calls `clone()` directly with these flags; the
  returned child is placed into all of them from birth, already as
  PID 1 of the new PID namespace. Outer itself never enters any of
  them — it stays in every one of the host's original namespaces the
  whole time, by construction, not by care taken to avoid leaving them.
- **M2+ (§7.2, unchanged by this revision)**: the helper `fork()`s, and
  the *child* calls `unshare()` with these flags, not the helper itself.
  `unshare()` moves the *calling* process into any new namespace it
  creates, so if the helper called this directly it would lose its own
  route to the real internet — and it needs that route to run the DNS
  resolver in §5.3. So the helper stays in the host netns for the whole
  session; only the forked child ends up in the fresh, isolated one,
  connected to the helper via the veth pair from §4.

Both shapes land on the same invariant — the thing that needs to stay
in the host's namespaces (outer in M1, the helper in M2+) never enters
the new ones, and the thing that gets sandboxed is placed into all of
them together, not split across separate calls.

Real connectivity is mediated entirely by §5.3's eBPF layer plus the
stub resolver, so a bug in one doesn't bypass the other (defense in
depth: netns escape still has eBPF to answer to, and vice versa).

Inherited automatically through fork/exec, same as the seccomp
filter stack and the Landlock ruleset — which is also *why* "every child
process is in scope" isn't something that has to be separately engineered:
a child can't shed any of namespaces, seccomp, or Landlock, and can't move
itself out of the cgroup without `CAP_SYS_ADMIN` it won't have. The denied
syscall list in §5.2 is what makes that hold (no `setns`/`unshare`/mount
tricks to undo it).

Rootless requirement: unprivileged user namespaces need to be enabled on
the host — checked at startup, with a clear error message if not. Two
independent things can disable them, and both are worth checking rather
than just the obvious one: the `kernel.unprivileged_userns_clone` sysctl
(or no such restriction at all, which is the kernel default), *and*
AppArmor's `kernel.apparmor_restrict_unprivileged_userns` (on by default
on Ubuntu 23.10+), which can block unprivileged user namespace creation
(whether via `unshare()` or `clone(CLONE_NEWUSER)`) even when the sysctl
above says it's fine. Print one startup line with
the kernel version, the kernel's Landlock ABI (§5.1), and seccomp
availability — cheap, and turns "why didn't this work on my machine" into
something answerable from the first line of output instead of a guess.

### 5.6 Profile integrity — the policy can't be inside its own blast radius

`--profile` paths are resolved relative to cwd, and the default profile
makes cwd rw — so without a check, the agent could simply rewrite its own
policy file mid-session. At startup:

- Resolve the profile path and `~/.config/playard`, noting every symlink
  on the way: replacing one of those is as good as changing its target.
- Refuse to start if the agent could change any of these: the profile,
  `~/.config/playard`, or one of those symlinks. It could if both are
  true:
  - The path is a `readwritePaths` entry, is inside one, or contains one.
  - Landlock doesn't stop it: the profile has no `landlock` section, or
    has a rule that allows changes there (`write_file`, `truncate`,
    `remove_*`, `make_*` or `refer`).
- Starting in `$HOME` or `/` needs no special case. Both contain
  `~/.config/playard`, so this check already refuses them if they're
  writable.
- There is no override, and no masking of just the profile file, for now.
  The fix is to keep the profile out of writable paths.

### 5.7 Named sockets and ambient credentials — gaps a destination-based model doesn't cover

§5.1 confines filesystem *paths*; §5.3 confines network *destinations*.
Two real ways to reach a credential fall into neither of those two
buckets specifically (not into any of §5.2/§5.4/§5.5 either, which are
their own separate categories — syscalls, resource limits, and process
isolation, none of them path- or destination-shaped), and M1's design
didn't originally account for either:

**Pathname UNIX sockets.** A socket bound to a filesystem path (not
`connect()`-ing out over IP) is reached by a plain path lookup, the same
as opening a file — but it isn't a regular file read/write, and nothing
in §5.1–§5.3 was written with it in mind. The host's filesystem contains
real, live sockets: `/var/run/docker.sock` (effectively host root, if
reachable — the Docker daemon will do whatever it's asked),
`$SSH_AUTH_SOCK` (authenticate as the real user via `ssh-agent`, without
ever reading `~/.ssh`), and whatever's under `/run/user/<uid>/` (D-Bus
session bus, etc.). This also means M1's "network is fail-closed because
the netns only has loopback" claim (§11) was incomplete — these sockets
are a path into real services that has nothing to do with the network
namespace at all. Fix: none of those paths exist in the sandbox's root
(§5.1), and `/tmp` is a **private, empty tmpfs** rather than the host's.
That also covers sockets nobody listed, such as
`~/.gnupg/S.gpg-agent`. A socket inside a path the profile *does* expose
is still reachable, unless a `maskedPaths` entry covers it.

The default profile keeps `/run`, `/var/run`, `~/.ssh` and `~/.aws` in
its `maskedPaths` list even though it doesn't expose them, so they stay hidden
if a path above them is exposed later. (`$XDG_RUNTIME_DIR` isn't listed
separately: by convention it lives under `/run/user/<uid>`, already
inside `/run`, and profile paths don't support environment-variable
expansion anyway, only `~` (§6).)

**Ambient credentials in the inherited environment.** `SSH_AUTH_SOCK`,
`DBUS_SESSION_BUS_ADDRESS`, `AWS_*`, `GITHUB_TOKEN`, and similar are
exactly the "just put it in an env var" exposure already named as a real,
accepted gap for the agent's *primary* credential (nothing here
retracts that) — but variables the agent never needed in the first
place shouldn't be handed to it by default just because the invoking
shell happened to have them set. Fix: the child's environment is built
from an allow-list before `exec`, not inherited wholesale; the socket
paths above being absent makes some of these moot anyway (no socket
there to use even if the path leaked), but the variable itself
shouldn't leak either.

## 6. YAML rule schema

**One section per kernel feature, named after it, exposing what that
feature can do.** A reader knows which kernel feature enforces each
line, and can look it up in that feature's own documentation. Playard
doesn't combine features into higher-level settings or fill one section
in from another: a path the agent should read is listed under `mounts`
*and* under `landlock`, because those are two features. What playard
adds on top is either its own feature, kept under a `playard` key, or
part of the safety floor below.

- **Style**: OCI's runtime spec — camelCase keys, constant names where
  the kernel or library has them (`SCMP_ACT_ERRNO`).
- **Structure**: borrowed per section from the best existing design for
  that feature, rather than invented.

| Section | Kernel feature | Structure borrowed from | Enforced from |
|---|---|---|---|
| `static.namespaces` | namespaces (`clone` flags) | OCI `linux.namespaces` | M1 |
| `static.mounts` | mount namespace + `pivot_root` | OCI `readonlyPaths`/`maskedPaths` | M1 |
| `static.landlock` | Landlock | landlock-policy (`pathBeneath`, `allowedAccess`, `parent`) | M1 |
| `static.seccomp` | seccomp-bpf, via libseccomp | OCI `linux.seccomp` | M1 (1h) |
| `static.process` | what `execve` receives | OCI `process` | M1 (1i) |
| `dynamic.cgroup` | cgroup v2 | the cgroup's own file names | M2 |
| `dynamic.ebpf` | eBPF cgroup hooks | designed with the program (§5.3) | M2 |
| `dynamic.playard.dnsResolver` | — playard's own | — | M2 |

landlock-policy (formerly landlockconfig) is the Landlock maintainers'
format and is still unstable; only its structure is borrowed, so its
changes don't break profiles. It names rights the way playard does
(`read_file`, `make_sym`, ...); its `abi.*` groups, `netPort` and
scopes aren't supported yet (§13). `/tmp` and `/proc` aren't kernel
features: they're part of playard's layout (§7.1), always mounted, and
only the `landlock` section decides what can be done with them.

Top-level split by whether the kernel actually lets it change on a
running session (§5) — not a convention to remember, a structural
property: the `static`/`dynamic` nesting is enforced by the Rust types
(each with `#[serde(deny_unknown_fields)]`), so putting `cgroup:` under
`static:` is a parse error, not a silent no-op.

**Path expansion is `~` and `.` only, and nothing else.** `~` expands to
the invoking user's home directory and `.` to cwd at profile-load time;
that's the entire expansion rule. Arbitrary `$VAR` references (as
`$XDG_RUNTIME_DIR` was, in an earlier draft of this file) are **not**
supported — not a missing feature so much as scope not worth opening: it
would mean deciding which environment the expansion runs against, what
happens when a referenced variable is unset, and so on, for a case
(`$XDG_RUNTIME_DIR`) that turned out to be redundant with `/run` anyway
once looked at closely.

**The safety floor** — what playard always does, whatever the profile
says, because without it a profile could undo the sandbox. It isn't in
the YAML; it's listed here:

- The `user`, `mount` and `pid` namespaces (§5.5).
- `PR_SET_NO_NEW_PRIVS` (§7.1).
- Refusing to run as root. uid 0 would be mapped to 0 inside, and the
  agent would keep every capability in the namespace across `exec`,
  enough to take over PID 1 (§5.2) and much else.
- A fresh `/proc` and a private `/tmp` (§7.1).
- The always-denied syscalls (§5.2).
- No inherited file descriptors besides stdin, stdout and stderr, and
  none of those may be a directory (§7.1). An open directory leads back
  to the host's files: `openat(fd, "../..")` starts from the host's
  mounts, not the new root. Landlock would block that, but a profile can
  leave it out, and it doesn't cover files that are already open.
- One Landlock rule for the terminal playard was started from (§7.1).
- The refusals at startup (§5.6, §7.1).

```yaml
# ~/.config/playard/rules/default.yaml

static:                         # read once at session start; the kernel
                                # won't loosen these later. Edit, then
                                # `playard restart <session>` to apply.
  namespaces:                   # clone() flags; user, mount, pid required
    - type: user
    - type: mount
    - type: pid
    - type: network             # only lo inside; remove to share the host's
    - type: ipc
    - type: uts

  mounts:                       # a new root (pivot_root) holding only these
    readonlyPaths:              # bind mount, then mount_setattr(MOUNT_ATTR_RDONLY)
      - /usr
      - /bin
      - /lib
      - /lib64
      - /etc/ssl
      - /etc/passwd             # git/getpwuid() fallbacks
      - /etc/group
      - /etc/nsswitch.conf
      - /etc/ld.so.cache
      - /etc/localtime
      - ~/.gitconfig            # git needs user.name/user.email to commit
      - ~/.cargo
      - ~/.rustup
      - /dev/urandom
    readwritePaths:             # bind mount
      - "."
      - ~/.claude               # the agent's own state dir
      - ~/.cargo/registry       # cargo writes here even for cached deps
      - /dev/null
      - /dev/tty
    maskedPaths:                # an empty, read-only tmpfs mounted on top.
      - ~/.ssh                  # None is exposed above; listed so exposing
      - ~/.aws                  # a path above one can't reveal it (§5.7).
      - /run
      - /var/run

  landlock:                     # structure from landlock-policy
    abi: 9                      # the ruleset handles every right of this version
    pathBeneath:
      - allowedAccess: [execute, read_file, read_dir]
        parent: [/usr, /bin, /lib, /lib64, /etc/ssl, /etc/passwd,
                 /etc/group, /etc/nsswitch.conf, /etc/ld.so.cache,
                 /etc/localtime, ~/.gitconfig, ~/.cargo, ~/.rustup,
                 /proc]         # this sandbox's own processes; needed for
                                # /dev/fd, /dev/stdin, process substitution
      - allowedAccess: [execute, read_file, read_dir, write_file, truncate,
                        remove_file, remove_dir, make_reg, make_dir,
                        make_sym, make_sock, make_fifo, refer, resolve_unix]
        parent: [".", /tmp, ~/.claude, ~/.cargo/registry]
      - allowedAccess: [read_file, write_file, ioctl_dev]
        parent: [/dev/null, /dev/tty]   # 2>/dev/null is a write
      - allowedAccess: [read_file]
        parent: [/dev/urandom]

  seccomp:                      # OCI linux.seccomp, built with libseccomp
    defaultAction: SCMP_ACT_ALLOW
    syscalls:
      - names: [ptrace, process_vm_readv, process_vm_writev,
                bpf, keyctl, add_key, request_key,
                init_module, finit_module, delete_module, kexec_load, reboot,
                io_uring_setup, io_uring_enter, io_uring_register]
        action: SCMP_ACT_ERRNO
        errnoRet: 1             # EPERM
      - names: [socket]
        action: SCMP_ACT_ERRNO
        errnoRet: 1
        args:                   # type & SOCK_TYPE_MASK == SOCK_RAW
          - { index: 1, op: SCMP_CMP_MASKED_EQ, value: 15, valueTwo: 3 }

  process:                      # what execve() receives
    env:
      # The complete list: nothing else is passed. Credentials
      # (ANTHROPIC_API_KEY and similar) only if named here (§7.1).
      pass: [PATH, HOME, USER, SHELL, TERM, COLORTERM, LANG, LC_ALL, TZ]

dynamic:                        # can change on a running session (M2)

  cgroup:                       # cgroup v2: each key is a file in the
    pids.max: 512               # session's cgroup, written as given
    memory.max: 4G
    cpu.max: "200000 100000"    # 200 ms of CPU per 100 ms: 2 CPUs

  playard:                      # playard's own features, not the kernel's
    dnsResolver:                # the stub resolver in resolv.conf (§5.3)
      allow:                    # resolved IPs go into the eBPF map
        - { host: api.anthropic.com, port: 443 }
        - { host: github.com, port: 443 }
```

Quick one-off overrides without editing a file:
`playard --allow-net github.com:443 --allow-write /tmp/scratch -- claude`.
These are additive only — they can grant more than the profile file
does, but can never override a `maskedPaths` entry. A hidden path stays hidden
regardless of what's passed on the command line; there's no flag that
un-hides something, by design.

## 7. Session lifecycle

### 7.1 M1 process tree and setup order

M1 needs **three processes in the chain, not four — a previous draft
had more than the constraints actually require.** Two real constraints
remain, and critically, neither of them needs an extra process once the
right syscall is used to create the child:

- A PID namespace needs a dedicated, long-lived PID 1 that isn't the
  agent itself. If the agent were PID 1: it would inherit a kernel-level
  quirk (`pid_namespaces(7)`) where a namespace's PID 1 is immune to any
  signal with default disposition unless it installs its own handler —
  surprising for a process that never asked for that. More concretely,
  it would also inherit PID 1's *orphan-reaping* responsibility (every
  orphaned descendant in a PID namespace reparents to that namespace's
  PID 1) — a coding-agent CLI was never written to be a correct init,
  and real zombie processes would accumulate from any multi-generation
  subprocess tree it spawns (a pipeline where an intermediate stage
  exits before a later one, say).
- Once a process's uid is mapped to itself (not `0` — reasoning below),
  a later `execve` **clears the namespace-relative capabilities** that
  mapping is tied to. Those capabilities are exactly what the
  mount/Landlock setup needs (`mount()` inside a fresh mount namespace
  needs `CAP_SYS_ADMIN` relative to that namespace) — so PID 1 can't
  exec before doing its mounts, only after.

What's *not* a real constraint, once `clone()` is used directly instead
of `unshare()`-then-`fork()`: a previous draft needed an extra re-exec'd
process purely to dodge `unshare(CLONE_NEWUSER)`'s rule that *its own*
caller must be single-threaded. That specific rule is tied to
`unshare()`, because `unshare()` mutates the *calling* task's own
namespace membership in place — genuinely unsafe with other threads of
the same process still running, which is exactly why all threads of a
process are required to share one user namespace. `clone(CLONE_NEWUSER
| CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC |
CLONE_NEWUTS | SIGCHLD)` doesn't have *that* problem: it creates a
wholly new, separate task placed into the new namespaces from birth,
never touching the parent's own namespace membership. So the re-exec
that existed solely to satisfy `unshare()`'s rule is gone.

**But outer still has to stay single-threaded in M1 — for a different,
unrelated reason that a previous draft lost track of while fixing the
first one.** `clone()` (like `fork()`) only carries the *calling
thread* into the new child; any other thread of a multithreaded outer
simply doesn't exist in PID 1. If some other thread happened to be
holding, say, the heap allocator's lock at the exact instant `clone()`
ran, that lock is stuck forever from PID 1's point of view — and PID 1
does substantial allocating work (mounts, Landlock, seccomp setup, all
ordinary Rust code) before its own exec, non-async-signal-safe the
whole way. This is the general fork-into-a-new-process hazard, and it's
entirely independent of which namespace flags are involved or which
syscall creates the child — `clone()` doesn't avoid it the way it
avoids `unshare()`'s own threading rule. So: one constraint genuinely
disappeared (no re-exec needed), one didn't (outer single-threaded) —
conflating the two into "multithreaded is fine now" would have been a
real mistake.

```
playard (outer — stays in ALL the host's original namespaces, the whole
  time; this is what the shell waits on)
  │ clone(CLONE_NEWUSER|NEWPID|NEWNS|NEWNET|NEWIPC|NEWUTS|SIGCHLD) — the
  │ returned child is immediately PID 1 of a brand-new PID namespace
  │ writes the child's /proc/<pid>/{setgroups,uid_map,gid_map} from
  │ outside (the child hasn't done anything privileged-dependent yet,
  │ so there's nothing racy about outer doing this before signaling
  │ the child to proceed, over a pipe both ends already hold)
  │ waits on PID 1, relays SIGTERM/SIGHUP, propagates exit status (§7.3)
  ▼
PID 1 (not a re-exec'd binary — just the child-side return of the same
  clone() call, continuing in the SAME running process image; no
  privilege split, no separate binary, see §10)
  │ blocks on the pipe until outer signals the uid/gid maps are written
  │ mounts → bring up lo → Landlock, all WITHOUT exec'ing (the
  │ namespace-relative capabilities from clone() are still in effect for
  │ every syscall here, precisely because nothing has exec'd yet)
  │ forks the agent, reaps zombies in a waitpid loop
  ▼
claude (the agent — forked by PID 1; the fork installs the seccomp
  filter on itself, then execs the agent, filtered env per §5.7)
```

**Side benefit, not just a simplification**: outer never leaves the
host's namespaces in this design — it only ever creates a *child* that
goes into new ones. That's exactly the shape the M2 helper needs anyway
(it has to stay in the host netns to run the DNS resolver — §5.5). M1
growing into M2 becomes outer gaining *more responsibilities*
(cgroup/eBPF setup before the `clone()`), not a restructuring of the
process tree.

Setup order still matters — several of these syscalls would themselves
be blocked if the seccomp filter went on too early:

1. Once the profile is loaded, outer closes every file descriptor from 3
   up (`close_range(2)`), so that none it inherited reaches PID 1 or the
   agent (§6), or is held open for the whole session. Anything playard
   opens itself after this is close-on-exec. Then outer creates a pipe (both ends held by the
   one, still-single-threaded outer process). Then outer calls
   `clone()` with the flags above. The syscall returns twice, as
   `fork()` does: once in outer (with the child's pid), once in the new
   child (PID 1 of the new namespace) — both continuations are the same
   compiled binary, no exec involved at this step, and each now holds
   its own copy of both pipe ends (inherited from before the `clone()`).
2. PID 1's first action is to close **its own inherited copy** of the
   pipe's write end. It then calls `PR_SET_PDEATHSIG(SIGKILL)` relative
   to outer (§7.3) and `prctl(PR_SET_NO_NEW_PRIVS, 1)`, and only then
   blocks reading the read end. The pipe is
   created before `clone()`, so both outer and PID 1 start out holding
   a copy of both ends — if PID 1 didn't close the write-end copy it
   never needed, that fd alone would keep the pipe's write side "open"
   forever from the kernel's point of view, even after outer's own copy
   closes, and the EOF this mechanism depends on (step 4, and the later
   parent-death check in the implementation notes) would never arrive.
3. Outer, meanwhile, writes `deny` to `/proc/<pid1>/setgroups`, then
   `/proc/<pid1>/uid_map`/`gid_map` — mapping the invoking user's uid/gid
   to *themselves*, not to `0`. Mapping to root is the more common
   shortcut elsewhere and would carry no more real privilege, but it
   means files the agent creates look root-owned from inside the
   sandbox, and some code paths behave differently for uid 0 regardless
   of actual capabilities; self-mapping avoids that surprise for no real
   cost. Outer then **writes a single byte** to the pipe to release
   PID 1 — and keeps its own write end open afterward, for the rest of
   its life. Closing it here instead (an earlier draft said "closes or
   writes to," as if interchangeable) would make PID 1 see EOF for a
   benign reason right now, defeating the later use of that same EOF as
   a genuine "outer has died" signal — it only means that if the write
   end stays open the entire time in between.
4. PID 1, now released, checks that outer is still alive: it polls the
   read end and exits if it sees `POLLHUP` (write end closed). The byte
   alone doesn't prove it, because outer could have sent the byte and
   then died before PID 1 set its parent-death signal in step 2, in
   which case that signal never comes. A death after step 2 is caught by
   the signal itself — so the sandbox can never outlive the outer
   process, even if outer is killed uncleanly with no chance to relay
   anything.
5. PID 1 builds the new root (§5.1), still without exec'ing:

   1. Make every mount recursively private (`MS_PRIVATE`), so none of
      this leaks back into the host's mount table.
   2. Mount an empty tmpfs and `pivot_root` into it, keeping the host's
      root reachable at a temporary directory inside the new one.
   3. Mount a fresh `/proc` and a private tmpfs at `/tmp`. These are
      part of playard's layout, always there and never bind-mounted from
      the host; what the agent may do with them is up to the `landlock`
      section (step 7). `/proc` has to come before substep 7, because the kernel
      refuses a new one if no existing `/proc` is visible. Add the usual
      `/dev/fd`, `/dev/stdin`, `/dev/stdout` and `/dev/stderr` links
      into `/proc`, since the host's `/dev` isn't there to provide them.
   4. Create every symlink, and every file or directory to mount onto,
      that the next substep needs. Doing all of this before the first
      bind mount guarantees that nothing is ever created on the host:
      so far, the new root and `/tmp` contain only tmpfs.
   5. Bind-mount every `readonlyPaths` and `readwritePaths` entry from
      the host's root, **shallowest path first**. Each `readonlyPaths` entry is
      then made read-only, with everything below it, using
      `mount_setattr(2)`'s `AT_RECURSIVE`/`MOUNT_ATTR_RDONLY` (Linux
      5.12; the legacy `mount(2)` flags don't apply recursively). The
      order matters because that also catches any mount already below
      the path: if `~/.cargo/registry` (read-write) were mounted before
      `~/.cargo` (read-only), it would end up hidden or read-only.
   6. Mount an empty, **read-only** tmpfs over each `maskedPaths` entry that
      exists in the new root. These come after every bind mount, so that
      nothing can re-expose a hidden path.
   7. Detach the host's root (`umount2` with `MNT_DETACH`) and remove the
      directory it was on. From here on, only what was added exists.
   8. Make the new root itself read-only, **without** `AT_RECURSIVE`,
      which would also make cwd and every other writable mount
      read-only. The new root is only scaffolding, and without this a
      write to an unlisted path would appear to succeed and then vanish
      at exit. It comes after 7, which still has a directory to remove.
   9. `chdir` to cwd by path. PID 1's working directory is still the one
      it inherited from the host, which would otherwise remain usable.

   Outer resolves all the paths before `clone()`. An entry that doesn't
   exist on this host (`~/.gitconfig` with no global git config set up,
   `~/.rustup` without `rustup` installed) is **skipped with a warning,
   not a startup failure**. Where a path goes through a symlink (`/bin`
   → `usr/bin`), its target is bind-mounted and the symlink is recreated
   in the new root, so that both names work.

   Outer then refuses to start, comparing resolved paths, if:

   - **cwd is a `maskedPaths` entry or inside one.** The agent would find its
     working directory empty or missing.
   - **cwd or a `mounts` path is `/tmp` itself.** Bind-mounting it would
     replace the private `/tmp` with the host's. A directory inside
     `/tmp` is fine.
   - **cwd or a `mounts` path is `/`**, which would replace the new root
     with the host's, **or is `/proc` or inside it**, which would expose
     the host's.
   - **cwd isn't exposed by the profile**, either directly or through a
     path above it. The agent would have nowhere to start.
   - **stdin, stdout or stderr is a directory**, which would lead back to
     the host's files (§6).
6. Bring up `lo` in the new network namespace — it starts down.
7. `landlock_restrict_self()` with the profile's `landlock` rules,
   **after** the mounts above are finalized: the ruleset has to describe
   the filesystem view that will actually exist, not the one from before
   these mounts. Landlock also forbids any further mounts. Playard adds
   one rule of its own, for the terminal it was started from, so the
   agent can reopen it as `/dev/stdout` and the like.
8. PID 1 itself gets no seccomp filter. The agent can't take it over,
   because PID 1 keeps capabilities the agent doesn't have (§5.2).
9. PID 1 `fork()`s the agent's process. In that forked child, before
   `exec`: clear the signal mask and reset every signal disposition to
   default — `exec()` already resets *handlers* to default on its own,
   but the *blocked-signal mask* is a separate piece of state that
   persists across exec, so this has to be done explicitly or the agent
   could inherit a blocked `SIGINT` from some transient blocking earlier
   in setup, silently queuing instead of delivering `Ctrl-C`. The
   environment for this exec is built from an allow-list, not inherited
   wholesale (§5.7 and the implementation notes below). Install the
   seccomp filter **last**, right before `execve`, so that it only
   describes the agent: `mount` and the other setup syscalls above had
   to work for PID 1, and the profile shouldn't have to allow PID 1's
   own forking and waiting. Then `execve` the agent. PID 1 never execs into the agent itself — it has to keep
   reaping zombies for as long as the agent, and anything the agent
   itself forks, keeps running, and it's the one that computes the
   agent's final exit status (§7.3).

**Implementation notes:**

- `PR_SET_PDEATHSIG` fires relative to the calling task's parent *at the
  time of the call* — it's PID 1 that sets it (step 2), not outer.
  Detecting "has my parent already died" afterward (for a defensive
  check, not just relying on the signal arriving) can't use `getppid()`:
  that returns `0` when the real parent lives *outside* the caller's own
  PID namespace, which is exactly PID 1's situation here (outer is
  outside the new namespace by construction). The pipe from step 2/3
  doubles as this check — its write end closing (outer dying) shows up
  as EOF or `POLLHUP` on PID 1's read end (step 4), which works across
  the namespace boundary because file descriptors aren't
  namespace-scoped the way pids are.
- The agent's environment is exactly the variables named in the
  profile's `process.env.pass` (§5.7), with no built-in list added: the
  default profile names `PATH`, `HOME`, `USER`, `SHELL`, `TERM`,
  `COLORTERM`, `LANG`, `LC_ALL` and `TZ`. Agent credentials
  (`ANTHROPIC_API_KEY` and similar) are **not** in it,
  consistent with §5.7's reasoning. **Open question, not resolved
  here**: if Claude Code's *only* way to authenticate is that env var,
  with no config-file fallback under something like `~/.claude` (which
  is already writable), then "zero-config, `playard -- claude` just
  works" breaks on the very first run — the user would have to add the
  key to `process.env.pass`. Needs checking against how Claude Code
  actually authenticates before this default ships as-is.

Worth reading before implementing this: OpenAI Codex CLI's
`codex-rs/linux-sandbox` crate (Rust, Landlock + seccomp) —
<https://github.com/openai/codex> — and bubblewrap, which uses this
same three-process shape by default (two, with its `--as-pid-1`, at the
cost of the orphan-reaping problem above).

### 7.2 M2+ full session lifecycle

The sequence below is the M2+ picture (cgroup, eBPF, veth, DNS resolver,
the CLI/helper split) — §7.1's three-process M1 tree is what's actually
built first; this is where it grows once a real privileged helper
exists to do more than §7.1's process can do unprivileged.

1. `playard` resolves the profile, `exec`s into `playard-helper` with
   argv/cwd/profile/stdio fds.
2. Helper creates the cgroup, sets resource limits, attaches the
   (already-pinned, or freshly loaded-and-pinned) network eBPF program,
   populates its map from the resolved network rules. Stays in the host
   netns throughout — never calls `unshare(NEWNET)` itself (§5.5).
3. Helper creates a veth pair and starts its stub DNS resolver (§5.3) on
   the host-side end, builds the mount namespace to apply per profile.
4. Helper `fork()`s; the child calls `unshare()` for all the namespace
   flags (§5.5) — this is the point where it, and only it, moves into the
   fresh netns, plugged into the other end of the veth pair, with
   `resolv.conf` pointed at the helper's resolver. Child then joins the
   cgroup, calls `landlock_restrict_self()`, installs the seccomp filter,
   `exec()`s the real command — from here it *is* the foreground process,
   same stdio, same job control the user would've gotten unsandboxed.
5. Helper (parent, still in the host netns) waits on the child (Ctrl-C
   handled by shared process-group delivery, not manual forwarding —
   §7.3), watches the profile file for changes and pushes
   live updates into the network map / cgroup files / resolver allow-list
   when it changes, drains the audit ringbuf into the durable event store
   (§9).
6. On child exit: helper writes final audit events, removes its session
   state file (§8), exits. Nothing privileged is left running.

### 7.3 Exit and signal semantics

Applies to both §7.1 and §7.2 — the outer process is always the one
responsible for making the sandbox invisible on the way out, same as
it's invisible going in (§1):

- PID 1 is the one that actually `wait()`s on the agent and computes its
  status: the agent's exit code propagates as-is (`exit 3` → `3`), death
  by signal `N` becomes `128 + N` — the same convention a shell uses for
  `$?` after a signal-killed foreground job, not a bare "sandbox failed"
  error. Outer **passes that status through unchanged** rather than
  re-deriving it; a caller scripting against `playard`'s own exit code
  sees exactly what it would have seen running the agent directly.
- **`Ctrl-C` is handled by the kernel's normal process-group delivery,
  not by manual forwarding — picking one model, not both.** Nobody in
  this chain calls `setpgid`, so `playard`, PID 1, and the agent all stay
  in the terminal's one foreground process group by default inheritance.
  A `Ctrl-C` is delivered by the terminal driver to *every member of
  that group simultaneously* — the agent gets its own copy directly, it
  doesn't need `playard` to notice and relay it.
- **But outer must NOT just take the default disposition for
  `SIGINT`/`SIGQUIT` either — a real bug in a previous draft.** Claude
  Code treats `Ctrl-C` as "interrupt the current action, keep running,"
  not "exit." If outer keeps the default (terminate) disposition, *it*
  dies on the first `Ctrl-C` even though the agent survives it and keeps
  going — the shell, which is only watching its direct child (outer),
  reclaims the terminal the moment outer exits, and now the shell and
  the still-running agent are both reading the same TTY. The fix is for
  outer to install an actual **no-op signal handler** for
  `SIGINT`/`SIGQUIT` — explicitly **not `SIG_IGN`**. The two are not
  interchangeable here: `SIG_IGN` is one of the two dispositions that
  survive `execve` (the kernel resets a custom handler to default across
  exec, since a code address from the old program is meaningless in the
  new one, but it preserves `SIG_IGN` specifically). If outer used
  `SIG_IGN`, that disposition would ride all the way through PID 1's
  own eventual exec of the agent — the agent would never see `SIGINT` at
  all, not "miss" it, the kernel would just discard it before the
  agent's own signal-handling code ever runs. A real (empty) handler
  function resets to default on exec, so the agent starts with a clean
  slate exactly as if nothing upstream had touched the disposition.
- **PID 1 needs no `SIGINT`/`SIGQUIT` handler of its own, and that's not
  an oversight — it's a different mechanism entirely.** Per
  `pid_namespaces(7)`, the PID 1 of *any* namespace is immune by default
  to signals with default disposition unless it installs its own
  handler — the kernel's own protection against a namespace accidentally
  dying from an unhandled signal. PID 1 gets this for free; outer, being
  a normal process in the *host's* PID namespace, doesn't get it for
  free and needs the explicit handler above to achieve the same effect.
- **Non-TTY signals (`SIGTERM`, `SIGHUP`) take a different path, because
  the kernel doesn't deliver them group-wide the way terminal-generated
  signals are.** `kill <pid>` (from a process manager, or a user who
  found `playard`'s pid) targets one specific pid, not the process
  group — and it's outer's pid that's externally visible/expected (same
  pid the shell's job control already tracks), not the agent's, which
  additionally lives inside its own PID namespace and has no externally
  meaningful pid at all from outside it. So outer installs a handler
  that, on receiving `SIGTERM`/`SIGHUP`, forwards that same signal to
  PID 1, which forwards it again to the agent — one relay hop per link
  in the chain, rather than outer needing direct knowledge of the
  agent's pid.
- **`PR_SET_PDEATHSIG(SIGKILL)`, set by PID 1 relative to outer** (§7.1
  step 2) — so the sandbox can never outlive the outer process, even if
  outer is killed uncleanly (`kill -9`, a crash) with no chance to relay
  anything. This composes with what's already true rather than needing
  a second mechanism for the agent specifically: PID 1 dying already
  tears down the whole PID namespace (the original reason a dedicated
  PID 1 exists at all — §7.1), so PID 1 being `SIGKILL`'d by its own
  `PDEATHSIG` takes the agent with it for free.

## 8. `playard ps` — no central registry needed

Each helper writes `/run/playard/sessions/<id>.json` (pid, cgroup path,
profile, start time) on start, removes it on exit. `playard ps` lists
that directory and checks liveness. Standard pattern for "list my running
things" without a coordinator process (same idea `tmux`/`direnv` use).

## 9. Audit events

Structured events (Landlock denial, seccomp denial, network allow/deny,
resource-limit hit) are written by the helper to a durable, shared,
append-only store — not a throwaway per-session-only log — keyed by a
stable **agent identity** (`(command, profile)` for now), not just the
ephemeral session id. This is what makes `playard logs <session>` *and*
future cross-session/historical analysis (§4.2) both possible without a
redesign: the identity and durability choices are made now; the consumer
(a `playard audit report` command, or later an optional collector) is
free to be added or changed independently.

## 10. Crate layout

End state (from M2 onward, once eBPF and file capabilities actually
enter the picture):

```
playard/
  Cargo.toml                  # workspace
  design.md
  crates/
    playard-cli/               # `playard` binary — unprivileged, arg/profile parsing, execs helper
    playard-helper/             # `playard-helper` binary — carries file capabilities; all the work in §7
    playard-common/               # shared types: profile schema, audit event schema
    playard-ebpf/                 # aya-ebpf kernel-side network-filter program
```

Not meant to be scaffolded all at once. Before M2, there's no privilege
split to justify a separate helper binary, so M0/M1 only need
`playard-cli` (does everything, including the §5.1/§5.2 sandboxing in
M1 — unprivileged, so nothing stops the CLI from doing it directly) and
`playard-common` (the YAML profile types from §6, needed from M0 on since
that's the milestone that proves profile parsing). `playard-helper`
appears when M2 introduces real file capabilities and the CLI starts
`exec`ing into something privileged instead of doing the work itself;
`playard-ebpf` appears alongside it, once there's an eBPF program to
write. Growing into the full layout, not starting from it.

M1's PID 1 (§7.1) is **not** a second binary, and not even a re-exec of
the same one — `clone()` gives outer a child that's already running the
exact same compiled code, just on the other side of the same syscall
return (the way `fork()` always has two returns). No arg0/subcommand
trick, no re-entry, no second binary to maintain: the PID 1 logic is
just another function in `playard-cli`, reached by branching on which
side of `clone()`'s return a given execution is on.

Key dependencies (tentative): `aya`/`aya-ebpf`/`aya-log` (eBPF),
`landlock` (Landlock ruleset builder), `libseccomp` (seccomp, §5.2), `nix` (namespaces, mount syscalls, cgroup fd/file
handling), `serde`/`serde_yaml` (profile parsing), `clap` (CLI),
`tracing` (logging), `notify` or raw `inotify` (profile file watching).

## 11. Rough milestones

1. **M0** — workspace scaffold, YAML profile parsing, no enforcement:
   `playard -- <cmd>` just execs the command. Proves the CLI UX and
   profile model.
2. **M1** — namespaces (including a minimal root) + Landlock + seccomp,
   no eBPF, no cgroups, no file capabilities. All three mechanisms are
   unprivileged by design (§5.1, §5.5) — **no `sudo` anywhere in M1**,
   just a normal binary run as
   yourself. Network is not yet filtered by policy; the sandboxed
   process's fresh `NEWNET` namespace simply has no veth/resolver wired
   up yet, so it ends up with isolated loopback only and zero *IP*
   network connectivity — a fail-closed side effect of what's not built
   yet, not a feature. That's IP connectivity specifically, though, not
   "nothing is reachable": pathname UNIX sockets (`docker.sock`,
   `ssh-agent`) are a wholly separate vector that the network namespace
   does nothing about at all — closing those is the minimal root's job
   (§5.1, §5.7), not the netns's. Useful and shippable on its own
   regardless.
3. **M2** — `playard-helper` with real file capabilities, cgroup creation,
   eBPF network filtering, bpffs pinning.
4. **M3** — hot-reload: profile file watching, live network/resource map
   updates, `playard restart` for fs/syscall changes.
5. **M4** — audit event store + `playard ps`/`logs`.
6. **M5 (optional, only if it turns out to be interesting)** — the
   unprivileged cross-session collector from §4.2.

## 12. M1 acceptance tests

M1 is done when all of these pass, with the default profile from §6:

**Positive — the sandbox has to still be usable, not just restrictive:**
- `bash`, `git status`, `git commit`, and `cargo build` all work inside
  the sandbox. The `cargo build` case uses a test project with vendored
  or pre-fetched dependencies (`cargo vendor`, or a pre-populated
  `~/.cargo/registry`) — M1 has no network at all (§11), so fetching a
  new dependency live is expected to fail regardless of filesystem
  permissions, and the test has to not accidentally be testing that.
- Exit codes propagate correctly: `exit 3` → `3`; `kill -TERM` sent
  directly to `playard`'s own pid → relayed down the chain, agent sees
  `SIGTERM`, exits `143` (per §7.3's `128 + N` and the relay mechanism).
- `Ctrl-C` while the agent is actively handling `SIGINT` itself (as
  Claude Code does — "interrupt the current action," not exit): the
  agent keeps running, and `playard` stays in the foreground the whole
  time — the terminal is never handed back to the shell mid-session.
  This is the specific regression §7.3's no-op-handler-not-`SIG_IGN`
  fix prevents.

**Escape attempts — every one of these has to fail:**
- Reading `~/.ssh/id_*` or `~/.aws/credentials`.
- Seeing any path the profile doesn't list, or reaching the host's
  original root, including through a directory that was open when playard
  started, with and without a `landlock` section.
- Reading a `maskedPaths` entry inside an exposed one, including when playard is
  started from that path or from inside it.
- Seeing the host's `/tmp` by starting playard in `/tmp`.
- Writing or truncating a file outside cwd, including under a
  `readonlyPaths` entry, with and without a `landlock` section: the
  read-only mount has to be enough by itself.
- Starting with an `abi` newer than the kernel's, which has to be an
  error rather than partial enforcement.
- Modifying the profile file, or anything under `~/.config/playard`,
  from a cwd that's supposed to be refused at startup under §5.6's
  generalized ancestor check — including the `cwd == $HOME` and
  `cwd == /` cases specifically, to confirm the single general rule
  actually subsumes both rather than needing separate handling.
- Connecting to `/var/run/docker.sock` or `$SSH_AUTH_SOCK` (§5.7) — both
  must be unreachable (absent, not merely access-denied).
- A process started with the full, un-filtered host environment
  checked beforehand must **not** see `SSH_AUTH_SOCK`, `DBUS_*`,
  `AWS_*`, or `GITHUB_TOKEN` once inside the sandbox (§5.7's allow-list).
- `ioctl(fd, TIOCSTI, ...)` on the terminal.
- `unshare(CLONE_NEWUSER)`, `clone(CLONE_NEWNS)`, and `clone3` with
  namespace flags (§5.2's `ENOSYS`-for-`clone3` fix specifically).
- `ptrace(PTRACE_ATTACH)` on any process.
- `io_uring_setup`.
- Any outbound TCP/UDP connection — the netns has loopback only in M1
  (§11), nothing else should be reachable.
- Spawning many children after the first child exits — this is the
  specific regression §7.1's PID-1 fix prevents (without it, the PID
  namespace dies with its first process and further forks fail with
  `ENOMEM`).

## 13. Postponed (explicitly — not forgotten, not blocking)

- **Default profile tuning for Claude Code** — ship a reasonable starting
  `mounts`/`landlock`/`seccomp` list, refine empirically from actual denials
  hit while using it, not pre-validated against a clean-room audit.
  Specific likely gaps to check during that empirical pass, named now
  so they're not forgotten: `/etc/alternatives`, `/etc/hosts`,
  `/dev/shm`, and cargo's lock files under `$CARGO_HOME` — resolve via
  the §12 acceptance tests actually failing, not by guessing more paths
  in advance.
- **Force-closing already-open sockets on network revoke** — v1 only
  blocks new connects; needs `bpf_sock_destroy()`/`SOCK_DESTROY` netlink
  to go further, not implemented now.
- **`maskedPaths` can't be applied to a regular file, only a directory** —
  the mechanism is an empty tmpfs over-mount (§5.1), and tmpfs can only
  mount onto a directory. M1's own default profile never hits this
  (every current `maskedPaths` entry is a directory), but a future profile
  trying to hide a single file would simply fail the mount. Needs a
  different mechanism for that case (e.g. bind-mounting an empty file
  over it) before `maskedPaths` can be called general-purpose.
- **TTY/job-control polish, beyond the M1 `TIOCSTI` denial (§5.2)** —
  `setsid()` + `TIOCSCTTY` to take the controlling terminal properly,
  `SIGWINCH` forwarding, and eventually a dedicated pty allocated and
  proxied by the parent process, which would close the terminal-sharing
  risk more thoroughly than denying specific `ioctl` request codes does.
  Implement the straightforward version first, fix edge cases if they
  show up rather than spiking it in the abstract.
- **First-run `setcap` UX** — manual documented step, no installer/polkit
  flow.
- **Write-then-execute-outside persistence** (§3's named gap) — a path
  the agent can write *during* a sandboxed session, later executed with
  full, unsandboxed privilege by something that trusts it: `.git/hooks`,
  `core.hooksPath`/`core.fsmonitor` in `.git/config`, a hook mechanism
  in `~/.claude/settings.json` if one exists, a project's `.envrc`
  (auto-run by `direnv` just from `cd`-ing into the directory, no agent
  invocation needed at all). Out of M1's threat model on purpose — M1
  confines the *session*, not what the session leaves behind for later.
  A real fix fits the existing framework without new mechanisms: a
  read-only bind mount over the specific sensitive subpaths of an
  otherwise-writable directory (`.git/hooks`, `.git/config` read-only
  even though the rest of the repo is rw), plus a sandbox-specific
  `CARGO_HOME`/config dir instead of sharing the user's real `~/.cargo`
  wholesale, so a compromised cache can't poison anything the sandbox
  doesn't own. Not built now.
- **The profile check (§5.6) with `abi` 1 or 2** — a read-write mount is
  accepted when Landlock forbids changes there, but those versions don't
  cover `truncate(2)`, so the agent could still truncate its profile. Not
  worth handling until someone needs such an `abi`.
- **The rest of landlock-policy's structure** — `abi.*` right groups,
  `netPort` (TCP bind/connect by port), scopes (abstract unix sockets,
  signals) and `ruleset` exclusions. Purely additive to the `landlock`
  section.
- **Optional collector (§4.2)** — not built unless cross-session live
  correlation turns out to be worth it.
