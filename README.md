# Playard

A lightweight Linux sandbox for running commands under a declarative YAML policy, with a simple CLI interface.

Playard wraps an arbitrary command (such as an AI coding agent, build tool, or untrusted script) while keeping the terminal experience invisible — stdin/stdout/stderr, exit codes, and job control behave as if the command weren't sandboxed, until it tries something the policy forbids.

```sh
playard -- <command> [args...]
playard --profile strict.yaml -- bash
```

> **Status:** Early work in progress (implementing M1). Not yet ready to rely on for security.

## Overview

Playard confines a command and its entire subprocess tree using native Linux primitives — no container images, no VM, and no standing root daemon:

- **Namespaces + minimal root (`pivot_root`):** runs the command in isolated `user`, `pid`, `mnt`, `net`, `ipc`, and `uts` namespaces under a dedicated PID 1, exposing only the paths listed in the profile.
- **Landlock:** second, independent layer enforcing filesystem read/write access.
- **seccomp-bpf:** default-deny syscall allow-list via built-in presets (starting with `coding-agent`).
- **Declarative YAML profiles:** split into `static` rules (filesystem, syscalls, environment — fixed for the session) and `dynamic` rules (network allow-list and cgroup v2 resource limits — planned for live reload in M2/M3).

See [design.md](design.md) for the full architecture, threat model, and milestone plan, and [profiles/default.yaml](profiles/default.yaml) for the built-in default profile.

## Current Progress

- **M0 (done):** CLI argument parsing and typed YAML profile schema (`playard-common`).
- **M1 (in progress):** Unprivileged local sandbox — namespaces, dedicated PID 1, mount isolation, Landlock, seccomp, environment filtering, and signal handling. No `sudo` required; outbound IP networking is disabled by default (`lo` only).
- **M2+ (planned):** Per-session privileged helper with cgroup v2 limits, eBPF network allow-listing with a stub DNS resolver, live profile reload, and audit logging.

## Requirements

- Linux kernel ≥ 6.1 with unprivileged user namespaces enabled
- Rust toolchain (Edition 2024)

## Building and Running

```sh
cargo build
cargo test
cargo run -- -- sh -c 'id; echo "pid=$$"'
```

To test with a custom profile:

```sh
cargo run -- --profile profiles/default.yaml -- sh -c 'ls -la'
```

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
