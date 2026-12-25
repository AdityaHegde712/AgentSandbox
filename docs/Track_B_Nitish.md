# Track B: OS Security and Rust Launcher

**Owner:** Nitish Kumar
**Design and shared contracts:** [Design_Doc_Unified_v0.1.md](Design_Doc_Unified_v0.1.md)
**Don't edit:** `src/gate/`, `src/tracer/`, `probes/`, `src/bench/` (Track A)

## Tasks

### 1. Environment check (`scripts/env_check.sh`), branch `chore/env-check`
- [ ] Kernel and Landlock ABI (minimum: see P2 in the design doc)
- [ ] seccomp support
- [ ] `bpftrace`, `bpftool`, `rustc`, `cargo`, `docker`
- [ ] Exit non-zero with a clear message when a check fails

### 2. Rust launcher (`launcher/`), branch `feat/rust-launcher`
Build in this order, testing each step before the next:

- [ ] **Run, capture, kill:** `fork`, `setsid`, fds, clean environment, `execve`, timeout, `waitpid`, output cap, Run Result JSON
- [ ] **Resource limits:** `setrlimit`
- [ ] **File limits:** `no_new_privs` and Landlock
- [ ] **System calls:** seccomp deny list
- [ ] **Network:** Landlock TCP deny, seccomp for non-TCP sockets
- [ ] Command line: `--policy <file> -- <command> [args...]`
- [ ] Hand the child PID to the tracer (agree the format with Track A, 6.5)

### 3. Tests (`tests/`), same branch
- [ ] Allowed: write inside the workspace
- [ ] Denied: write outside it, read `~/.ssh`, TCP connect, UDP/DNS send, `ptrace`
- [ ] Controlled: infinite loop, fork bomb, memory bomb, huge file, output flood, inherited fd, `os.environ`, grandchild ignoring `SIGTERM`

## Done when
- [ ] `env_check.sh` passes on the Ubuntu 24.04 VM
- [ ] `cargo build --release` succeeds and the launcher emits valid Run Result JSON
- [ ] All tests above pass

## Learning checklist
- [x] Processes, `fork`/`exec`, fds, signals, process groups
- [x] Landlock
- [ ] cgroups (for v0.2), then namespaces (for proposal P3)
- [ ] `setrlimit`, seccomp

## Parked questions
- What could code change in `/usr/bin` and `/usr/lib` if it could write there?
- How does a grandchild leave the process group, and how do cgroups catch it?

## Rules
Branch off `dev`, rebase on `origin/dev`, open PRs against `dev` with test output, agents don't merge. Conventional commits. Never weaken policy on an error. Never read or commit `.env` files.
