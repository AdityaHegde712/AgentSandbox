# Track B (Nitish): OS Security and Rust Launcher

**Owner:** Nitish Kumar
**Design and shared contracts:** [Design_Doc_Final.md](Design_Doc_Final.md)
**Don't edit:** `scripts/`, `src/`, `probes/`, Track A's tests (Track A)

Items marked **PROPOSED** need Aditya's OK.

## Ownership (both tracks)

Same table as design doc section 10. Rows marked **PROPOSED** need Aditya's OK.

| Item | Owner | Path | Status |
|---|---|---|---|
| Rust launcher: tiny init, namespaces, all walls | Nitish | `launcher/` | Agreed; namespaces **PROPOSED** |
| Containment and execution-control tests | Nitish | `tests/launcher/` | **PROPOSED** path |
| AppArmor profile file | Nitish | `launcher/apparmor/` | **PROPOSED** |
| Setup check | Aditya | `scripts/env_check.sh` | **PROPOSED** (PR #5) |
| VM setup: sandbox user, decoy secret, loading the AppArmor profile | Aditya | `scripts/vm_setup.sh` | **PROPOSED** |
| Gate | Aditya | `src/gate/` | Agreed |
| eBPF tracer | Aditya | `src/tracer/` | Agreed |
| Attack probes and evaluator | Aditya | `probes/`, `src/eval/`, `tests/` | Agreed |
| Full run: gate, launcher, tracer, including the PID handoff pipes | Aditya | `src/` | **PROPOSED** |
| Docker benchmark | Aditya | `src/bench/` | Agreed |
| Benchmark report summary | Both | `docs/BENCHMARK_REPORT.md` | Agreed |

## Tasks

### 1. Rust launcher (`launcher/`), branch `feat/rust-launcher`
Build in this order, testing each step before the next:

- [ ] **Run, capture, kill:** `fork`, `setsid`, fds, clean environment, `execve`, error pipe, timeout, `waitpid`, output to files, output cap, Run Result JSON
- [ ] **Resource limits:** `setrlimit`
- [ ] **File limits:** `no_new_privs` and Landlock
- [ ] **System calls:** seccomp deny list
- [ ] **Network:** Landlock TCP deny; seccomp allows only plain TCP stream sockets for `AF_INET` / `AF_INET6`
- [ ] **PROPOSED, namespaces:** `clone` with user, PID and network namespaces, user mapping (non-zero user), tiny init, status pipe
- [ ] **PROPOSED, deny list:** `unshare`, `setns`, `clone` namespace flags; `clone3` returns `ENOSYS`
- [ ] Command line, exit codes and output rules: design doc 5.7
- [ ] **PROPOSED:** tracer handoff, `--pid-fd` and `--go-fd` (design doc 6.5)

### 2. AppArmor profile (`launcher/apparmor/`) — PROPOSED
- [ ] Profile granting `userns` to the launcher's path only (design doc 5.6); Track A's `vm_setup.sh` loads it

### 3. Tests (`tests/launcher/`), same branch
- [ ] Allowed: write inside the workspace
- [ ] Denied: write outside it or to `/usr/lib`, read the decoy secret, TCP connect, `169.254.169.254`, UDP/DNS send, raw and MPTCP sockets, `ptrace`, `mount`, `unshare`, `setns`
- [ ] Controlled: infinite loop, `sleep`, fork bomb, memory bomb, huge file, open files, output flood, inherited fd, `os.environ`, `input()`, setuid program, grandchild ignoring `SIGTERM` or calling `setsid()`
- [ ] Namespaces: cannot signal outside processes, only loopback visible, orphans reaped
- [ ] Fail closed: a failed setup step exits `125` and runs nothing

## Done when
- [ ] `cargo build --release` succeeds and the launcher emits valid Run Result JSON
- [ ] All tests above pass on the Ubuntu 24.04 VM

## Needs from Track A
`env_check.sh` passing, the sandbox user, the decoy secret and the AppArmor profile loaded by `vm_setup.sh`.

## To verify on the VM
- [ ] Landlock and seccomp still return `EACCES` and `EPERM` with the network namespace on
- [ ] `RLIMIT_NPROC` behaves as expected inside a user namespace

## Learning checklist
- [x] Processes, `fork`/`exec`, fds, signals, process groups
- [x] Landlock
- [x] `setrlimit`, seccomp
- [x] PID and user namespaces
- [ ] Network namespaces
- [ ] cgroups (for v0.2)

## Parked questions
- What could code change in `/usr/bin` and `/usr/lib` if it could write there?

## Rules
Branch off `dev`, rebase on `origin/dev`, open PRs against `dev` with test output, agents don't merge. Conventional commits. Never weaken policy on an error. Never read or commit `.env` files.
