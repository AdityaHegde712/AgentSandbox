# Architecture Decision Records (ADRs) — AgentSandbox

**Version:** v0.1

---

## ADR-001: Python Orchestration + Minimal Rust Launcher
- **Status:** Accepted (v0.1)
- **Context:** Full Rust increases interview risk for a team new to Rust; pure Python adds ~20–40 ms interpreter startup to cold-start benchmarks.
- **Decision:** Build orchestration, ML gate, tracer parser, and probes in Python. Build only the `Landlock` + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` + `execve` launcher in minimal Rust (~150–200 LOC).
- **Consequence:** Zero runtime overhead after `execve`, ~1–5 ms launcher cold start, and direct Python integration with `MaliceClassifier`.

## ADR-002: Default-Deny Outbound TCP in Sandbox Policy
- **Status:** Accepted (v0.1)
- **Context:** Prompt injection turns read-side access + outbound network into immediate data exfiltration.
- **Decision:** Set `network_mode: "deny_all_tcp"` as the only v0.1 network mode.
- **Consequence:** Blocks outbound exfiltration probes cleanly at the kernel layer; allowlist networking deferred to vNext.

## ADR-003: Feature-Based Branching in Full Git Workflow Mode
- **Status:** Accepted (v0.1)
- **Context:** Two collaborators work in parallel with distinct toolchains (Antigravity and Claude Code).
- **Decision:** Use Full mode (`main` canonical, `dev` integration, feature branches off `dev` named by feature prefix, never phase number). Agents never merge.
- **Consequence:** Clean parallel PR reviews into `dev` and clear commit history.

## ADR-004: Local Linux VM as Reference Platform
- **Status:** Accepted (v0.1)
- **Context:** Host machines run Windows; WSL2 has inconsistent Landlock ABI and eBPF tracepoint support.
- **Decision:** Target Ubuntu 24.04 LTS (kernel >= 6.8) inside Hyper-V or VirtualBox.
- **Consequence:** Predictable Landlock ABI >= 3, `seccomp`, and `bpftrace` support for reproducible benchmarks.

## ADR-005: Track Specialization Swap
- **Status:** Accepted (v0.1)
- **Context:** User prioritizes Agentic Security, ML, and Observability; Nitish owns OS Security and Systems.
- **Decision:** Track A owns `MaliceClassifier` adapter, `eBPF` tracer, Run Result parsing, and adversarial probes. Track B owns `env_check.sh`, Rust launcher, and Docker benchmark runner.
- **Consequence:** Both tracks integrate via frozen JSON/JSONL schemas in `.agent-tasks/PLAN.md`.

## ADR-006: Scope Extension to Execution Control
- **Status:** Accepted (v0.1)
- **Context:** File/syscall/network confinement alone does not stop runaway loops, resource exhaustion, output floods, leaked launcher fds, or leaked environment secrets.
- **Decision:** Extend v0.1 launcher scope to include wall-clock timeouts, `setrlimit` caps, `fd` hygiene (`close_range`, `/dev/null` stdin), `env_allowlist`, capped output capture, and `waitpid` reaping.
- **Consequence:** Adds minimal code inside the fork-to-exec path while keeping v0.1 at ~3–4 weeks.

## ADR-007: Landlock (Not Namespaces) for Filesystem/Network Confinement
- **Status:** Accepted (v0.1)
- **Context:** Mount/net namespaces add root/userns complexity and setup overhead unnecessary for a local developer sandbox.
- **Decision:** Keep Landlock as the primary filesystem and TCP confinement mechanism; do not switch to namespaces.
- **Consequence:** Unprivileged, simpler, and aligned with Sandlock and commercial CLI agents.

## ADR-008: `setrlimit` in v0.1, cgroups v2 Deferred to v0.2
- **Status:** Accepted (v0.1)
- **Context:** cgroups v2 gives accurate per-sandbox accounting (`memory.max`, `pids.max`, `cpu.max`) but requires delegation or root setup.
- **Decision:** Use `setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`) in v0.1 (KISS) and defer cgroups v2 to v0.2.
- **Consequence:** Zero root setup in v0.1; run sandboxes as a dedicated unprivileged UID so `RLIMIT_NPROC` is meaningful.

## ADR-009: Process-Group Kill (`SIGTERM` → Grace → `SIGKILL`) for Timeouts
- **Status:** Accepted (v0.1)
- **Context:** Killing only the direct child PID leaves orphaned grandchildren running after a timeout.
- **Decision:** Place the child in its own process group (`setsid`/`setpgid(0, 0)`) and send `SIGTERM`, wait `kill_grace_s`, then send `SIGKILL` to `-pgid`.
- **Consequence:** Ensures clean termination of the entire process tree and prevents zombies via parent `waitpid`.

## ADR-010: Seccomp Rule for Non-TCP Sockets to Close Landlock's UDP Gap
- **Status:** Accepted (v0.1)
- **Context:** Landlock network rules govern TCP ports only, leaving UDP/DNS and raw sockets unrestricted.
- **Decision:** In `network_mode: "deny_all"`, use `seccomp-bpf` to deny `socket()` for `AF_INET`/`AF_INET6` non-TCP types (or all `AF_INET`/`AF_INET6`).
- **Consequence:** Closes UDP/DNS exfiltration without requiring network namespaces.

## ADR-011: Rebalance `feat/docker-benchmark` to Track A
- **Status:** Accepted (v0.1)
- **Context:** Track B's scope expanded with execution-control items (`setrlimit`, `fd`/`env` hygiene, process-group timeout/kill, `waitpid`, output cap).
- **Decision:** Move `feat/docker-benchmark` (`src/bench/`) to Track A so Track B stays focused on `chore/env-check` and `feat/rust-launcher`.
- **Consequence:** Balanced workload across both tracks; evaluation and benchmarking live together in Track A.

## ADR-012: Accept Final Design Doc (Additive Namespaces, Decoy Secret, Two-Pipe Handoff)
- **Status:** Accepted (Final)
- **Context:** `Design_Doc_Final.md`, `Track_A_Aditya_Final.md`, and `Track_B_Nitish_Final.md` reconcile Track A and Track B with a unified v0.1 contract.
- **Decision:** Accept additive user, PID, and network namespaces on top of Landlock (with targeted AppArmor `userns` profile for Ubuntu 24.04), `unshare`/`setns`/namespace-`clone` seccomp denials, `clone3` returning `ENOSYS`, `no_new_privs` before Landlock (ABI >= 4), `--run-id`, two-pipe `--pid-fd`/`--go-fd` tracer handoff, decoy secret path (replacing `/etc/shadow`), `scripts/env_check.sh`, and `scripts/vm_setup.sh` under Track A. Supersedes ADR-007's exclusion of PID/user/net namespaces; mount namespace remains out of scope.
- **Consequence:** Active planning docs live in `.agent-tasks/`; all prior deprecated design/plan/track docs are archived under `.agent-tasks/archived/`.
