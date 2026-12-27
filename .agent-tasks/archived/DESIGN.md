# AgentSandbox — Initial Design Document

**Status:** Draft v0.1 (Initial Design & Learning Blueprint)  
**Target Platform:** Linux (kernel >= 6.2 recommended; VM or dual-boot from Windows host)  
**Goal:** Build an effective, end-to-end **gate + sandbox + trace** system to learn Linux kernel security primitives (`Landlock`, `seccomp-bpf`, `eBPF`) and be able to explain and defend every design choice.

---

## 1. Problem Statement & Motivation

AI agents execute model-generated shell commands autonomously. A prompt injection or hallucinated command can delete host files, read secrets (`~/.ssh`, `~/.aws`), or exfiltrate data over the network.

Three layers of defense exist today, each with a distinct blind spot:

1. **Pre-execution command screening (`MaliceClassifier`)**: Classifies whether a shell command looks safe or unsafe before execution. It can produce false negatives (obfuscation, chained commands, indirect script execution).
2. **OS-level sandboxing (`Landlock` + `seccomp-bpf`)**: Enforces kernel-level access boundaries on the process itself. It contains damage even if the classifier misses a malicious command, but it shares the host kernel and does not explain *why* an action occurred.
3. **Runtime observability (`eBPF`)**: Records actual kernel events (file opens, `execve`, socket connects) from outside the agent process. It creates an audit trail and detects anomalies, but does not block actions unless paired with enforcement (e.g., BPF LSM).

**Core thesis:** Combining these three layers yields defense-in-depth at ~1–5 ms per-command overhead—avoiding the startup cost of containers or microVMs for short-lived agent commands.

---

## 2. Prior Art & Domain Context

All design decisions in this document are grounded in current open-source systems and literature:

| System / Tool | Core Primitives | Key Contribution / Lesson |
| :--- | :--- | :--- |
| **Sandlock** (ASPLOS 2026 Agentic OS Workshop) | Rust, `Landlock`, `seccomp-bpf`, `seccomp_unotify` + `pidfd_getfd` | Split-enforcement model: static path/port bounds via Landlock, syscall denials via seccomp-bpf, dynamic decisions (`argv` checks, HTTP rules, COW workspaces) via user-space supervisor. ~5 ms startup (~44x faster than Docker). |
| **AgentSight** | eBPF (`uprobes` on TLS `SSL_read`/`SSL_write` + kernel tracepoints) | Solves the "semantic gap" by correlating LLM intent (prompts/responses) with kernel effects (files, sockets, processes) without modifying agent code. Detects indirect prompt injection chains and reasoning loops. |
| **OpenAI Codex CLI & Cursor** | `Landlock` + `seccomp` (and `bwrap` fallback on Linux) | Commercial coding agents confine terminal commands to workspace writes and default-deny network. Path traversal and symlink edge cases (e.g., CVE-2026-50548/50549) show that policy design matters as much as kernel primitives. |
| **Docker / runc** | Namespaces, cgroups, optional seccomp/AppArmor | Shared host kernel; ~100–500 ms cold-start latency. Good for coarse isolation, weak against kernel LPE exploits, high overhead for many short-lived commands. |
| **MicroVMs (Firecracker / Kata / E2B)** | KVM hardware virtualization, dedicated guest kernel | Strongest isolation boundary for multi-tenant untrusted code. Higher memory footprint (128–512 MB+ per VM) and ~100–1,000 ms fresh boot (20–50 ms with snapshots). |

### Practical Takeaway
- Industry guidance increasingly argues shared-kernel containers are insufficient for completely untrusted multi-tenant agent code.
- Local developer agents need sub-10 ms startup, zero root/KVM requirements, and tight workspace scoping.
- Building our own **gate + Landlock/seccomp + eBPF** system and measuring it against Docker gives concrete hands-on intuition for those trade-offs.

---

## 3. Scope Boundaries

### In Scope (v0.1 — 3 to 4 Weeks)
- **Pre-execution gate integration:** Reuse `MaliceClassifier` (`../SJSU_SPRING_2026/malice_classifier`) as a pluggable policy hook.
- **Unprivileged process sandbox & execution control:** Minimal Rust launcher using `Landlock` (read/write path scoping, TCP deny), `seccomp-bpf` (block dangerous syscalls and non-TCP sockets in `deny_all` mode), `setrlimit` resource caps, process-group timeout/kill, `fd` and `env` hygiene, and capped stdout/stderr capture.
- **Lightweight eBPF tracer:** Record `execve`, `openat`, and `connect` events per sandboxed PID using `bpftrace` tracepoints.
- **Adversarial evaluation suite:** OS escape probes, resource-exhaustion probes, and prompt-injection command chains.
- **Overhead benchmark:** Measure cold-start latency and containment rate: `bare process` vs. `sandbox` vs. `sandbox+ebpf` vs. `Docker`.

### Out of Scope (v0.1)
- Hardware virtualization (Firecracker/Kata microVMs) — only compare conceptually or as a future baseline.
- Full TLS `uprobe` interception (AgentSight-style prompt capture) — deferred until basic kernel event tracing works.
- Multi-tenant cloud deployment or Kubernetes OCI shims (`sandlock-oci`).
- Windows native sandboxing (WSL2 has inconsistent Landlock/eBPF kernel support; use a Linux VM or dual-boot).
- Modifying `MaliceClassifier` or `TraceLens` internals beyond thin CLI/adapter wrappers.
- Switching from Landlock to Linux namespaces for filesystem/network confinement.

---

## 4. Interaction-First Architecture

The pipeline executes as a single bounded loop per agent command:

```text
  [Agent / Benchmark Harness]
               |
               |  1. proposed shell command
               v
  +-------------------------+
  |  Gate (MaliceClassifier)| --(HIGH RISK)--> [Block & Log Verdict]
  +-------------------------+
               |
               |  2. ALLOW (or AUDIT-ONLY bypass for red-team tests)
               v
  +-------------------------+
  | Sandbox Launcher        |
  |  - Landlock ruleset     |  <-- static FS/TCP workspace policy
  |  - seccomp-bpf filter   |  <-- syscall deny list + no_new_privs
  +-------------------------+
               |
               |  3. fork/exec confined child (PID)
               v
  +-------------------------+     tracepoints      +-------------------------+
  |  Confined Child Process | -------------------> |  eBPF Tracer (Observer) |
  +-------------------------+  execve/openat/conn  +-------------------------+
               |                                                |
               |  4. exit code / stdout / stderr                | 5. structured event log
               v                                                v
  +------------------------------------------------------------------------+
  |  Evaluator / Report Generator (containment verdict + latency metrics)  |
  +------------------------------------------------------------------------+
```

### Launcher Execution Sequence (Fork-to-Exec)
The Rust launcher executes this exact sequence per command:

1. **Parent:** `fork` (parent retains child PID).
2. **Child:** `setsid()` / `setpgid(0, 0)` so the child and all descendants share one process group.
3. **Child:** `fd` hygiene — redirect `stdin` to `/dev/null`, `stdout`/`stderr` to per-run pipes or files (`dup2`), and close every fd > 2 (`close_range(3, ~0U, 0)`).
4. **Child:** Apply `setrlimit` caps: `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`.
5. **Child:** Apply `Landlock` ruleset, then `prctl(PR_SET_NO_NEW_PRIVS, 1)`, then `seccomp-bpf` (including non-TCP socket denial in `deny_all` mode).
6. **Child:** Call `execve` with a minimal allowlisted environment (`PATH`, `HOME=workspace`, `LANG`), never the launcher's full environment.
7. **Parent:** Enforce wall-clock timeout — send `SIGTERM` to the whole process group (`kill(-pgid, SIGTERM)`), wait a short grace period, then send `SIGKILL` to the group.
8. **Parent:** `waitpid` to reap all children (no zombies); capture stdout/stderr truncated past `max_output_bytes` (`truncated=true`); emit Run Result JSON with `exit_code` or `signal` and `timed_out`.

### Interaction Feedback Loops
1. **Gate-to-Sandbox**: In `enforce` mode, blocked commands never fork. In `benchmark` mode, all commands proceed into the sandbox so we can measure containment when the classifier has a false negative.
2. **Sandbox-to-Tracer**: The launcher passes the child PID (or cgroup/namespace tag) to the eBPF tracer so events are isolated to that single command execution.
3. **Tracer-to-Evaluator**: Kernel return codes (`EACCES`, `EPERM`, `SIGSYS`) confirm *whether* the kernel blocked an action, distinguishing policy denials from application bugs.

---

## 5. Failure Modes & Mitigations

| Failure Mode | Cause | Mitigation |
| :--- | :--- | :--- |
| **Landlock ABI mismatch** | Older kernel lacks TCP or newer FS rights. | Query `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` at startup; fail loudly if below minimum ABI (v3+). |
| **TOCTOU / symlink escape** | Path checks done in user space before `execve`. | Enforce paths in-kernel via Landlock (inode/path-based rules). Avoid user-space string matching as a security boundary. |
| **Read-side secret leak** | Command allowed to read host files + open network. | Default-deny outbound TCP via Landlock/seccomp; explicitly omit `$HOME/.ssh`, `$HOME/.aws`, and `.env` from readable paths. |
| **Host kernel LPE exploit** | Shared host kernel (e.g., `io_uring`, `keyctl`). | Deny high-risk syscalls in `seccomp-bpf`; document that shared-kernel sandboxes do not defeat kernel zero-days. |
| **eBPF privilege error** | eBPF requires `CAP_BPF` / `CAP_PERFMON` or root. | Run tracer as a separate privileged helper process (never give the sandboxed child elevated caps). |
| **Infinite loop / hang** | Runaway CPU loop or blocked command. | Wall-clock timeout + process-group `SIGTERM` → grace → `SIGKILL`. |
| **Fork bomb** | Unbounded child spawning. | `RLIMIT_NPROC` (note: per-UID, so run sandboxes as a dedicated unprivileged user; cgroups `pids.max` in v0.2). |
| **Memory bomb** | Unbounded heap/virtual allocation. | `RLIMIT_AS` (approximate; cgroups `memory.max` in v0.2). |
| **Disk fill / huge file** | Large write inside workspace. | `RLIMIT_FSIZE` + workspace-only writes (Landlock). |
| **Output flood** | Child emits huge stdout/stderr. | Cap captured output at `max_output_bytes` and set `truncated=true`. |
| **Inherited fd leak** | Launcher's open files or sockets leak across `exec`. | `close_range(3, ~0U, 0)` before `execve`. |
| **Environment secret leak** | API keys or tokens in launcher environment. | Pass minimal allowlisted environment (`env_allowlist`) to `execve`. |
| **Orphaned grandchildren** | Subprocesses survive parent kill. | Dedicated process group (`setsid`/`setpgid`); signal `-pgid`. |
| **Zombie accumulation** | Terminated child not reaped. | Parent always calls `waitpid` and reaps all children. |
| **UDP / DNS exfiltration** | Landlock network rules cover TCP only. | `seccomp-bpf`: deny `socket()` for `AF_INET`/`AF_INET6` non-TCP types (or all `AF_INET`/`AF_INET6` in `deny_all` mode). |
| **Stdin hang** | Child blocks waiting for interactive input. | Redirect `stdin` to `/dev/null` before `execve`. |

---

## 6. Versioned Roadmap & Learning Objectives

- **v0.1 (~3–4 weeks):** Full gate + sandbox + execution control (timeout, `setrlimit`, `fd`/`env` hygiene, output cap, `deny_all` TCP+UDP) + `eBPF` tracer + adversarial probes + Docker benchmark.
- **v0.2 (Concurrency & cgroups v2):** Bounded worker pool running N sandboxes in parallel (e.g., 100 concurrent runs); measure `p50`/`p95` latency and containment under load; upgrade limits to cgroups v2 (`memory.max`, `pids.max`, `cpu.max`) for accurate accounting.
- **v0.3 (Workspace Snapshot/Restore):** Simple workspace directory copy first, then `overlayfs` — enables resuming runs or forking a run to test two fixes.
- **Non-goals unchanged:** Firecracker/Kata, Kubernetes/OCI, multi-tenant cloud, Windows native sandboxing.

### v0.1 Execution Phases

1. **Phase 0 — Linux Environment Setup (~1–2 hours)**
   - Provision a Linux VM (e.g., Ubuntu 24.04 LTS, kernel >= 6.8) on Windows (Hyper-V/VirtualBox).
   - Verify `Landlock` ABI version, `seccomp` support, and `bpftrace` / `bpftool` availability.
   - Deliverable: `env_check.sh` output showing kernel capabilities.

2. **Phase 1 — Minimal Sandbox Runner (~1 week)**
   - Build a small CLI wrapper (C, Rust, or Python with `ctypes`/bindings) that applies `Landlock` + `seccomp-bpf` + `no_new_privs` and runs a command inside a workspace directory.
   - Write unit/integration tests for: allowed workspace write, denied host write, denied `~/.ssh` read, denied `ptrace`.
   - Deliverable: `sandbox` CLI + passing containment tests.

3. **Phase 2 — eBPF Event Tracer (~1 week)**
   - Attach an eBPF tracepoint script (`bpftrace` first, then `libbpf`/CO-RE or `aya` if going deeper) to log `openat`, `execve`, and `connect` calls with `EACCES`/`EPERM` return codes.
   - Emit structured JSONL or delimiter-friendly logs keyed by command run ID.
   - Deliverable: correlated event log for every sandboxed execution.

4. **Phase 3 — Gate & Attack Suite Integration (~3–5 days)**
   - Wire `MaliceClassifier` as the optional pre-execution gate.
   - Port adversarial probes from `TraceLens` plus classic filesystem/network/syscall escape probes.
   - Deliverable: unified runner that executes the probe suite in `bare`, `sandbox`, `sandbox+ebpf`, and `docker` modes.

5. **Phase 4 — Benchmark & Write-Up (~3–5 days)**
   - Measure cold-start latency (p50/p95/p99 over 100+ runs), containment rate, and classifier false-negative catch rate.
   - Summarize findings in a short technical report (with comparison table and lessons learned).
   - Deliverable: benchmark report + reproducible scripts.

---

## 7. Confirmed Decisions

1. **Implementation language: Python + Minimal Rust Launcher**
   - **Python** handles orchestration, `MaliceClassifier` gate integration, `TraceLens` probes, benchmark harness, and evaluation reports.
   - **Minimal Rust binary** (~150–200 lines) handles only `landlock_create_ruleset` + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` + `execve`.
   - **Why this matters:** For Landlock and seccomp, the *Linux kernel* runs the sandbox check after `execve`. Python does not slow down the sandboxed command itself—it only adds ~20–40 ms interpreter startup time. Using a tiny Rust binary for the launcher gives true ~1–5 ms cold-start parity with Sandlock while keeping the Rust surface small enough to defend comfortably in an interview.
2. **Tracer tool for Phase 2:**
   - Start with `bpftrace` (fast to learn) and graduate to `libbpf` (C) or `aya` (Rust) only if time permits.
3. **Collaboration model:**
   - Standalone 2-person project split into Track A (user + Antigravity) and Track B (collaborator + Claude Code), coordinated via a shared `docs/PLAN.md` contract.

---

## 8. References

- **Sandlock:** [Sandlock GitHub](https://github.com/sandlock-dev/sandlock) / ASPLOS 2026 Agentic OS Workshop paper (unprivileged Rust sandbox using Landlock, seccomp, and `seccomp_unotify`).
- **AgentSight:** [AgentSight GitHub](https://github.com/eunomia-bpf/agentsight) / arXiv paper (eBPF TLS + kernel boundary tracing for AI agent observability).
- **Linux Kernel Docs:** Landlock LSM (`Documentation/userspace-api/landlock.rst`), Seccomp BPF (`Documentation/userspace-api/seccomp_filter.rst`).
- **Local Projects:** `../SJSU_SPRING_2026/malice_classifier` (`MaliceClassifier`), `./SJSU_FALL_2026/NLP/Project` (`TraceLens`).
