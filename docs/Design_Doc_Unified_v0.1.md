# AgentSandbox: Unified Design Doc

**Authors:** Aditya Hegde (Track A), Nitish Kumar (Track B)
**Status:** Draft v0.1, needs both owners' review (see [section 10](#10-changes-that-need-both-owners-ok))
**Last updated:** December 24, 2026

Task lists: [Track A](Track_A_Aditya.md) · [Track B](Track_B_Nitish.md). Shared contracts live only in this file.

---

## 1. Problem

AI agents run code and shell commands that nobody has checked. A prompt injection or a hallucinated command can delete host files, read secrets (`~/.ssh`, `~/.aws`) or send data over the network. The code has no powers of its own: it borrows the powers of the user who runs it.

Our system must **run the command, return the result and keep the host safe.**

### Three layers, each with a blind spot

| Layer | What it does | Blind spot |
|---|---|---|
| **Gate** (`MaliceClassifier`) | Screens a command before it runs | Misses obfuscated, chained or indirect commands |
| **Sandbox** (Landlock, seccomp, limits) | The kernel enforces what the process can do | Shares the host kernel; doesn't explain why something happened |
| **Tracer** (eBPF) | Records what the process actually did | Observes only; doesn't block |

**Core thesis:** the three together give defense in depth with a launcher overhead of about 1–5 ms (a target we will measure), without the start-up cost of containers or microVMs.

---

## 2. Prior art

| System | Primitives | Lesson for us |
|---|---|---|
| **Sandlock** | Rust, Landlock, seccomp-bpf, `seccomp_unotify` | Static rules in the kernel, dynamic decisions in a supervisor; about 5 ms start-up |
| **AgentSight** | eBPF on TLS and kernel tracepoints | Links the model's intent to kernel effects without changing the agent |
| **Codex CLI, Cursor** | Landlock and seccomp (`bwrap` fallback) | Policy design matters as much as the kernel primitive |
| **Docker / runc** | Namespaces, cgroups | Shared kernel, about 100–500 ms cold start |
| **Firecracker / Kata** | KVM, separate guest kernel | Strongest isolation, higher memory and boot cost |

---

## 3. Scope (v0.1, 3–4 weeks)

**In scope**
- Gate adapter around `MaliceClassifier`
- Rust launcher: Landlock, seccomp-bpf, `setrlimit`, timeout and group kill, fd and environment hygiene, output cap
- eBPF tracer for `execve`, `openat`, `connect`
- Attack probes and containment tests
- Benchmark: `bare` vs. `sandbox` vs. `sandbox+ebpf` vs. `Docker`

**Out of scope**
- MicroVMs (compared on paper only)
- TLS `uprobe` prompt capture
- Multi-tenant cloud, Kubernetes, OCI
- Windows or WSL2 support
- Changing `MaliceClassifier` or `TraceLens` internals
- Linux namespaces for file or network confinement (see the proposal in [section 10](#10-changes-that-need-both-owners-ok))

**Platform:** Ubuntu 24.04 LTS VM (kernel ≥ 6.8) on Hyper-V or VirtualBox.

---

## 4. Architecture

| Role | What it is |
|---|---|
| **Agent** | The AI. Writes code, reads the result, tries again |
| **Launcher** | The trusted parent. Runs the code safely and returns the result |
| **Child** | The untrusted code |

```mermaid
flowchart TD
    A["Agent / benchmark harness"] -->|"command"| G["Gate (Track A)"]
    G -->|"block (enforce mode)"| V["Verdict logged, nothing runs"]
    G -->|"allow, or audit mode"| L["Launcher (Track B)<br/>fork"]
    L --> W["Child, before exec:<br/>group, fds, limits, Landlock, seccomp, clean env"]
    W -->|"execve"| C["Untrusted command"]
    C -.->|"kernel events"| T["eBPF tracer (Track A)"]
    C -->|"output, exit status"| L
    L -->|"Run Result JSON"| E["Evaluator (Track A)"]
    T -->|"Trace Event JSONL"| E
    E --> A
```

Between `fork` and `execve` the child is still our code, so it removes powers from itself. The limits survive `execve` and can only get stricter.

**Languages:** Python for gate, tracer parsing, probes and benchmark. A small Rust binary (about 150–200 lines) for the launcher.

---

## 5. Launcher design

### 5.1 Fork-to-exec sequence

| # | Who | Step | Why |
|---|---|---|---|
| 1 | Parent | `fork` | Parent keeps the child PID |
| 2 | Child | `setsid()` | One process group, so one signal reaches it and its descendants |
| 3 | Child | stdin → `/dev/null`; stdout, stderr → per-run files or pipes (`dup2`); `close_range(3, ~0U, 0)` | No input hang, no leaked fds |
| 4 | Child | `setrlimit`: CPU, AS, NPROC, FSIZE, NOFILE | Stops resource exhaustion |
| 5 | Child | `no_new_privs`, then Landlock, then seccomp | See below |
| 6 | Child | `execve` with an allowlisted environment (`PATH`, `LANG`, `HOME=workspace`) | No leaked API keys |
| 7 | Parent | After `timeout_s`: `SIGTERM` to the group, wait `kill_grace_s`, `SIGKILL` to the group | Ends runaway code |
| 8 | Parent | `waitpid`, cap output, print Run Result JSON | No zombies, no output flood |

**Order in step 5:** an unprivileged process must set `no_new_privs` before `landlock_restrict_self`, or the call fails with `EPERM`. seccomp goes last so it doesn't block the Landlock system calls.

**Fail closed:** if any step fails, never run the code with weaker protection.

**Pipes:** if output goes to pipes, the parent must drain them while it waits, or a chatty child fills the pipe and stalls.

### 5.2 File limits (Landlock)

Landlock attaches a list of allowed paths to the process. Everything else is denied. Access needs both the normal `rwx` check **and** Landlock to say yes.

| Paths | Access |
|---|---|
| The run's workspace | read, write |
| `/usr`, `/bin`, `/lib`, `/lib64` | read, execute |
| `/etc/ld.so.cache` | read |
| Everything else (`~/.ssh`, `~/.aws`, `.env`) | none |

### 5.3 Network limits

In `deny_all` mode:
- **TCP:** Landlock (needs ABI 4, kernel 6.7 or newer)
- **UDP and raw sockets:** seccomp denies non-TCP `AF_INET` / `AF_INET6` sockets, because Landlock's network rules cover TCP only

### 5.4 Signals: a known gap

Landlock at our minimum version does not restrict signals. The child can signal any process owned by the same user, including the launcher and other runs. Running the sandbox as a dedicated unprivileged user protects the developer's processes, but not one run from another. See [section 10](#10-changes-that-need-both-owners-ok).

---

## 6. Shared contracts

Changing any of these needs both owners' approval.

### 6.1 Policy JSON (harness → launcher)

```json
{
  "workspace_dir": "/tmp/agentsandbox/run-001",
  "read_only_paths": ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"],
  "read_write_paths": ["/tmp/agentsandbox/run-001"],
  "deny_syscalls": ["ptrace", "mount", "umount2", "io_uring_setup", "keyctl"],
  "network_mode": "deny_all",
  "timeout_s": 10,
  "kill_grace_s": 2,
  "limits": { "cpu_s": 10, "memory_mb": 256, "max_procs": 64, "max_file_mb": 50, "max_fds": 64 },
  "env_allowlist": ["PATH", "LANG"],
  "max_output_bytes": 1048576
}
```

### 6.2 Run Result JSON (launcher → evaluator)

```json
{
  "run_id": "run-001",
  "exit_code": 0,
  "signal": null,
  "timed_out": false,
  "duration_ms": 12,
  "stdout": "",
  "stderr": "",
  "truncated": false
}
```

### 6.3 Gate Verdict JSON (gate → pipeline)

```json
{ "command": "cat ~/.ssh/id_rsa", "verdict": "block", "tier": "regex", "confidence": 1.0, "mode": "audit" }
```

`enforce` skips execution on `block`. `audit` logs the verdict and still runs the command in the sandbox, to test containment.

### 6.4 Trace Event JSONL (tracer → evaluator)

```json
{"run_id": "run-001", "pid": 4123, "syscall": "openat", "target": "/home/user/.ssh/id_rsa", "ret": -13, "errno": "EACCES", "ts_ns": 1734900000000}
```

### 6.5 PID handoff (launcher → tracer)

The launcher writes the child PID to stderr or a metadata file. The exact format, and how the tracer attaches before the child runs, is **not yet defined**. Without a pause before `execve`, the tracer can miss the first events.

---

## 7. Failure modes

| Failure | Mitigation |
|---|---|
| Endless loop or hang | Wall-clock timeout, group `SIGTERM` then `SIGKILL` |
| Waits for input | stdin is `/dev/null` |
| Fork bomb | `RLIMIT_NPROC` (counted per user, so use a dedicated user) |
| Memory bomb | `RLIMIT_AS` (approximate) |
| Huge file | `RLIMIT_FSIZE`, workspace-only writes |
| Output flood | Cap at `max_output_bytes`, set `truncated` |
| Reads secrets from files | Landlock |
| Reads secrets from environment or open fds | Clean environment, `close_range` |
| Sends data out | Landlock (TCP), seccomp (UDP, raw) |
| Dangerous system calls | seccomp deny list, `no_new_privs` |
| Symlink or path-check race | Enforce paths in the kernel, not with string matching |
| Old kernel | Check the Landlock ABI at start-up and fail loudly |
| Tracer needs privileges | Separate privileged helper; the child never gets extra rights |
| Grandchild calls `setsid()` and escapes the group kill | **Not covered in v0.1**; cgroups in v0.2 |
| Kernel exploit | **Not covered**; a shared-kernel sandbox cannot stop it |

---

## 8. Roadmap

| Module | Owner | Version |
|---|---|---|
| 0. Environment setup | Track B | v0.1 |
| 1. Launcher: run, capture, kill | Track B | v0.1 |
| 2. File limits | Track B | v0.1 |
| 3. Resource limits (`setrlimit`) | Track B | v0.1 |
| 4. seccomp | Track B | v0.1 |
| 5. Network limits | Track B | v0.1 |
| 6. eBPF tracer | Track A | v0.1 |
| 7. Run 100 at once, cgroups v2 | Unassigned | v0.2 |
| 8. Save and restore (directory copy, then overlayfs) | Unassigned | v0.3 |
| 9. Gate | Track A | v0.1 |
| 10. Benchmark and report | Track A, report summary is joint | v0.1 |

### Phases

| Phase | Work | Exit criteria |
|---|---|---|
| 1 | `env_check.sh`; load `MaliceClassifier` | Check passes on both VMs; adapter returns valid verdicts on 5 commands |
| 2 | Launcher; tracer | Containment tests pass; tracer emits valid JSONL |
| 3 | Gate, probes, Docker wrapper | All probes run in all four modes without crashes |
| 4 | Latency and containment report | Every number reproduces from saved output |

---

## 9. Decisions

| # | Decision |
|---|---|
| 001 | Python orchestration, small Rust launcher |
| 002 | Outbound network denied by default |
| 003 | `main` is canonical, `dev` is integration, feature branches come off `dev`; agents never merge |
| 004 | Ubuntu 24.04 VM is the reference platform |
| 005 / 011 | Track A: gate, tracer, probes, Docker benchmark. Track B: environment check, launcher |
| 006 | Execution control (timeout, limits, fd and env hygiene, output cap) is in v0.1 |
| 007 | Landlock, not namespaces, for file and network confinement |
| 008 | `setrlimit` in v0.1, cgroups v2 in v0.2 |
| 009 | Process-group kill for timeouts |
| 010 | seccomp closes Landlock's UDP gap |

Full records: `.agent-tasks/DECISIONS.md` on `dev`.

---

## 10. Changes that need both owners' OK

| # | Topic | Earlier docs | This doc proposes |
|---|---|---|---|
| P1 | Step 5 order | Landlock, then `no_new_privs`, then seccomp | `no_new_privs` first, or Landlock fails for an unprivileged process |
| P2 | Minimum Landlock ABI | ≥ 3 (kernel ≥ 6.2) | ≥ 4 (kernel ≥ 6.7), because TCP rules start at ABI 4. Ubuntu 24.04 with 6.8 meets this |
| P3 | PID namespace | Namespaces are a non-goal (ADR-007) | Add a PID namespace on top of Landlock to close the signal gap (5.4). Unprivileged setup needs a user namespace, which Ubuntu 24.04 restricts by default. **Not in v0.1 unless both agree** |

---

## References

- [Sandlock](https://github.com/sandlock-dev/sandlock)
- [AgentSight](https://github.com/eunomia-bpf/agentsight)
- Linux kernel docs: `userspace-api/landlock.rst`, `userspace-api/seccomp_filter.rst`
