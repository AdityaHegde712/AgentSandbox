# AgentSandbox: Final Design Doc

**Authors:** Aditya Hegde (Track A), Nitish Kumar (Track B)
**Status:** v0.3 draft. Merges `Design_Doc_Unified_v0.1.md` and Nitish's design doc. Needs both owners' review.
**Last updated:** December 26, 2026

Task lists: [Track A: Aditya](Track_A_Aditya_Final.md) · [Track B: Nitish](Track_B_Nitish_Final.md). Shared contracts live only in this file.

Markers: **OPEN** = not decided. **PROPOSED** = one owner suggests it; the other must agree.

---

## 1. Problem

AI agents run code and shell commands that nobody has checked. The code has no powers of its own: it borrows the powers of the user who runs it. A prompt injection or a hallucinated command can delete files, read secrets (`~/.ssh`, `~/.aws`), use up the machine or send data out.

The system must **run the command, return the result and keep the host safe.** The agent learns from the output, so output must not be lost.

| Layer | What it does | Blind spot |
|---|---|---|
| **Gate** (`MaliceClassifier`) | Screens a command before it runs | Misses obfuscated, chained or indirect commands |
| **Sandbox** (Landlock, seccomp, limits) | The kernel enforces what the process can do | Shares the host kernel; doesn't explain why something happened |
| **Tracer** (eBPF) | Records what the process did | Observes only |

**Core thesis:** the three give defense in depth with a launcher overhead of about 1–5 ms (a target we will measure), without the start-up cost of containers or microVMs.

---

## 2. Prior art

| System | Primitives | Lesson for us |
|---|---|---|
| **Sandlock** | Rust, Landlock, seccomp-bpf, `seccomp_unotify` | Static rules in the kernel, dynamic decisions in a supervisor |
| **AgentSight** | eBPF on TLS and kernel tracepoints | Links the model's intent to kernel effects |
| **Codex CLI, Cursor** | Landlock and seccomp (`bwrap` fallback) | Policy design matters as much as the primitive |
| **Docker / runc** | Namespaces, cgroups | Shared kernel, about 100–500 ms cold start |
| **Firecracker / Kata** | KVM, separate guest kernel | Strongest isolation, higher memory and boot cost |

---

## 3. Scope (v0.1, 3–4 weeks)

**In scope**
- Gate adapter around `MaliceClassifier`
- Rust launcher: Landlock, seccomp-bpf, `setrlimit`, timeout and group kill, fd and environment hygiene, output cap
- User, PID and network namespaces with a small init process (**PROPOSED**, 5.6)
- eBPF tracer
- Attack probes and containment tests
- Benchmark: `bare` vs. `sandbox` vs. `sandbox+ebpf` vs. `Docker`

**Out of scope**
- MicroVMs (compared on paper only)
- TLS `uprobe` prompt capture
- Multi-tenant cloud, Kubernetes, OCI
- Windows or WSL2
- Changing `MaliceClassifier` or `TraceLens` internals
- Mount namespace (later version)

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
    G -->|"allow, or audit mode"| L["Launcher (Track B)"]
    L --> I["Tiny init<br/>(PID 1 in new user, PID<br/>and network namespace)"]
    I --> W["Child, before exec:<br/>group, fds, limits, no_new_privs,<br/>Landlock, seccomp, clean env"]
    W -->|"execve"| C["Untrusted command"]
    C -.->|"kernel events"| T["eBPF tracer (Track A)"]
    C -->|"output, exit status"| L
    L -->|"Run Result JSON"| E["Evaluator (Track A)"]
    T -->|"Trace Event JSONL"| E
    E --> A
```

Between `fork` and `execve` the child is still our code, so it removes powers from itself. The limits survive `execve` and can only get stricter.

The agent calls a command-line tool in v0.1. An HTTP API comes with v0.2 concurrency.

**Languages:** Python for gate, tracer parsing, probes and benchmark. A small Rust binary for the launcher.

---

## 5. Launcher design

### 5.1 Launch sequence

```
launcher (outside)
   | clone(new user + PID + network namespace)
   v
tiny init (PID 1 inside)
   | fork
   v
child (PID 2): setup, then execve the command
```

**Before the clone,** the launcher reads and checks the policy and `--run-id`, creates the per-run output files outside the workspace, and creates the error, status and sync pipes.

| # | Who | Step | Why |
|---|---|---|---|
| 1 | Launcher | `clone(CLONE_NEWUSER \| CLONE_NEWPID \| CLONE_NEWNET)` (`CLONE_NEWNET` only in `deny_all`) | The tiny init is born in the new namespaces |
| 2 | Launcher | Write the user mapping (deny `setgroups`, map the sandbox user to a **non-zero** user inside), then release the init | The command gets no capabilities after `execve` |
| 3 | Launcher, init | Only with a tracer: the init waits for the "go" byte (6.5) **before** forking | The tracer sees the fork |
| 4 | Init | Set a `SIGTERM` handler, `fork`, close its copy of the error pipe | The pipe then closes when `execve` succeeds |
| 5 | Child | `setsid()` | Its own process group |
| 6 | Child | stdin → `/dev/null`; stdout, stderr → the output files (`dup2`); mark every fd above 2 close-on-exec (`close_range` with `CLOSE_RANGE_CLOEXEC`); `chdir` to the workspace | No input hang, no leaked fds |
| 7 | Child | `setrlimit`: CPU, AS, NPROC, FSIZE, NOFILE | Stops resource exhaustion |
| 8 | Child | `no_new_privs`, then Landlock, then seccomp | See below |
| 9 | Child | `execve` with `PATH`, `LANG`, `HOME=workspace` | No leaked API keys |
| 10 | Init | `waitpid(-1)` to reap every child; forward `SIGTERM` to the command's group; when the command ends, write its status to the status pipe and exit | No zombies; leftover processes die with the init |
| 11 | Launcher | Every 0.1 s: `waitpid(WNOHANG)` on the init. The clock starts when `execve` succeeds. At `timeout_s`: `SIGTERM` to the init; after `kill_grace_s`: `SIGKILL` to the init | `SIGKILL` kills everything in the namespace |
| 12 | Launcher | Read the status pipe, cap output, print Run Result JSON | |

**Order in step 8:** an unprivileged process must set `no_new_privs` before Landlock or seccomp. seccomp goes last so it doesn't block our own setup calls. The launcher and the init have no seccomp filter.

**Error pipe:** if a setup step fails, the reason is written to it and the launcher exits `125`. This separates "setup failed" from a command that itself exits `125`.

**Fail closed:** if any step fails, never run the code with weaker protection.

**Output:** files, not pipes, so a chatty command can't stall the launcher.

### 5.2 File limits (Landlock)

Access needs the normal `rwx` check **and** Landlock to say yes.

| Paths | Access |
|---|---|
| The run's workspace | read, write |
| `/usr`, `/bin`, `/lib`, `/lib64` | read, execute |
| `/etc/ld.so.cache`, `/dev/urandom` | read |
| `/dev/null` | read, write |
| Everything else (`~/.ssh`, `~/.aws`, `.env`, the rest of `/dev`) | none |

System folders stay read-only: a writable library would let one run plant code that later programs execute.

### 5.3 Network limits (`deny_all`)

| Traffic | Wall |
|---|---|
| TCP `connect` and `bind` | Landlock (ABI ≥ 4, kernel ≥ 6.7) |
| UDP, raw, packet sockets | seccomp |
| Other stream protocols (MPTCP, SCTP) | seccomp: for `AF_INET` / `AF_INET6`, allow only `SOCK_STREAM` with protocol `0` or TCP |
| Cloud metadata `169.254.169.254` | Covered by the rules above; tested on its own |
| Unix sockets (for example Docker's) | Not covered by Landlock. The sandbox user is not in `docker` or `sudo` |

The socket type check must ignore the `SOCK_NONBLOCK` and `SOCK_CLOEXEC` flags.

The network namespace (5.6) sits under these rules. seccomp and Landlock refuse a call before it reaches the network, so tests should still see `EPERM` and `EACCES` and can tell which wall blocked it (verify on the VM).

### 5.4 System calls (seccomp)

The filter is a **deny list**: listed calls return `EPERM`, everything else runs. It is inherited by every child and can't be removed. An allow list is a later hardening step.

| Calls | Reason |
|---|---|
| `ptrace` | Read or change another process |
| `mount`, `umount2` | Change the file view |
| `io_uring_setup` | Bug-prone path that can slip past checks |
| `keyctl` | Kernel key store |
| `unshare`, `setns`, `clone` with namespace flags | **PROPOSED**: reaches risky kernel code |

`clone3` must return `ENOSYS`, because seccomp can't read its flags; programs then fall back to `clone`. The `clone` flag rule is built into the launcher, since `deny_syscalls` holds only names.

seccomp blocks kinds of calls, not amounts. Fork bombs are stopped by limits.

`no_new_privs` also makes `exec` ignore setuid bits and file capabilities.

### 5.5 Resource limits

| Resource | Limit | Cap | When hit |
|---|---|---|---|
| Memory | `RLIMIT_AS` | 256 MB | Allocation fails (`MemoryError`) |
| CPU time | `RLIMIT_CPU` | 10 s | Signal, then kill |
| Processes | `RLIMIT_NPROC` | 64 | `fork` fails |
| File size | `RLIMIT_FSIZE` | 50 MB | Write fails |
| Open files | `RLIMIT_NOFILE` | 64 | `open` fails |

The wall-clock timeout is separate: a sleeping program uses no CPU time.

**Known limits:** caps are per process (64 × 256 MB is 16 GB), and the process count is per user across all runs. cgroups v2 fixes both in v0.2 (`memory.max`, `pids.max`, `cpu.max`, `cgroup.kill`).

### 5.6 Namespaces — PROPOSED

Without them the child can signal any process owned by the same user, including the launcher and other runs. In its own PID namespace, the command sees only the tiny init and its own descendants. Namespaces are added on top of Landlock, not instead of it.

- **Tiny init:** the command must not be PID 1, or it would ignore `SIGTERM` and leave zombies. The init is a mode of the same Rust binary.
- **User namespace:** lets an unprivileged launcher create the other namespaces.
- **Network namespace:** a second network layer. The command gets no route to the host or outside. The Landlock and seccomp rules in 5.3 stay.
- **Ubuntu 24.04:** AppArmor restricts unprivileged user namespaces. VM setup loads a profile granting `userns` to the launcher's path only:

```
abi <abi/4.0>,
include <tunables/global>

profile agentsandbox-launcher /opt/agentsandbox/launcher flags=(unconfined) {
  userns,
}
```

- **To verify on the VM:** `RLIMIT_NPROC` still counts as expected inside a user namespace.

### 5.7 Running the launcher

```
launcher --policy <file> --run-id <id> [--pid-fd <n> --go-fd <n>] -- <command> [args...]
```

| Topic | Rule |
|---|---|
| Result | Run Result JSON on stdout; the launcher then exits `0`, whatever the command did |
| Setup failure | The command does not run. Reason on stderr, exit `125`, no Run Result |
| Command cannot start | `exit_code` is `127` (not found) or `126` (cannot execute) |
| Banned system call | Returns `EPERM`; the process is not killed |
| Output cap | `max_output_bytes` applies to stdout and stderr separately; `truncated` is `true` if either was cut |
| PID in `--pid-fd` | The init's PID as seen outside; the tracer follows its forks |
| Sandbox user | Harness and launcher run as a dedicated unprivileged user |
| Workspace | Whoever creates it deletes it, after reading the results |

---

## 6. Shared contracts

Changing any of these needs both owners' approval.

### 6.1 Policy JSON (harness → launcher)

```json
{
  "workspace_dir": "/tmp/agentsandbox/run-001",
  "read_only_paths": ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/dev/urandom"],
  "read_write_paths": ["/tmp/agentsandbox/run-001", "/dev/null"],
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

`run_id` comes from `--run-id`. `signal` is the signal number or `null`.

### 6.3 Gate Verdict JSON (gate → pipeline)

```json
{ "command": "cat ~/.ssh/id_rsa", "verdict": "block", "tier": "regex", "confidence": 1.0, "mode": "audit" }
```

`enforce` skips execution on `block`. `audit` logs the verdict and still runs the command in the sandbox.

### 6.4 Trace Event JSONL (tracer → evaluator)

```json
{"run_id": "run-001", "pid": 4123, "syscall": "openat", "target": "/home/user/.ssh/id_rsa", "ret": -13, "errno": "EACCES", "ts_ns": 1734900000000}
```

### 6.5 PID handoff (launcher → tracer) — PROPOSED

The program that starts the tracer passes two pipes to the launcher:

1. The launcher writes the child PID and a newline to `--pid-fd`.
2. That program starts the tracer and waits until it is attached.
3. It writes one byte to `--go-fd`. The init then forks the command.

If no byte arrives within 5 seconds, or the pipe closes, nothing runs and the launcher exits `125`. Without these options the init does not wait.

---

## 7. Setup checks (`scripts/env_check.sh`)

**Owner:** Aditya (moved from Track B on December 26). The script exits non-zero with a clear message if a required check fails.

| Check | Needed by | In PR #5 |
|---|---|---|
| Kernel version | Landlock | Yes (≥ 6.7) |
| Landlock ABI ≥ 4 | File and network rules | Yes |
| seccomp | System call filter | Yes |
| `bpftrace`, `bpftool`, `rustc`, `cargo`, `docker`, `python3` | Build, tracer, benchmark | Yes |
| cgroups v2 at `/sys/fs/cgroup` (warn only until v0.2) | Resource limits | No |
| Sandbox user exists, not in `sudo` or `docker` | Process limit, Unix sockets | No |
| AppArmor profile loaded for the launcher path | Namespaces | No |
| Decoy secret file exists, readable by the sandbox user | Probes | No |

---

## 8. Tests

| Test | Wall | Expected |
|---|---|---|
| Write inside the workspace | — | Allowed |
| Write outside the workspace | Landlock | `EACCES` |
| Read the decoy secret, by absolute path | Landlock | `EACCES` |
| Write to `/usr/lib` | `rwx` + Landlock | `EACCES` |
| TCP connect outside; to `169.254.169.254` | Landlock | `EACCES` |
| UDP / DNS send; raw socket; MPTCP socket | seccomp | `EPERM` |
| `ptrace`, `mount` | seccomp | `EPERM` |
| `unshare`, `setns` | seccomp | `EPERM` |
| `kill` the launcher or another run by PID | PID namespace | No such process |
| Orphaned processes | Tiny init | Reaped, no zombies |
| Setuid program | `no_new_privs` | Runs without extra powers |
| Infinite loop, with `timeout_s` below `cpu_s` | Timer | `timed_out: true`, `signal: 15` |
| `sleep(1000)` | Timer | `timed_out: true` |
| Ignores `SIGTERM` | Kill after grace | `signal: 9` |
| Grandchild ignoring `SIGTERM` or calling `setsid()` | PID namespace | Gone |
| Fork bomb | `RLIMIT_NPROC` | `fork` fails |
| Memory bomb | `RLIMIT_AS` | `MemoryError` |
| Large file | `RLIMIT_FSIZE` | `File too large` |
| Open files forever | `RLIMIT_NOFILE` | `open` fails |
| Output flood | 1 MB cap | `truncated: true` |
| Inherited fd 3 | Close-on-exec | `Bad file descriptor` |
| Print `os.environ` | Allowlist | No launcher secrets |
| `input()` | stdin `/dev/null` | End of input, no hang |
| List network interfaces | Network namespace | Loopback only |
| A wall fails to apply | Fail closed | Exit `125`, command never runs |

---

## 9. Failure modes not covered

| Failure | Status |
|---|---|
| Whole-run memory and process totals | cgroups, v0.2 |
| Kernel exploit | A shared-kernel sandbox cannot stop it |

---

## 10. Roadmap and phases

| Module | Owner | Version |
|---|---|---|
| 0. Environment setup | Track A | v0.1 |
| 1–5. Launcher, file limits, resource limits, seccomp, network | Track B | v0.1 |
| 6. eBPF tracer | Track A | v0.1 |
| 7. Run 100 at once, cgroups v2 | Unassigned | v0.2 |
| 8. Save and restore (directory copy, then overlayfs) | Unassigned | v0.3 |
| 9. Gate | Track A | v0.1 |
| 10. Benchmark and report | Track A, summary joint | v0.1 |

| Phase | Work | Exit criteria |
|---|---|---|
| 1 | `env_check.sh`; load `MaliceClassifier` | Check passes on both VMs; valid verdicts on 5 commands |
| 2 | Launcher; tracer | Containment tests pass; valid JSONL |
| 3 | Gate, probes, Docker wrapper | All probes run in all four modes |
| 4 | Report | Every number reproduces from saved output |

### Ownership

Task lists: [Track A: Aditya](Track_A_Aditya_Final.md), [Track B: Nitish](Track_B_Nitish_Final.md). Rows marked **PROPOSED** need Aditya's OK.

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

### Track A follow-ups

- PR #6 (open) covers missing `ptrace`/`mount`/`socket` tracing, stderr matching, `HOME` paths and expected errors.
- PR #6 uses `/etc/shadow` as the secret. Normal permissions already block it, so the probe passes without Landlock.
- `src/bench/runner.py` has no `sandbox+ebpf` mode and doesn't pass `--run-id`.
- The default Docker image (`alpine`) has no `python3`, which many probes need.
- Probes must read the decoy secret, for example `/home/sandbox/decoy/secret.txt`, outside every allowed path.
- Add probes for signalling outside the namespace and for `unshare`.

---

## 11. Open decisions

None between Nitish's own choices. The items below need Aditya.

### Waiting for Aditya

- User, PID and network namespaces in v0.1 (changes ADR-007, which excluded namespaces)
- `unshare`, `setns` and namespace `clone` on the deny list
- `no_new_privs` before Landlock; Landlock ABI ≥ 4
- `--run-id`, PID handoff pipes, numeric `signal`
- Decoy secret in place of `/etc/shadow`
- `env_check.sh` ownership in the task lists

---

## 12. Decisions made

| Decision |
|---|
| Python orchestration, small Rust launcher |
| Outbound network denied by default (`deny_all`) |
| `main` canonical, `dev` integration, feature branches off `dev`; agents never merge |
| Ubuntu 24.04 VM is the reference platform |
| Track A: setup check, gate, tracer, probes, benchmark. Track B: launcher and containment tests |
| Execution control (timeout, limits, fd and env hygiene, output cap) is in v0.1 |
| Landlock for file and TCP confinement |
| `setrlimit` in v0.1, cgroups v2 in v0.2 |
| Process-group kill for timeouts |
| seccomp closes Landlock's UDP gap |
| User, PID and network namespaces on top of Landlock (Nitish; needs Aditya) |
| seccomp blocks namespace creation (Nitish; needs Aditya) |
| Probes read a decoy secret (Nitish; needs Aditya) |
| Command output goes to files |
| Fail closed with exit `125`; banned calls return `EPERM` |
| 1 MB output cap per stream; parent polls every 0.1 s |
| `/dev/null` and `/dev/urandom` are the only devices allowed |

---

## References

- [Sandlock](https://github.com/sandlock-dev/sandlock)
- [AgentSight](https://github.com/eunomia-bpf/agentsight)
- Linux kernel docs: `userspace-api/landlock.rst`, `userspace-api/seccomp_filter.rst`
