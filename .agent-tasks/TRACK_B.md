# Track B Guide — OS Security & Systems (v0.1)

**Owner:** Nitish
**Focus:** Linux environment verification, minimal Rust sandbox launcher (`Landlock` + `seccomp-bpf`), and Docker overhead benchmark.

> **Instructions for Claude Code:** Follow this document strictly. Do not modify Track A directories (`src/gate/`, `src/tracer/`, `probes/`). Adhere to the JSON schemas, Git workflow rules, and coding standards below.

---

## 1. Environment Assumptions

- Target OS: Ubuntu 24.04 LTS VM (kernel >= 6.8) on Hyper-V or VirtualBox.
- Do not rely on WSL2 for Landlock ABI >= 3 or eBPF verification.
- Verify UTF-8 encoding and LF line endings on all created files.

---

## 2. Responsibilities & Branch Order

1. **Environment Check (`scripts/env_check.sh`)** — branch: `chore/env-check`
   - Verify Linux kernel version >= 6.2 (recommend >= 6.8).
   - Verify Landlock ABI version >= 3 (`landlock_create_ruleset`).
   - Verify `seccomp` support (`/proc/self/status` `Seccomp:` field or kernel config).
   - Verify `bpftrace`, `bpftool`, Rust toolchain (`rustc`, `cargo`), and `docker` CLI availability.
   - Exit non-zero with a clear diagnostic message if any required check fails.

2. **Minimal Rust Sandbox Launcher (`launcher/`)** — branch: `feat/rust-launcher`
   - Keep the binary small and easy to audit.
   - Accept `--policy <path-to-policy.json> -- <command> [args...]`.
   - Enforce this exact 8-step sequence:
     1. Parent: `fork` (parent keeps the child PID).
     2. Child: `setsid()` / `setpgid(0, 0)` so child and descendants share one process group.
     3. Child: `fd` hygiene — `stdin` -> `/dev/null`, `stdout`/`stderr` -> per-run files or pipes (`dup2`), close every fd > 2 (`close_range(3, ~0U, 0)`).
     4. Child: `setrlimit` — `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`.
     5. Child: Apply **Landlock** ruleset (`read_only_paths`, `read_write_paths`, TCP deny), then `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, then **seccomp-bpf** (deny `deny_syscalls` + deny `AF_INET`/`AF_INET6` non-TCP sockets in `deny_all` mode).
     6. Child: `execve` with a minimal allowlisted environment (`PATH`, `HOME=workspace`, `LANG` from `env_allowlist`), never the launcher's full environment.
     7. Parent: wall-clock `timeout_s` — send `SIGTERM` to `-pgid`, wait `kill_grace_s`, then send `SIGKILL` to `-pgid`.
     8. Parent: `waitpid` to reap all children (no zombies); truncate `stdout`/`stderr` past `max_output_bytes` (`truncated=true`); emit **Run Result JSON**.
   - Emit the child PID cleanly to stderr/metadata file so Track A's eBPF tracer can filter by PID.
   - Write containment & execution-control tests in `tests/test_launcher.py` (or Rust integration tests) verifying:
     - Allowed: write inside `workspace_dir`.
     - Denied: write outside `workspace_dir`, read `~/.ssh`, outbound TCP connect, UDP/DNS exfil, `ptrace` syscall (`EPERM`/`SIGSYS`).
     - Controlled: infinite loop (`timed_out`), fork bomb (`RLIMIT_NPROC`), memory bomb (`RLIMIT_AS`), large file write (`RLIMIT_FSIZE`), output flood (`truncated=true`), inherited fd read, `os.environ` leak check, grandchild ignoring `SIGTERM` (killed by `-pgid` `SIGKILL`).

3. **Docker Baseline & Latency Benchmark (`src/bench/`)** — branch: `feat/docker-benchmark`
   - Add a minimal Docker runner wrapper accepting the same command input as the Rust launcher.
   - Benchmark cold-start latency (`p50`, `p95`, `p99`) over >= 100 iterations for:
     - `bare` (direct subprocess)
     - `sandbox` (Rust launcher)
     - `docker` (`docker run --rm` minimal image)
   - Save raw latency CSV/JSONL results to `data/benchmarks/` (never overwrite prior runs).

---

## 3. Shared Policy & Run Result Contracts (CONTRACT CHANGES — Confirm With Track A)

### Policy Schema (Input to Launcher)
```json
{
  "workspace_dir": "/tmp/agentsandbox/run-001",
  "read_only_paths": ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"],
  "read_write_paths": ["/tmp/agentsandbox/run-001"],
  "deny_syscalls": ["ptrace", "mount", "umount2", "io_uring_setup", "keyctl"],
  "network_mode": "deny_all",
  "timeout_s": 10,
  "kill_grace_s": 2,
  "limits": {
    "cpu_s": 10,
    "memory_mb": 256,
    "max_procs": 64,
    "max_file_mb": 50,
    "max_fds": 64
  },
  "env_allowlist": ["PATH", "LANG"],
  "max_output_bytes": 1048576
}
```

### Run Result Schema (Output of Launcher)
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

_Invariant:_ Never weaken or bypass policy enforcement on errors. Fail closed.

---

## 4. Git Workflow Rules for Claude Code (Full Mode)

- **Branch naming:** Create branches off `dev` using feature names + standard prefixes **only** (never phase numbers):
  - `chore/env-check`
  - `feat/rust-launcher`
  - `feat/docker-benchmark`
- **Commits:** Use conventional commit prefixes (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`, `perf:`). Keep header lines concise and specific.
- **Forbidden actions:**
  - Do not commit directly to `main` or `dev` (docs-only `*.md`/`docs/*` direct pushes to `dev` are the sole exception).
  - Do not execute `git merge` locally or remotely.
  - Do not rebase onto `main`; always rebase onto `origin/dev`.
- **PRs:** Draft pull requests targeting `dev` with test output attached.

---

## 5. Clean Code Checklist for Claude Code

- Validate inputs early with guard clauses; return clear errors.
- No hardcoded absolute user paths (use CLI args or `pathlib.Path` relative resolution in Python scripts).
- Annotate all Python parameter and return types.
- Catch specific exceptions; never swallow errors with silent `pass`.
- Keep comments brief and single-line, explaining _why_ a syscall order or flag is required.
- Never inspect, commit, or read `.env` files.

---

## 6. Done Criteria (Track B v0.1)

- [ ] `scripts/env_check.sh` passes on Ubuntu 24.04 VM.
- [ ] Rust launcher builds cleanly (`cargo build --release`), implements the 8-step fork-to-exec sequence, and emits valid Run Result JSON.
- [ ] All containment & execution-control tests pass (workspace write, host write, `~/.ssh`, TCP & UDP/DNS `deny_all`, `ptrace`, timeout/kill, rlimits, fd/env hygiene, output flood, grandchild kill).
- [ ] Docker benchmark script records `p50`/`p95`/`p99` cold-start latency across >= 100 runs.
