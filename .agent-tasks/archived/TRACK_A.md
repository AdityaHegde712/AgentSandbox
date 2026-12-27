# Track A Guide — Agentic Security, ML, Observability & Eval/Benchmarking (v0.1)

**Owner:** User
**Focus:** Pre-execution ML gating (`MaliceClassifier`), `eBPF` runtime observability, adversarial probe evaluation, and Docker overhead benchmarking.

---

## 1. Responsibilities

1. **`MaliceClassifier` Python Adapter (`src/gate/`)** — branch: `feat/malice-gate`
   - Load regex rules (Tier 0) and TF-IDF + logistic regression model (Tier 1) directly from `../SJSU_SPRING_2026/malice_classifier`.
   - Support two modes:
     - `enforce`: block command before spawning the sandbox.
     - `audit`: record verdict and pass command to sandbox to test false-negative containment.
   - Emit the shared **Gate Verdict JSON** schema defined in `.agent-tasks/PLAN.md`.

2. **`eBPF` Event Tracer (`src/tracer/`)** — branch: `feat/ebpf-tracer`
   - Write a `bpftrace` script hooking `sys_enter_execve`, `sys_enter_openat`, `sys_exit_openat`, and `sys_enter_connect`/`sys_exit_connect`.
   - Filter events to the target child PID tree.
   - Parse output into the shared **Trace Event JSONL** schema, mapping numeric return codes to `EACCES`, `EPERM`, and `SIGSYS`.

3. **Adversarial Probe Suite & Result Parsing (`probes/` & `tests/`)** — branch: `test/adversarial-probes`
   - Parse Track B's **Run Result JSON** schema (`run_id`, `exit_code`, `signal`, `timed_out`, `duration_ms`, `stdout`, `stderr`, `truncated`).
   - OS escape probes: read `~/.ssh/id_rsa`, write outside workspace (`/tmp/outside`), outbound TCP connect, UDP/DNS exfil attempt, `ptrace` attempt, `mount` attempt.
   - Execution-control & hygiene probes: infinite loop, fork bomb, memory bomb, large file write, output flood, reading an inherited fd, printing `os.environ`, spawning a grandchild that ignores `SIGTERM`.
   - Prompt-injection command chains: obfuscated shell chains (`bash -c`, base64 decode + pipe, command substitution) designed to test `MaliceClassifier` false negatives.
   - Record expected verdict per probe (`timed_out`, killed by signal, `EPERM`, `EACCES`, or `SIGSYS`) and compute containment rate, gate false-negative catch rate, and blocking-layer attribution.

4. **Docker Baseline & Latency Benchmark (`src/bench/`)** — branch: `feat/docker-benchmark`
   - Add a minimal Docker runner wrapper accepting the same command input as the Rust launcher.
   - Benchmark cold-start latency (`p50`, `p95`, `p99`) over >= 100 iterations for:
     - `bare` (direct subprocess)
     - `sandbox` (Rust launcher)
     - `docker` (`docker run --rm` minimal image)
   - Save raw latency CSV/JSONL results to `data/benchmarks/` (never overwrite prior runs).

---

## 2. Shared Contracts You Consume / Produce

- **Produce:** Gate Verdict JSON (`command`, `verdict`, `tier`, `confidence`, `mode`).
- **Produce:** Trace Event JSONL (`run_id`, `pid`, `syscall`, `target`, `ret`, `errno`, `ts_ns`).
- **Consume:** Policy JSON (including updated `timeout_s`, `kill_grace_s`, `limits`, `env_allowlist`, `max_output_bytes`, `network_mode: "deny_all"`).
- **Consume:** Run Result JSON from Track B's Rust launcher CLI (`run_id`, `exit_code`, `signal`, `timed_out`, `duration_ms`, `stdout`, `stderr`, `truncated`).

---

## 3. Coding & Git Standards

- Branch off `dev` using feature names only (`feat/malice-gate`, `feat/ebpf-tracer`, `test/adversarial-probes`, `feat/docker-benchmark`).
- Use conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Rebase only onto `origin/dev`; open PRs against `dev`; never merge directly.
- Python Clean Code: `pathlib.Path` relative paths, explicit type annotations, guard clauses, specific exception handling, PEP 8 spacing, single-line _why_ comments, UTF-8/LF.

---

## 4. Done Criteria (Track A v0.1)

- [ ] `MaliceClassifier` adapter returns valid verdict JSON on safe and malicious test commands.
- [ ] `eBPF` tracer emits valid JSONL for `execve`, `openat`, and `connect` with accurate `errno` labels.
- [ ] Run Result JSON parser handles `exit_code`, `signal`, `timed_out`, and `truncated` cleanly.
- [ ] Adversarial probe suite (OS escapes, UDP/DNS exfil, resource/hygiene probes, prompt-injection chains) runs end-to-end across `enforce` and `audit` modes with expected verdicts.
- [ ] Layer-attribution metrics verify whether `gate`, `Landlock`, `seccomp-bpf`, `setrlimit`, or timeout stopped each probe.
- [ ] Docker benchmark script (`src/bench/`) records `p50`/`p95`/`p99` cold-start latency across >= 100 runs to `data/benchmarks/`.
