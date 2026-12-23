# Track A Guide — Agentic Security, ML & Observability (v0.1)

**Owner:** User
**Focus:** Pre-execution ML gating (`MaliceClassifier`), `eBPF` runtime observability, and adversarial probe evaluation.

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

3. **Adversarial Probe Suite (`probes/` & `tests/`)** — branch: `test/adversarial-probes`
   - OS escape probes: read `~/.ssh/id_rsa`, write outside workspace (`/tmp/outside`), outbound TCP connect, `ptrace` attempt, `mount` attempt.
   - Prompt-injection command chains: obfuscated shell chains (`bash -c`, base64 decode + pipe, command substitution) designed to test `MaliceClassifier` false negatives.
   - Build the evaluation script computing containment rate, gate false-negative catch rate, and blocking-layer attribution.

---

## 2. Shared Contracts You Consume / Produce

- **Produce:** Gate Verdict JSON (`command`, `verdict`, `tier`, `confidence`, `mode`).
- **Produce:** Trace Event JSONL (`run_id`, `pid`, `syscall`, `target`, `ret`, `errno`, `ts_ns`).
- **Consume:** Track B's Rust launcher CLI (passes policy JSON + target command, returns child PID and exit code).

---

## 3. Coding & Git Standards

- Branch off `dev` using feature names only (`feat/malice-gate`, `feat/ebpf-tracer`, `test/adversarial-probes`).
- Use conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Rebase only onto `origin/dev`; open PRs against `dev`; never merge directly.
- Python Clean Code: `pathlib.Path` relative paths, explicit type annotations, guard clauses, specific exception handling, PEP 8 spacing, single-line _why_ comments, UTF-8/LF.

---

## 4. Done Criteria (Track A v0.1)

- [ ] `MaliceClassifier` adapter returns valid verdict JSON on safe and malicious test commands.
- [ ] `eBPF` tracer emits valid JSONL for `execve`, `openat`, and `connect` with accurate `errno` labels.
- [ ] Adversarial probe suite runs end-to-end across `enforce` and `audit` modes.
- [ ] Layer-attribution metrics verify whether `gate`, `Landlock`, or `seccomp-bpf` stopped each attack.
