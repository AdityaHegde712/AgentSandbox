# Track A (Aditya): Agentic Security, ML, Observability and Evaluation

**Owner:** Aditya Hegde
**Design and shared contracts:** [Design_Doc_Final.md](Design_Doc_Final.md)
**Don't edit:** `launcher/`, `tests/launcher/` (Track B)

Items marked **PROPOSED** were added by Nitish and need Aditya's OK.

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

### 1. Setup check and VM setup (`scripts/`), branch `chore/env-check` — PROPOSED
- [ ] `env_check.sh`: the checks in design doc section 7 (PR #5 is open; cgroups v2, sandbox user, AppArmor profile and decoy secret are missing)
- [ ] `vm_setup.sh`: create the sandbox user (not in `sudo` or `docker`), create the decoy secret, load the AppArmor profile from `launcher/apparmor/`

### 2. Gate adapter (`src/gate/`), branch `feat/malice-gate`
- [ ] Load the regex rules (tier 0) and TF-IDF + logistic regression model (tier 1) from `../SJSU_SPRING_2026/malice_classifier`
- [ ] Support `enforce` and `audit` modes
- [ ] Emit Gate Verdict JSON (6.3)

### 3. eBPF tracer (`src/tracer/`), branch `feat/ebpf-tracer`
- [ ] `bpftrace` script for `execve`, `openat`, `connect`, `ptrace`, `mount`, `socket` (PR #6 is open)
- [ ] Filter to the process tree of the PID from `--pid-fd` (the tiny init)
- [ ] Emit Trace Event JSONL (6.4) with `errno` names

### 4. Probes and result parsing (`probes/`, `src/eval/`, `tests/`), branch `test/adversarial-probes`
- [ ] Parse Run Result JSON (6.2)
- [ ] Escape probes: read the decoy secret, write outside the workspace, TCP connect, UDP/DNS send, `ptrace`, `mount`
- [ ] **PROPOSED:** replace `/etc/shadow` with the decoy secret
- [ ] **PROPOSED:** probes for `unshare`, `setns` and signalling a process outside the namespace
- [ ] Resource and hygiene probes: infinite loop, fork bomb, memory bomb, huge file, output flood, inherited fd, `os.environ`, grandchild ignoring `SIGTERM` or calling `setsid()`
- [ ] Prompt-injection chains: `bash -c`, base64 decode and pipe, command substitution
- [ ] Record the expected result per probe and which layer stopped it

### 5. Full run — PROPOSED
- [ ] Wire gate → launcher → tracer into one command-line run
- [ ] Create the `--pid-fd` and `--go-fd` pipes, start the tracer, then release the launcher (6.5)

### 6. Benchmark (`src/bench/`), branch `feat/docker-benchmark`
- [ ] Docker runner with the same input as the launcher, using an image with `python3`
- [ ] Pass `--run-id` to the launcher
- [ ] Cold-start p50/p95/p99 over 100+ runs for `bare`, `sandbox`, `sandbox+ebpf`, `docker`
- [ ] Save raw CSV/JSONL to `data/benchmarks/`; never overwrite earlier runs
- [ ] Containment rate and gate false-negative catch rate

## Done when
- [ ] `env_check.sh` passes on the Ubuntu 24.04 VM
- [ ] The adapter returns valid verdicts for safe and malicious commands
- [ ] The tracer emits valid JSONL with correct `errno` labels
- [ ] All probes run end to end in `enforce` and `audit` modes with the expected results
- [ ] Each blocked probe is attributed to gate, Landlock, seccomp, namespace, `setrlimit` or timeout
- [ ] Benchmark numbers reproduce from saved output

## Needs from Track B
The launcher command line (design doc 5.7), Run Result JSON, the PID handoff and the AppArmor profile.

## Rules
Branch off `dev`, rebase on `origin/dev`, open PRs against `dev`, don't merge your own work by agent. Conventional commits. Python: `pathlib`, type annotations, guard clauses, specific exceptions, UTF-8 and LF.
