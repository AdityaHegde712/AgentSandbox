# Track A: Agentic Security, ML, Observability and Evaluation

**Owner:** Aditya Hegde
**Design and shared contracts:** [Design_Doc_Unified_v0.1.md](Design_Doc_Unified_v0.1.md)
**Don't edit:** `launcher/`, `scripts/env_check.sh` (Track B)

## Tasks

### 1. Gate adapter (`src/gate/`), branch `feat/malice-gate`
- [ ] Load the regex rules (tier 0) and TF-IDF + logistic regression model (tier 1) from `../SJSU_SPRING_2026/malice_classifier`
- [ ] Support `enforce` and `audit` modes
- [ ] Emit Gate Verdict JSON (6.3)

### 2. eBPF tracer (`src/tracer/`), branch `feat/ebpf-tracer`
- [ ] `bpftrace` script for `execve`, `openat`, `connect` (enter and exit)
- [ ] Filter to the child's process tree
- [ ] Emit Trace Event JSONL (6.4) with `errno` names
- [ ] Agree the PID handoff with Track B (6.5)

### 3. Probes and result parsing (`probes/`, `tests/`), branch `test/adversarial-probes`
- [ ] Parse Run Result JSON (6.2)
- [ ] Escape probes: read `~/.ssh/id_rsa`, write outside the workspace, TCP connect, UDP/DNS send, `ptrace`, `mount`
- [ ] Resource and hygiene probes: infinite loop, fork bomb, memory bomb, huge file, output flood, inherited fd, `os.environ`, grandchild ignoring `SIGTERM`
- [ ] Prompt-injection chains: `bash -c`, base64 decode and pipe, command substitution
- [ ] Record the expected result per probe and which layer stopped it
- [ ] Wire gate → launcher → tracer into one command-line run

### 4. Benchmark (`src/bench/`), branch `feat/docker-benchmark`
- [ ] Docker runner with the same input as the launcher
- [ ] Cold-start p50/p95/p99 over 100+ runs for `bare`, `sandbox`, `sandbox+ebpf`, `docker`
- [ ] Save raw CSV/JSONL to `data/benchmarks/`; never overwrite earlier runs
- [ ] Containment rate and gate false-negative catch rate

## Done when
- [ ] The adapter returns valid verdicts for safe and malicious commands
- [ ] The tracer emits valid JSONL with correct `errno` labels
- [ ] All probes run end to end in `enforce` and `audit` modes with the expected results
- [ ] Each blocked probe is attributed to gate, Landlock, seccomp, `setrlimit` or timeout
- [ ] Benchmark numbers reproduce from saved output

## Needs from Track B
The launcher command line (`--policy <file> -- <command>`), Run Result JSON and the child PID.

## Rules
Branch off `dev`, rebase on `origin/dev`, open PRs against `dev`, don't merge your own work by agent. Conventional commits. Python: `pathlib`, type annotations, guard clauses, specific exceptions, UTF-8 and LF.
