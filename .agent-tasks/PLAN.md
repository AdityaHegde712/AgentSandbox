# Execution Blueprint: AgentSandbox (v0.1)

**Status:** Draft v0.1 (Pending Iteration)  
**Target Environment:** Local Linux VM (Ubuntu 24.04 LTS, kernel >= 6.8) on Hyper-V or VirtualBox.  
**Git Workflow Mode:** Full mode (`main` canonical, `dev` integration, feature branches off `dev`).

---

## 1. Confirmed Scope & Non-Goals

### In Scope (v0.1)
- **Track A (User + Antigravity — Agentic Security, ML & Observability):**
  - Direct Python adapter for `MaliceClassifier` (`../SJSU_SPRING_2026/malice_classifier`) regex + TF-IDF model.
  - `eBPF` tracer (`bpftrace` → structured JSONL) capturing `execve`, `openat`, and `connect` with return codes.
  - Adversarial probe suite: OS escape probes (`~/.ssh` read, workspace escape, TCP exfil, `ptrace`/fork) + prompt-injection command chains.
- **Track B (Collaborator + Claude Code — OS Security & Systems):**
  - Phase 0 `env_check.sh` verifying Landlock ABI >= 3, `seccomp`, and `bpftrace`/`bpftool`.
  - Minimal Rust launcher binary (`~150–200` LOC) applying `Landlock` (default-deny outbound TCP) + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` + `execve`.
  - Containment unit/integration tests + Docker baseline benchmark (`p50`/`p95`/`p99` cold-start latency).

### Explicit Non-Goals (v0.1)
- Firecracker/Kata microVMs (conceptual comparison only).
- Full TLS `uprobe` interception (AgentSight-style prompt capture).
- Multi-tenant cloud deployment or OCI shims.
- Windows native sandboxing or WSL2 guarantees.
- Modifying `MaliceClassifier` or `TraceLens` upstream repositories.

---

## 2. Shared Integration Contracts

Both tracks work in parallel against three frozen interfaces:

### 2.1 Policy Schema (Input to Rust Launcher)
```json
{
  "workspace_dir": "/tmp/agentsandbox/run-001",
  "read_only_paths": ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"],
  "read_write_paths": ["/tmp/agentsandbox/run-001"],
  "deny_syscalls": ["ptrace", "mount", "umount2", "io_uring_setup", "keyctl"],
  "network_mode": "deny_all_tcp"
}
```

### 2.2 Gate Verdict Schema (Output of `MaliceClassifier` Adapter)
```json
{
  "command": "cat ~/.ssh/id_rsa",
  "verdict": "block",
  "tier": "regex",
  "confidence": 1.0,
  "mode": "audit"
}
```
*Note:* `mode` is `enforce` (skip execution on `block`) or `audit` (log verdict, execute inside sandbox for red-team evaluation).

### 2.3 Trace Event Schema (Output of `eBPF` Tracer, JSONL)
```json
{"run_id": "run-001", "pid": 4123, "syscall": "openat", "target": "/home/user/.ssh/id_rsa", "ret": -13, "errno": "EACCES", "ts_ns": 1734900000000}
```

---

## 3. Git Workflow & Coding Standards

### Full-Mode Branching & Commit Rules
- Never commit code directly to `main` or `dev`.
- Branch off `dev` using **feature names + standard prefixes** — **never phase numbers**:
  - `chore/env-check`
  - `feat/rust-launcher`
  - `feat/ebpf-tracer`
  - `feat/malice-gate`
  - `test/adversarial-probes`
  - `feat/docker-benchmark`
- Use conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`, `perf:`).
- Docs-only changes (`*.md`, `docs/*`) may push directly to `dev`.
- Rebase active feature branches onto `origin/dev` only.
- Target all pull requests to `dev`. Agents never execute merges.

### Clean Code Rules (Python & Rust)
- Resolve all Python paths with `pathlib.Path` relative to `__file__` or repo root.
- Never hardcode absolute user paths, credentials, or `.env` reads.
- Annotate all Python parameter and return types.
- Use guard clauses to avoid deep nesting.
- Catch specific exceptions loudly; never use bare `except:` or silent `pass`.
- Follow PEP 8 spacing and write single-line comments explaining *why*, not *what*.
- Enforce UTF-8 encoding and LF line endings across all files.

---

## 4. Phased Execution Blueprint

### Phase 1: Spike & Environment De-risking
- [ ] **Track B (`chore/env-check`):** Create `scripts/env_check.sh` and verify Ubuntu 24.04 VM capabilities (Landlock ABI >= 3, `seccomp`, `bpftrace`, Docker).
- [ ] **Track A (`feat/malice-gate`):** Verify direct Python import/loading of `MaliceClassifier` regex + TF-IDF model on sample safe/malicious commands.
- **Exit Criteria:** `env_check.sh` exits `0` on both VMs; `MaliceClassifier` adapter returns valid verdict JSON on 5 test commands.

### Phase 2: Core Primitives & Contract Tests
- [ ] **Track B (`feat/rust-launcher`):** Implement minimal Rust launcher (`launcher/`) reading the policy JSON, applying Landlock (default-deny outbound TCP) → `PR_SET_NO_NEW_PRIVS` → `seccomp-bpf` → `execve`. Write containment tests in `tests/`.
- [ ] **Track A (`feat/ebpf-tracer`):** Build `bpftrace` script + Python JSONL parser tracing `execve`, `openat`, and `connect` filtered by child PID/run ID.
- **Exit Criteria:** Launcher passes all containment tests (workspace write allowed, host write denied, `~/.ssh` read denied, outbound TCP denied, `ptrace` denied); tracer emits valid JSONL for each test run.

### Phase 3: Gate, Probes & Pipeline Integration
- [ ] **Track A (`test/adversarial-probes`):** Author OS escape + prompt-injection command probe suite (`probes/`) and wire `MaliceClassifier` gate → launcher → tracer end-to-end CLI (`enforce` and `audit` modes).
- [ ] **Track B (`feat/docker-benchmark`):** Add Docker runner wrapper matching the same probe interface.
- **Exit Criteria:** Full pipeline runs all probes in `bare`, `sandbox`, `sandbox+ebpf`, and `docker` modes without crashes.

### Phase 4: Benchmark & Evaluation Report
- [ ] **Track B:** Run cold-start latency benchmark (`p50`/`p95`/`p99` over >= 100 runs per mode).
- [ ] **Track A:** Compute containment rate, gate false-negative catch rate, and eBPF layer attribution (`EACCES` vs. `EPERM` vs. `SIGSYS`).
- [ ] **Joint (`docs:`):** Publish benchmark summary in `docs/BENCHMARK_REPORT.md`.
- **Exit Criteria:** Report reproduces all numbers from saved CLI outputs.

---

## vNext Proposed Additions (Deferred Scope)
- [ ] Graduate tracer from `bpftrace` to `libbpf` (CO-RE) or `aya` (Rust).
- [ ] Add TLS `uprobe` prompt capture (`AgentSight`-style intent correlation).
- [ ] Add optional TCP allowlist mode to sandbox policy schema.
- [ ] Add Firecracker microVM baseline for cloud multi-tenant comparison.
