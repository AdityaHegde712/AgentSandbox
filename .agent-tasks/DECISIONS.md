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
- **Context:** User prioritizes Agentic Security, ML, and Observability; collaborator owns OS Security and Systems via Claude Code.
- **Decision:** Track A owns `MaliceClassifier` adapter, `eBPF` tracer, and adversarial probes. Track B owns `env_check.sh`, Rust launcher, and Docker benchmark runner.
- **Consequence:** Both tracks integrate via frozen JSON/JSONL schemas in `.agent-tasks/PLAN.md`.
