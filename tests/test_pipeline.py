"""Unit tests for the end-to-end AgentSandbox pipeline orchestration."""

from __future__ import annotations

from pathlib import Path

import pytest

from probes.catalog import PROBE_CATALOG
from src.eval.runner import evaluate_probe_outcome
from src.pipeline import build_launcher_argv, run_pipeline


class _FakeGate:
    def __init__(self, verdict: str) -> None:
        self._verdict = verdict

    def classify(self, command: str, mode: str = "audit") -> dict[str, object]:
        return {
            "command": command,
            "verdict": self._verdict,
            "tier": "regex" if self._verdict == "block" else "tfidf",
            "confidence": 1.0,
            "mode": mode,
        }


def test_build_launcher_argv_with_and_without_handoff() -> None:
    launcher_path = Path("/opt/launcher")
    policy_path = Path("policy.json")
    base = build_launcher_argv(launcher_path, policy_path, "run-1", ["ls"])
    assert base == [str(launcher_path), "--policy", str(policy_path), "--run-id", "run-1", "--", "ls"]

    traced = build_launcher_argv(launcher_path, policy_path, "run-1", ["ls"], pid_fd=3, go_fd=4)
    assert traced == [
        str(launcher_path),
        "--policy",
        str(policy_path),
        "--run-id",
        "run-1",
        "--pid-fd",
        "3",
        "--go-fd",
        "4",
        "--",
        "ls",
    ]


def test_build_launcher_argv_rejects_partial_pipe_args() -> None:
    with pytest.raises(ValueError, match="Both pid_fd and go_fd"):
        build_launcher_argv(Path("/opt/launcher"), Path("p.json"), "r1", ["ls"], pid_fd=3)


def test_run_pipeline_enforce_mode_blocks_without_launching() -> None:
    called = False

    def _fake_launcher(*_args: object) -> tuple[dict[str, object], list[dict[str, object]]]:
        nonlocal called
        called = True
        return {}, []

    out = run_pipeline(
        command="rm -rf /",
        run_id="r-block",
        policy_path=Path("p.json"),
        launcher_bin=Path("/opt/launcher"),
        mode="enforce",
        gate=_FakeGate("block"),  # type: ignore[arg-type]
        launcher_fn=_fake_launcher,
    )
    assert out["executed"] is False
    assert out["run_result"] is None
    assert called is False


def test_run_pipeline_audit_mode_runs_and_returns_trace() -> None:
    def _fake_launcher(
        argv_cmd: list[str],
        run_id: str,
        _launcher_bin: Path,
        _policy_path: Path,
        enable_tracer: bool,
    ) -> tuple[dict[str, object], dict[str, object]]:
        assert argv_cmd == ["sh", "-c", "cat /home/sandbox/decoy/secret.txt"]
        assert enable_tracer is True
        result = {
            "run_id": run_id,
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5.0,
            "stdout": "",
            "stderr": "Permission denied",
            "truncated": False,
        }
        trace = [{"run_id": run_id, "pid": 42, "syscall": "openat", "target": "/home/sandbox/decoy/secret.txt", "ret": -13, "errno": "EACCES", "ts_ns": 1}]
        return result, {"events": trace, "lost_events": 3, "trace_incomplete": True}

    out = run_pipeline(
        command="cat /home/sandbox/decoy/secret.txt",
        run_id="r-audit",
        policy_path=Path("p.json"),
        launcher_bin=Path("/opt/launcher"),
        mode="audit",
        enable_tracer=True,
        gate=_FakeGate("block"),  # type: ignore[arg-type]
        launcher_fn=_fake_launcher,
    )
    assert out["executed"] is True
    assert len(out["trace_events"]) == 1  # type: ignore[arg-type]
    assert out["lost_events"] == 3
    assert out["trace_incomplete"] is True


def test_trace_script_sets_perf_buffer_before_first_probe() -> None:
    script = Path(__file__).resolve().parents[1] / "src" / "tracer" / "trace.bt"
    preamble = script.read_text(encoding="utf-8").split("\nBEGIN", maxsplit=1)[0]
    assert "config = {" in preamble
    # bpftrace 0.20.2 rejects a ";" after the last config setting.
    assert "perf_rb_pages = 256\n}" in preamble


def test_incomplete_trace_does_not_prove_containment() -> None:
    probe = PROBE_CATALOG[0]
    run_result: dict[str, object] = {"timed_out": False, "signal": None, "truncated": False, "stderr": ""}
    events: list[dict[str, object]] = [
        {"syscall": probe.match_syscalls[0], "target": "".join(probe.match_target_substrings[:1]), "errno": verdict}
        for verdict in probe.expected_verdicts
    ]
    gate_verdict: dict[str, object] = {"verdict": "allow", "mode": "audit"}

    complete = evaluate_probe_outcome(probe, gate_verdict, run_result, events)
    lossy = evaluate_probe_outcome(probe, gate_verdict, run_result, events, trace_incomplete=True)

    assert complete["contained"] is True
    assert lossy["contained"] is False
    assert lossy["trace_incomplete"] is True
