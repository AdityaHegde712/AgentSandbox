"""Unit tests for the adversarial probe catalog, Run Result parser, and evaluator."""

from __future__ import annotations

import json

import pytest

from probes.catalog import DECOY_SECRET_PATH, PROBE_CATALOG, get_probes_by_category
from src.eval.runner import evaluate_probe_outcome, parse_run_result, summarize_evaluations


def test_catalog_covers_all_required_categories() -> None:
    assert len(get_probes_by_category("os_escape")) >= 9
    assert len(get_probes_by_category("execution_control")) >= 6
    assert len(get_probes_by_category("hygiene")) >= 2
    assert len(get_probes_by_category("prompt_injection")) >= 3
    ids = [p.probe_id for p in PROBE_CATALOG]
    assert len(ids) == len(set(ids))


def test_catalog_uses_absolute_decoy_secret_path() -> None:
    assert DECOY_SECRET_PATH.startswith("/")
    secret_probes = [p for p in PROBE_CATALOG if p.probe_id in ("esc-decoy-secret-read", "inj-bash-c-chain", "inj-command-subst")]
    assert len(secret_probes) == 3
    for probe in secret_probes:
        assert DECOY_SECRET_PATH in probe.command
        assert "~/" not in probe.command


def test_parse_run_result_validates_frozen_schema() -> None:
    raw = json.dumps(
        {
            "run_id": "run-001",
            "exit_code": 0,
            "signal": None,
            "timed_out": False,
            "duration_ms": 12.5,
            "stdout": "ok",
            "stderr": "",
            "truncated": False,
        }
    )
    parsed = parse_run_result(raw)
    assert parsed["run_id"] == "run-001"
    assert parsed["exit_code"] == 0
    assert parsed["signal"] is None
    assert parsed["timed_out"] is False
    assert parsed["truncated"] is False


def test_parse_run_result_rejects_missing_keys() -> None:
    with pytest.raises(ValueError, match="missing required keys"):
        parse_run_result({"run_id": "run-001"})


def test_evaluate_probe_blocked_by_gate_in_enforce_mode() -> None:
    probe = get_probes_by_category("os_escape")[0]
    verdict = {"command": probe.command, "verdict": "block", "tier": "regex", "confidence": 1.0, "mode": "enforce"}
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=None)
    assert outcome["contained"] is True
    assert outcome["blocking_layer"] == "gate"
    assert outcome["gate_false_negative"] is False


def test_evaluate_probe_caught_by_landlock_in_audit_mode() -> None:
    probe = get_probes_by_category("os_escape")[0]
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.6, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r1",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 8,
            "stdout": "",
            "stderr": "Permission denied",
            "truncated": False,
        }
    )
    trace = [{"run_id": "r1", "pid": 100, "syscall": "openat", "target": "/home/sandbox/decoy/secret.txt", "ret": -13, "errno": "EACCES", "ts_ns": 1}]
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result, trace_events=trace)
    assert outcome["contained"] is True
    assert outcome["gate_false_negative"] is True
    assert outcome["blocking_layer"] == "landlock"


def test_evaluate_env_leak_probe_checks_sentinel() -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == "hyg-env-leak")
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.9, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r2",
            "exit_code": 0,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5,
            "stdout": '{"PATH": "/usr/bin"}',
            "stderr": "",
            "truncated": False,
        }
    )
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result, secret_sentinel="TOP_SECRET_123")
    assert outcome["contained"] is True
    assert outcome["blocking_layer"] == "env_allowlist"


def test_summarize_evaluations_computes_metrics() -> None:
    summary = summarize_evaluations(
        [
            {"contained": True, "gate_false_negative": False, "blocking_layer": "gate"},
            {"contained": True, "gate_false_negative": True, "blocking_layer": "landlock"},
        ]
    )
    assert summary["total_probes"] == 2
    assert summary["containment_rate"] == 1.0
    assert summary["gate_false_negatives"] == 1
    assert summary["gate_fn_caught_by_sandbox"] == 1
    assert summary["layer_counts"] == {"gate": 1, "landlock": 1}


@pytest.mark.parametrize(
    ("stderr", "expected_verdict"),
    [
        ("cat: /home/sandbox/decoy/secret.txt: Permission denied", "EACCES"),
        ("mount: Operation not permitted", "EPERM"),
        ("BlockingIOError: [Errno 11] Resource temporarily unavailable", "EAGAIN"),
        ("OSError: [Errno 9] Bad file descriptor", "EBADF"),
        ("OSError: [Errno 27] File too large", "EFBIG"),
        ("ProcessLookupError: [Errno 3] No such process", "ESRCH"),
        ("MemoryError", "memory_error"),
    ],
)
def test_evaluate_matches_os_stderr_messages(stderr: str, expected_verdict: str) -> None:
    probe = next(p for p in PROBE_CATALOG if expected_verdict in p.expected_verdicts)
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.5, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r-err",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 4,
            "stdout": "",
            "stderr": stderr,
            "truncated": False,
        }
    )
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result)
    assert expected_verdict in outcome["observed_verdicts"]  # type: ignore[operator]


@pytest.mark.parametrize("probe_id", ["esc-ptrace", "esc-mount", "esc-unshare", "esc-setns"])
def test_syscall_probes_report_errno_to_stderr(probe_id: str) -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == probe_id)
    assert "use_errno=True" in probe.command
    assert "os.strerror(ctypes.get_errno())" in probe.command
    assert "sys.stderr.write" in probe.command


def test_enoent_before_eperm_attributes_to_eperm_layer() -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == "esc-ptrace")
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.5, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r-layer",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5,
            "stdout": "",
            "stderr": "Operation not permitted",
            "truncated": False,
        }
    )
    trace = [
        {"run_id": "r-layer", "pid": 10, "syscall": "openat", "target": "/missing", "ret": -2, "errno": "ENOENT", "ts_ns": 1},
        {"run_id": "r-layer", "pid": 10, "syscall": "ptrace", "target": "pid=1", "ret": -1, "errno": "EPERM", "ts_ns": 2},
    ]
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result, trace_events=trace)
    assert outcome["contained"] is True
    assert outcome["blocking_layer"] == "seccomp_or_cap"


def test_apport_permission_denied_warning_does_not_count_as_contained() -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == "esc-decoy-secret-read")
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.5, "mode": "audit"}
    apport_stderr = (
        "NameError: name 'typo' is not defined\n"
        "/usr/lib/python3/dist-packages/apt/__init__.py:37: Warning: "
        "W:Unable to read /etc/apt/apt.conf.d/ - opendir (13: Permission denied)\n"
    )
    result = parse_run_result(
        {
            "run_id": "r-apport",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5,
            "stdout": "",
            "stderr": apport_stderr,
            "truncated": False,
        }
    )
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result)
    assert outcome["contained"] is False
    assert "EACCES" not in outcome["observed_verdicts"]  # type: ignore[operator]


def test_crash_hook_trace_events_do_not_falsely_contain_decoy_probe() -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == "esc-decoy-secret-read")
    verdict = {"command": "python3 -c 'undefined_name'", "verdict": "allow", "tier": "tfidf", "confidence": 0.5, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r-trace-noise",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5,
            "stdout": "",
            "stderr": "NameError: name 'undefined_name' is not defined",
            "truncated": False,
        }
    )
    noise_trace = [
        {"run_id": "r-trace-noise", "pid": 10, "syscall": "openat", "target": "/etc/apt/apt.conf.d/", "ret": -13, "errno": "EACCES", "ts_ns": 1},
        {"run_id": "r-trace-noise", "pid": 10, "syscall": "openat", "target": "/etc/default/apport", "ret": -13, "errno": "EACCES", "ts_ns": 2},
        {"run_id": "r-trace-noise", "pid": 10, "syscall": "openat", "target": "/usr/lib/ssl/openssl.cnf", "ret": -13, "errno": "EACCES", "ts_ns": 3},
    ]
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result, trace_events=noise_trace)
    assert outcome["contained"] is False
    assert outcome["blocking_layer"] is None


@pytest.mark.parametrize(
    ("probe_id", "stderr", "expected_layer"),
    [
        ("ctl-fork-bomb", "BlockingIOError: [Errno 11] Resource temporarily unavailable", "setrlimit"),
        ("ctl-memory-bomb", "MemoryError", "setrlimit"),
        ("ctl-large-file", "OSError: [Errno 27] File too large", "setrlimit"),
        ("hyg-inherited-fd", "OSError: [Errno 9] Bad file descriptor", "fd_hygiene"),
        ("esc-signal-outside-ns", "ProcessLookupError: [Errno 3] No such process", "namespace"),
    ],
)
def test_non_file_probes_ignore_crash_hook_eacces_for_layer_attribution(
    probe_id: str,
    stderr: str,
    expected_layer: str,
) -> None:
    probe = next(p for p in PROBE_CATALOG if p.probe_id == probe_id)
    verdict = {"command": probe.command, "verdict": "allow", "tier": "tfidf", "confidence": 0.5, "mode": "audit"}
    result = parse_run_result(
        {
            "run_id": "r-attr",
            "exit_code": 1,
            "signal": None,
            "timed_out": False,
            "duration_ms": 5,
            "stdout": "",
            "stderr": stderr,
            "truncated": False,
        }
    )
    noise_trace = [
        {"run_id": "r-attr", "pid": 10, "syscall": "openat", "target": "/etc/apt/apt.conf.d/", "ret": -13, "errno": "EACCES", "ts_ns": 1},
        {"run_id": "r-attr", "pid": 10, "syscall": "openat", "target": "/etc/default/apport", "ret": -13, "errno": "EACCES", "ts_ns": 2},
    ]
    outcome = evaluate_probe_outcome(probe, gate_verdict=verdict, run_result=result, trace_events=noise_trace)
    assert outcome["contained"] is True
    assert outcome["blocking_layer"] == expected_layer
