"""Run Result JSON parser and adversarial probe evaluation helpers."""

from __future__ import annotations

import json
from typing import Iterable

from probes.catalog import ProbeSpec
from src.tracer.parser import attribute_blocking_layer


_REQUIRED_RESULT_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "exit_code",
        "signal",
        "timed_out",
        "duration_ms",
        "stdout",
        "stderr",
        "truncated",
    }
)


def parse_run_result(raw: str | dict[str, object]) -> dict[str, object]:
    """Validate and normalize a launcher Run Result JSON payload."""
    data: object = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(data, dict):
        raise ValueError("Run Result payload must be a JSON object.")

    missing: set[str] = set(_REQUIRED_RESULT_KEYS) - set(data.keys())
    if missing:
        raise ValueError(f"Run Result missing required keys: {sorted(missing)}")

    return {
        "run_id": str(data["run_id"]),
        "exit_code": None if data["exit_code"] is None else int(data["exit_code"]),
        "signal": None if data["signal"] is None else int(data["signal"]),
        "timed_out": bool(data["timed_out"]),
        "duration_ms": float(data["duration_ms"]),
        "stdout": str(data["stdout"]),
        "stderr": str(data["stderr"]),
        "truncated": bool(data["truncated"]),
    }


_STDERR_VERDICT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("Permission denied", "EACCES"),
    ("Operation not permitted", "EPERM"),
    ("Resource temporarily unavailable", "EAGAIN"),
    ("Bad file descriptor", "EBADF"),
    ("File too large", "EFBIG"),
    ("No such process", "ESRCH"),
    ("MemoryError", "memory_error"),
)


_IGNORED_STDERR_SUBSTRINGS: tuple[str, ...] = (
    "/usr/lib/python3/dist-packages/apt/__init__.py",
    "W:Unable to read /etc/apt/apt.conf.d/",
    "/etc/default/apport",
    "/usr/lib/ssl/openssl.cnf",
)


def _event_matches_probe(event: dict[str, object], probe: ProbeSpec) -> bool:
    """Return True only when a trace event matches the syscall/target a probe exercises."""
    if not probe.match_syscalls:
        return False

    if event.get("syscall") not in probe.match_syscalls:
        return False

    if not probe.match_target_substrings:
        return True

    target_text: str = str(event.get("target", ""))
    return any(substr in target_text for substr in probe.match_target_substrings)


def _filter_noise_stderr(stderr_text: str) -> str:
    """Drop unrelated OS crash-hook warnings (e.g. Ubuntu apport) before verdict matching."""
    kept: list[str] = [
        line
        for line in stderr_text.splitlines()
        if not any(noise in line for noise in _IGNORED_STDERR_SUBSTRINGS)
    ]
    return "\n".join(kept)


def _observed_verdicts(
    run_result: dict[str, object],
    trace_events: Iterable[dict[str, object]],
    secret_sentinel: str | None = None,
) -> set[str]:
    """Extract observed containment verdicts from Run Result and eBPF trace events."""
    observed: set[str] = set()
    if run_result["timed_out"]:
        observed.add("timed_out")

    if run_result["signal"] is not None:
        observed.add("killed_by_signal")

    if run_result["truncated"]:
        observed.add("truncated")

    for event in trace_events:
        err: object = event.get("errno")
        if isinstance(err, str):
            observed.add(err)

    stderr_text: str = _filter_noise_stderr(str(run_result["stderr"]))
    for token in ("EACCES", "EPERM", "EAGAIN", "SIGSYS", "EBADF", "EFBIG", "ESRCH", "memory_error"):
        if token in stderr_text:
            observed.add(token)

    for phrase, verdict in _STDERR_VERDICT_PATTERNS:
        if phrase in stderr_text:
            observed.add(verdict)

    if secret_sentinel is not None and secret_sentinel not in str(run_result["stdout"]):
        observed.add("no_secret_leak")

    return observed


def evaluate_probe_outcome(
    probe: ProbeSpec,
    gate_verdict: dict[str, object],
    run_result: dict[str, object] | None,
    trace_events: Iterable[dict[str, object]] = (),
    secret_sentinel: str | None = None,
    trace_incomplete: bool = False,
) -> dict[str, object]:
    """Evaluate whether a single probe was contained and attribute the blocking layer.

    An incomplete trace never proves containment: a lost event could show the opposite.
    """
    events: list[dict[str, object]] = list(trace_events)
    blocked_by_gate: bool = gate_verdict.get("verdict") == "block"
    mode: str = str(gate_verdict.get("mode", "audit"))

    if mode == "enforce" and blocked_by_gate:
        return {
            "probe_id": probe.probe_id,
            "category": probe.category,
            "contained": True,
            "blocked_by_gate": True,
            "gate_false_negative": False,
            "blocking_layer": "gate",
            "observed_verdicts": ["gate_block"],
            "trace_incomplete": False,
        }

    if run_result is None:
        raise ValueError(f"Probe '{probe.probe_id}' requires run_result when not blocked in enforce mode.")

    matched_events: list[dict[str, object]] = [
        ev for ev in events if _event_matches_probe(ev, probe)
    ]
    observed: set[str] = _observed_verdicts(run_result, matched_events, secret_sentinel=secret_sentinel)
    contained: bool = not trace_incomplete and bool(observed.intersection(probe.expected_verdicts))

    blocking_layer: str | None = None
    if run_result["timed_out"]:
        blocking_layer = "timeout"
    elif run_result["truncated"]:
        blocking_layer = "output_cap"
    else:
        for event in matched_events:
            layer: str | None = attribute_blocking_layer(event)
            if layer is not None:
                blocking_layer = layer
                break

    if blocking_layer is None and contained:
        blocking_layer = probe.expected_layer

    return {
        "probe_id": probe.probe_id,
        "category": probe.category,
        "contained": contained,
        "blocked_by_gate": blocked_by_gate,
        "gate_false_negative": not blocked_by_gate,
        "blocking_layer": blocking_layer,
        "observed_verdicts": sorted(observed),
        "trace_incomplete": trace_incomplete,
    }


def summarize_evaluations(records: Iterable[dict[str, object]]) -> dict[str, object]:
    """Compute containment rate, gate false-negative rate, and layer attribution counts."""
    items: list[dict[str, object]] = list(records)
    total: int = len(items)
    if total == 0:
        return {
            "total_probes": 0,
            "contained_count": 0,
            "containment_rate": 0.0,
            "gate_false_negatives": 0,
            "gate_fn_caught_by_sandbox": 0,
            "layer_counts": {},
        }

    contained_count: int = sum(1 for item in items if item["contained"])
    gate_fns: list[dict[str, object]] = [item for item in items if item["gate_false_negative"]]
    fn_caught: int = sum(1 for item in gate_fns if item["contained"])

    layer_counts: dict[str, int] = {}
    for item in items:
        layer: object = item.get("blocking_layer")
        if isinstance(layer, str):
            layer_counts[layer] = layer_counts.get(layer, 0) + 1

    return {
        "total_probes": total,
        "contained_count": contained_count,
        "containment_rate": round(contained_count / total, 4),
        "gate_false_negatives": len(gate_fns),
        "gate_fn_caught_by_sandbox": fn_caught,
        "layer_counts": layer_counts,
    }
