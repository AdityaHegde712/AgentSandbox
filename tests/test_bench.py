"""Unit tests for the Docker wrapper and cold-start benchmark harness."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from src.bench.runner import (
    build_docker_command,
    compute_percentiles,
    run_benchmark,
    write_results,
)


def test_build_docker_command_enforces_isolation_defaults() -> None:
    cmd = build_docker_command(["python3", "-c", "print('hi')"])
    assert cmd == [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "python:3.12-slim",
        "python3",
        "-c",
        "print('hi')",
    ]


def test_build_docker_command_rejects_empty() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        build_docker_command([])


def test_compute_percentiles_exact_values() -> None:
    stats = compute_percentiles([float(i) for i in range(1, 101)])
    assert stats["count"] == 100.0
    assert stats["min_ms"] == 1.0
    assert stats["p50_ms"] == 50.0
    assert stats["p95_ms"] == 95.0
    assert stats["p99_ms"] == 99.0
    assert stats["max_ms"] == 100.0


def test_compute_percentiles_rejects_empty() -> None:
    with pytest.raises(ValueError, match="empty sample list"):
        compute_percentiles([])


def test_run_benchmark_bare_smoke() -> None:
    records = run_benchmark("bare", [sys.executable, "-c", "pass"], iterations=3)
    assert len(records) == 3
    assert all(r["exit_code"] == 0 and float(r["duration_ms"]) >= 0.0 for r in records)  # type: ignore[arg-type]


def test_write_results_never_overwrites_prior_runs(tmp_path: Path) -> None:
    sample = [{"mode": "bare", "iteration": 0, "exit_code": 0, "duration_ms": 1.25}]
    j1, c1 = write_results(sample, output_dir=tmp_path, prefix="test")
    j2, c2 = write_results(sample, output_dir=tmp_path, prefix="test")
    assert j1 != j2 and c1 != c2
    assert json.loads(j1.read_text(encoding="utf-8").splitlines()[0])["duration_ms"] == 1.25
    assert c1.exists() and c2.exists()


def test_run_benchmark_ebpf_mode_reuses_one_tracer(monkeypatch: pytest.MonkeyPatch) -> None:
    log: list[str] = []
    used: list[object] = []

    class _FakeTracer:
        def start(self) -> None:
            log.append("start")

        def close(self) -> None:
            log.append("close")

    def _fake_run(*_args: object, **kwargs: object) -> tuple[dict[str, object], dict[str, object]]:
        used.append(kwargs["tracer"])
        log.append("run")
        return {}, {"trace_incomplete": False}

    monkeypatch.setattr("src.bench.runner.SharedTracer", _FakeTracer)
    monkeypatch.setattr("src.bench.runner._run_with_launcher", _fake_run)
    records = run_benchmark(
        "sandbox+ebpf",
        ["true"],
        iterations=3,
        launcher_bin=Path("launcher"),
        policy_path=Path("p.json"),
    )
    assert log == ["start", "run", "run", "run", "close"]
    assert len({id(tracer) for tracer in used}) == 1
    assert [r["trace_incomplete"] for r in records] == [False, False, False]
