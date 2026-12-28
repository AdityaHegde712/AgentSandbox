"""Cold-start latency benchmark harness for bare, sandbox, and Docker modes."""

from __future__ import annotations

import argparse
import csv
import json
import math
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Literal

from src.pipeline import _run_with_launcher
from src.tracer.session import SharedTracer


BenchMode = Literal["bare", "sandbox", "sandbox+ebpf", "docker"]
_DEFAULT_OUTPUT_DIR: Path = Path(__file__).resolve().parents[2] / "data" / "benchmarks"
_DEFAULT_DOCKER_IMAGE: str = "python:3.12-slim"


def build_docker_command(
    command: list[str],
    image: str = _DEFAULT_DOCKER_IMAGE,
    network: str = "none",
) -> list[str]:
    """Construct a minimal isolated docker run command matching sandbox defaults."""
    if not command:
        raise ValueError("Docker command must not be empty.")

    return [
        "docker",
        "run",
        "--rm",
        f"--network={network}",
        "--read-only",
        image,
        *command,
    ]


def compute_percentiles(samples_ms: Iterable[float]) -> dict[str, float]:
    """Compute min, p50, p95, p99, and max latency statistics in milliseconds."""
    values: list[float] = sorted(float(v) for v in samples_ms)
    if not values:
        raise ValueError("Cannot compute percentiles from an empty sample list.")

    def _pick(pct: float) -> float:
        rank: int = max(0, min(len(values) - 1, math.ceil(pct * len(values)) - 1))
        return round(values[rank], 4)

    return {
        "count": float(len(values)),
        "min_ms": round(values[0], 4),
        "p50_ms": _pick(0.50),
        "p95_ms": _pick(0.95),
        "p99_ms": _pick(0.99),
        "max_ms": round(values[-1], 4),
    }


def _resolve_invocation(
    mode: BenchMode,
    command: list[str],
    launcher_bin: Path | None,
    policy_path: Path | None,
    docker_image: str,
    run_id: str = "bench-000",
) -> list[str]:
    """Build the subprocess argv for a single benchmark mode."""
    if mode == "bare":
        return command

    if mode == "docker":
        return build_docker_command(command, image=docker_image)

    if mode in ("sandbox", "sandbox+ebpf"):
        if launcher_bin is None or policy_path is None:
            raise ValueError(f"{mode} mode requires both --launcher-bin and --policy.")
        return [
            str(launcher_bin),
            "--policy",
            str(policy_path),
            "--run-id",
            run_id,
            "--",
            *command,
        ]

    raise ValueError(f"Unsupported benchmark mode: {mode}")


def run_benchmark(
    mode: BenchMode,
    command: list[str],
    iterations: int = 100,
    launcher_bin: Path | None = None,
    policy_path: Path | None = None,
    docker_image: str = _DEFAULT_DOCKER_IMAGE,
) -> list[dict[str, object]]:
    """Measure cold-start wall-clock latency across N iterations."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1.")

    # One tracer for all iterations, started outside the timed region.
    tracer: SharedTracer | None = SharedTracer() if mode == "sandbox+ebpf" else None
    records: list[dict[str, object]] = []
    try:
        if tracer is not None:
            tracer.start()
        for idx in range(iterations):
            run_id: str = f"bench-{mode}-{idx:04d}"
            argv: list[str] = _resolve_invocation(
                mode,
                command,
                launcher_bin,
                policy_path,
                docker_image,
                run_id=run_id,
            )
            exit_code: int = 0
            trace: dict[str, object] | None = None
            start_ns: int = time.perf_counter_ns()
            if tracer is not None:
                # Raises if the launcher or tracer fails, so failed runs are never timed.
                _, trace = _run_with_launcher(
                    command, run_id, launcher_bin, policy_path, enable_tracer=True, tracer=tracer
                )
            else:
                exit_code = subprocess.run(argv, capture_output=True, text=True, check=False).returncode
            duration_ms: float = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            record: dict[str, object] = {
                "mode": mode,
                "run_id": run_id,
                "iteration": idx,
                "exit_code": exit_code,
                "duration_ms": round(duration_ms, 4),
            }
            if trace is not None:
                record["trace_incomplete"] = trace["trace_incomplete"]
            records.append(record)
    finally:
        if tracer is not None:
            tracer.close()
    return records


def write_results(
    records: Iterable[dict[str, object]],
    output_dir: Path = _DEFAULT_OUTPUT_DIR,
    prefix: str = "bench",
) -> tuple[Path, Path]:
    """Persist benchmark records as timestamped JSONL and CSV without overwriting prior runs."""
    items: list[dict[str, object]] = list(records)
    if not items:
        raise ValueError("No benchmark records to write.")

    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp: str = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem: str = f"{prefix}_{timestamp}"
    jsonl_path: Path = output_dir / f"{stem}.jsonl"
    csv_path: Path = output_dir / f"{stem}.csv"

    counter: int = 1
    while jsonl_path.exists() or csv_path.exists():
        stem = f"{prefix}_{timestamp}_{counter}"
        jsonl_path = output_dir / f"{stem}.jsonl"
        csv_path = output_dir / f"{stem}.csv"
        counter += 1

    with jsonl_path.open("w", encoding="utf-8", newline="\n") as jhandle:
        for row in items:
            jhandle.write(json.dumps(row) + "\n")

    fieldnames: list[str] = list(items[0].keys())
    with csv_path.open("w", encoding="utf-8", newline="") as chandle:
        writer: csv.DictWriter[str] = csv.DictWriter(chandle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(items)

    return jsonl_path, csv_path


def _main() -> None:
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description="Benchmark cold-start latency for bare, sandbox, and docker modes."
    )
    parser.add_argument("--mode", choices=("bare", "sandbox", "sandbox+ebpf", "docker"), required=True)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--launcher-bin", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--docker-image", default=_DEFAULT_DOCKER_IMAGE)
    parser.add_argument("--output-dir", type=Path, default=_DEFAULT_OUTPUT_DIR)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args: argparse.Namespace = parser.parse_args()

    cmd: list[str] = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Provide a target command after '--'.")

    records: list[dict[str, object]] = run_benchmark(
        mode=args.mode,
        command=cmd,
        iterations=args.iterations,
        launcher_bin=args.launcher_bin,
        policy_path=args.policy,
        docker_image=args.docker_image,
    )
    stats: dict[str, float] = compute_percentiles([float(r["duration_ms"]) for r in records])  # type: ignore[arg-type]
    jsonl_path, csv_path = write_results(records, output_dir=args.output_dir, prefix=f"bench_{args.mode}")
    print(json.dumps({"mode": args.mode, "stats": stats, "jsonl": str(jsonl_path), "csv": str(csv_path)}))


if __name__ == "__main__":
    _main()
