"""End-to-end AgentSandbox pipeline: gate -> launcher (two-pipe handoff) -> tracer -> evaluator."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Callable

from src.eval.runner import parse_run_result
from src.gate.adapter import GateMode, MaliceGate
from src.tracer.parser import parse_bpftrace_stream


_DEFAULT_BPFTRACE_SCRIPT: Path = Path(__file__).resolve().parent / "tracer" / "trace.bt"
LauncherFn = Callable[[list[str], str, Path, Path, bool], tuple[dict[str, object], list[dict[str, object]]]]


def build_launcher_argv(
    launcher_bin: Path,
    policy_path: Path,
    run_id: str,
    command: list[str],
    pid_fd: int | None = None,
    go_fd: int | None = None,
) -> list[str]:
    """Construct the launcher CLI invocation matching Design_Doc_Final.md section 5.7."""
    argv: list[str] = [str(launcher_bin), "--policy", str(policy_path), "--run-id", run_id]
    if pid_fd is not None and go_fd is not None:
        argv.extend(["--pid-fd", str(pid_fd), "--go-fd", str(go_fd)])
    elif pid_fd is not None or go_fd is not None:
        raise ValueError("Both pid_fd and go_fd must be provided together.")
    argv.extend(["--", *command])
    return argv


def _read_pid_from_fd(read_fd: int) -> int:
    """Read newline-terminated init PID written by the launcher."""
    chunks: list[bytes] = []
    while True:
        data: bytes = os.read(read_fd, 64)
        if not data:
            break
        chunks.append(data)
        if b"\n" in data:
            break
    raw_pid: str = b"".join(chunks).decode("utf-8").strip()
    if not raw_pid.isdigit():
        raise ValueError(f"Invalid PID received on --pid-fd: {raw_pid!r}")
    return int(raw_pid)


def _run_with_launcher(
    command: list[str],
    run_id: str,
    launcher_bin: Path,
    policy_path: Path,
    enable_tracer: bool,
    bpftrace_script: Path = _DEFAULT_BPFTRACE_SCRIPT,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Execute the Rust launcher with optional two-pipe bpftrace attachment."""
    if not enable_tracer:
        argv: list[str] = build_launcher_argv(launcher_bin, policy_path, run_id, command)
        proc: subprocess.CompletedProcess[str] = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Launcher failed (exit {proc.returncode}): {proc.stderr.strip()}")
        return parse_run_result(proc.stdout), []

    # Two-pipe handoff (Design_Doc_Final.md 6.5): launcher writes init PID,
    # waits for go byte while bpftrace attaches, then forks the command.
    pid_r, pid_w = os.pipe()
    go_r, go_w = os.pipe()
    os.set_inheritable(pid_w, True)
    os.set_inheritable(go_r, True)

    argv = build_launcher_argv(launcher_bin, policy_path, run_id, command, pid_fd=pid_w, go_fd=go_r)
    launcher_proc: subprocess.Popen[str] = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        pass_fds=(pid_w, go_r),
    )
    os.close(pid_w)
    os.close(go_r)

    tracer_proc: subprocess.Popen[str] | None = None
    try:
        target_pid: int = _read_pid_from_fd(pid_r)
        tracer_proc = subprocess.Popen(
            ["sudo", "bpftrace", str(bpftrace_script), str(target_pid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.25)
        os.write(go_w, b"\x01")
    finally:
        os.close(pid_r)
        os.close(go_w)

    stdout, stderr = launcher_proc.communicate()
    trace_lines: list[str] = []
    if tracer_proc is not None:
        tracer_proc.terminate()
        try:
            tracer_out, _tracer_err = tracer_proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            tracer_proc.kill()
            tracer_out, _tracer_err = tracer_proc.communicate()
        trace_lines = tracer_out.splitlines()

    if launcher_proc.returncode != 0:
        raise RuntimeError(f"Launcher failed (exit {launcher_proc.returncode}): {stderr.strip()}")

    events: list[dict[str, object]] = parse_bpftrace_stream(trace_lines, run_id=run_id)
    return parse_run_result(stdout), events


def run_pipeline(
    command: str,
    run_id: str,
    policy_path: Path,
    launcher_bin: Path,
    mode: GateMode = "audit",
    enable_tracer: bool = False,
    gate: MaliceGate | None = None,
    launcher_fn: LauncherFn | None = None,
) -> dict[str, object]:
    """Run one command through gate -> launcher -> optional eBPF tracer."""
    active_gate: MaliceGate = gate if gate is not None else MaliceGate()
    gate_verdict: dict[str, object] = active_gate.classify(command, mode=mode)

    if mode == "enforce" and gate_verdict.get("verdict") == "block":
        return {
            "run_id": run_id,
            "gate_verdict": gate_verdict,
            "executed": False,
            "run_result": None,
            "trace_events": [],
        }

    if not command.strip():
        raise ValueError("Command string must not be empty.")

    # Invoke via sh -c so pipes, redirects, and $() run inside the sandbox.
    argv_cmd: list[str] = ["sh", "-c", command]

    executor: LauncherFn = launcher_fn if launcher_fn is not None else _run_with_launcher
    run_result, trace_events = executor(argv_cmd, run_id, launcher_bin, policy_path, enable_tracer)
    return {
        "run_id": run_id,
        "gate_verdict": gate_verdict,
        "executed": True,
        "run_result": run_result,
        "trace_events": trace_events,
    }


def _main() -> None:
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description="Run a command through AgentSandbox (gate -> launcher -> tracer)."
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--launcher-bin", type=Path, required=True)
    parser.add_argument("--mode", choices=("enforce", "audit"), default="audit")
    parser.add_argument("--trace", action="store_true", help="Attach bpftrace via two-pipe handoff.")
    parser.add_argument("command", help="Shell command string to evaluate and run.")
    args: argparse.Namespace = parser.parse_args()

    payload: dict[str, object] = run_pipeline(
        command=args.command,
        run_id=args.run_id,
        policy_path=args.policy,
        launcher_bin=args.launcher_bin,
        mode=args.mode,
        enable_tracer=args.trace,
    )
    print(json.dumps(payload))


if __name__ == "__main__":
    _main()
