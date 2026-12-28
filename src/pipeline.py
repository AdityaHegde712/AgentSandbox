"""End-to-end AgentSandbox pipeline: gate -> launcher (two-pipe handoff) -> tracer -> evaluator."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Callable

from src.eval.runner import parse_run_result
from src.gate.adapter import GateMode, MaliceGate
from src.tracer.parser import parse_bpftrace_stream_with_stats
from src.tracer.session import DEFAULT_BPFTRACE_SCRIPT, DEFAULT_READY_TIMEOUT_S, SharedTracer


_TRACER_READY_TIMEOUT_S: float = DEFAULT_READY_TIMEOUT_S
LauncherFn = Callable[[list[str], str, Path, Path, bool], tuple[dict[str, object], dict[str, object]]]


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
    bpftrace_script: Path = DEFAULT_BPFTRACE_SCRIPT,
    tracer: SharedTracer | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Execute the Rust launcher, traced if enable_tracer is set or a tracer is given.

    Without a shared tracer, one is started for this run only.
    Returns the Run Result and the trace: events, lost_events, trace_incomplete.
    """
    if tracer is not None:
        return _run_traced(command, run_id, launcher_bin, policy_path, tracer)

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
        return parse_run_result(proc.stdout), parse_bpftrace_stream_with_stats([], run_id=run_id)

    # Ready before the launcher starts, so start-up cannot exceed its go-byte wait.
    with SharedTracer(bpftrace_script, ready_timeout_s=_TRACER_READY_TIMEOUT_S) as session:
        run_result, trace = _run_traced(command, run_id, launcher_bin, policy_path, session)

    # bpftrace can report losses while shutting down, so read the count after close().
    late_lost: int = session.unassigned_lost_events
    if late_lost:
        trace["lost_events"] = int(str(trace["lost_events"])) + late_lost
        trace["trace_incomplete"] = True
    return run_result, trace


def _run_traced(
    command: list[str],
    run_id: str,
    launcher_bin: Path,
    policy_path: Path,
    tracer: SharedTracer,
) -> tuple[dict[str, object], dict[str, object]]:
    """Two-pipe handoff (Design_Doc_Final.md 6.5) against a running tracer.

    The launcher writes its init PID and waits for the go byte before it forks
    the command. The byte is sent only after the tracer confirms that PID.
    """
    pid_r, pid_w = os.pipe()
    go_r, go_w = os.pipe()
    os.set_inheritable(pid_w, True)
    os.set_inheritable(go_r, True)

    argv = build_launcher_argv(launcher_bin, policy_path, run_id, command, pid_fd=pid_w, go_fd=go_r)
    launcher_proc: subprocess.Popen[str] | None = None
    root_pid: int | None = None
    collected: bool = False
    try:
        try:
            launcher_proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                pass_fds=(pid_w, go_r),
            )
        finally:
            os.close(pid_w)
            os.close(go_r)

        try:
            root_pid = _read_pid_from_fd(pid_r)
            tracer.track_run(root_pid, run_id)
            os.write(go_w, b"\x01")
        except (ValueError, BrokenPipeError) as exc:
            # The launcher exited early; its stderr says why.
            launcher_proc.kill()
            _, early_stderr = launcher_proc.communicate()
            raise RuntimeError(
                f"Launcher failed (exit {launcher_proc.returncode}): {early_stderr.strip()}"
            ) from exc

        stdout, stderr = launcher_proc.communicate()
        if launcher_proc.returncode != 0:
            raise RuntimeError(f"Launcher failed (exit {launcher_proc.returncode}): {stderr.strip()}")
        trace: dict[str, object] = tracer.collect_run(root_pid)
        collected = True
        return parse_run_result(stdout), trace
    finally:
        os.close(pid_r)
        os.close(go_w)
        if launcher_proc is not None and launcher_proc.poll() is None:
            launcher_proc.kill()
            launcher_proc.communicate()
        if root_pid is not None and not collected:
            tracer.discard_run(root_pid)


def run_pipeline(
    command: str,
    run_id: str,
    policy_path: Path,
    launcher_bin: Path,
    mode: GateMode = "audit",
    enable_tracer: bool = False,
    gate: MaliceGate | None = None,
    launcher_fn: LauncherFn | None = None,
    tracer: SharedTracer | None = None,
) -> dict[str, object]:
    """Run one command through gate -> launcher -> optional eBPF tracer.

    Pass a started SharedTracer to reuse it across runs; the caller closes it.
    """
    active_gate: MaliceGate = gate if gate is not None else MaliceGate()
    gate_verdict: dict[str, object] = active_gate.classify(command, mode=mode)

    if mode == "enforce" and gate_verdict.get("verdict") == "block":
        return {
            "run_id": run_id,
            "gate_verdict": gate_verdict,
            "executed": False,
            "run_result": None,
            "trace_events": [],
            "lost_events": 0,
            "trace_incomplete": False,
        }

    if not command.strip():
        raise ValueError("Command string must not be empty.")

    # Invoke via sh -c so pipes, redirects, and $() run inside the sandbox.
    argv_cmd: list[str] = ["sh", "-c", command]

    run_result: dict[str, object]
    trace: dict[str, object]
    if launcher_fn is not None:
        run_result, trace = launcher_fn(argv_cmd, run_id, launcher_bin, policy_path, enable_tracer)
    else:
        run_result, trace = _run_with_launcher(
            argv_cmd, run_id, launcher_bin, policy_path, enable_tracer, tracer=tracer
        )
    return {
        "run_id": run_id,
        "gate_verdict": gate_verdict,
        "executed": True,
        "run_result": run_result,
        "trace_events": trace["events"],
        "lost_events": trace["lost_events"],
        "trace_incomplete": trace["trace_incomplete"],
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
