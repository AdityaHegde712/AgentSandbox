"""One long-running bpftrace process shared by many sandbox runs.

A run is keyed by its root PID (the launcher's init process). The controller talks
to trace.bt with kill() calls that use invalid signal numbers: nothing is
delivered, but the kill tracepoint fires. Linux only.
"""

from __future__ import annotations

import collections
import contextlib
import os
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from src.tracer.parser import parse_bpftrace_line, parse_lost_events_line


DEFAULT_BPFTRACE_SCRIPT: Path = Path(__file__).resolve().parent / "trace.bt"
# Below the launcher's 5 s wait for the go byte.
DEFAULT_READY_TIMEOUT_S: float = 4.5
# Must match trace.bt. Signal numbers above 64 are rejected by the kernel.
_TRACK_SIGNAL: int = 1000
_END_SIGNAL: int = 1001
# Perf buffers are per CPU, so a few events can print just after the END marker.
_DEFAULT_SETTLE_S: float = 0.02


@dataclass
class _Run:
    run_id: str
    events: list[dict[str, object]] = field(default_factory=list)
    lost_events: int = 0
    corrupted: bool = False
    tracked: bool = False
    ended: bool = False
    last_line_at: float = 0.0


def _send_marker(pid: int, signal_number: int) -> None:
    with contextlib.suppress(OSError):  # EINVAL is expected.
        os.kill(pid, signal_number)


class SharedTracer:
    """Start bpftrace once, then collect the events of each run separately."""

    def __init__(
        self,
        script: Path = DEFAULT_BPFTRACE_SCRIPT,
        ready_timeout_s: float = DEFAULT_READY_TIMEOUT_S,
        settle_s: float = _DEFAULT_SETTLE_S,
        send_marker: Callable[[int, int], None] = _send_marker,
    ) -> None:
        self._script = script
        self._ready_timeout_s = ready_timeout_s
        self._settle_s = settle_s
        self._send_marker = send_marker
        # Prefixes every line, so a traced path with a newline cannot forge one.
        self._nonce: str = str(secrets.randbits(62))
        self._proc: subprocess.Popen[str] | None = None
        self._threads: list[threading.Thread] = []
        self._changed = threading.Condition()
        self._runs: dict[int, _Run] = {}
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        self._ready = False
        self._dead = False
        self._unassigned_lost = 0

    def __enter__(self) -> SharedTracer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def unassigned_lost_events(self) -> int:
        """Events reported lost while no run was active. Final only after close()."""
        with self._changed:
            return self._unassigned_lost

    def start(self) -> None:
        """Start bpftrace and wait for READY. Raises if it exits or takes too long."""
        if self._proc is not None:
            raise RuntimeError("Tracer session was already started.")
        self._proc = subprocess.Popen(
            ["sudo", "bpftrace", str(self._script), str(os.getpid()), self._nonce],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        for target in (self._drain_stdout, self._drain_stderr):
            thread = threading.Thread(target=target, args=(self._proc,), daemon=True)
            thread.start()
            self._threads.append(thread)

        with self._changed:
            self._changed.wait_for(lambda: self._ready or self._dead, timeout=self._ready_timeout_s)
            if self._ready and not self._dead:
                return
        self.close()
        reason = " ".join(self._stderr_tail).strip()
        raise RuntimeError(f"bpftrace did not report READY within {self._ready_timeout_s}s. {reason}".strip())

    def track_run(self, root_pid: int, run_id: str) -> None:
        """Register a root PID. Returns only once bpftrace confirms it is tracking."""
        if root_pid <= 1:
            raise ValueError(f"Invalid root PID: {root_pid}")
        with self._changed:
            if self._proc is None or self._dead:
                raise RuntimeError("Tracer is not running.")
            if root_pid in self._runs:
                raise ValueError(f"PID {root_pid} is already tracked.")
            run = _Run(run_id=run_id, lost_events=self._unassigned_lost)
            self._unassigned_lost = 0
            self._runs[root_pid] = run

        self._send_marker(root_pid, _TRACK_SIGNAL)
        with self._changed:
            self._changed.wait_for(lambda: run.tracked or self._dead, timeout=self._ready_timeout_s)
            if run.tracked and not self._dead:
                return
            del self._runs[root_pid]
        raise RuntimeError(f"Tracer did not confirm PID {root_pid}.")

    def collect_run(self, root_pid: int, timeout_s: float = 2.0) -> dict[str, object]:
        """Return the trace of a finished run. Call only after its processes have exited."""
        with self._changed:
            run = self._runs[root_pid]
        self._send_marker(root_pid, _END_SIGNAL)
        deadline = time.monotonic() + timeout_s
        with self._changed:
            self._changed.wait_for(lambda: run.ended or self._dead, timeout=timeout_s)
            while run.ended and not self._dead:
                quiet_at = run.last_line_at + self._settle_s
                remaining = min(quiet_at, deadline) - time.monotonic()
                if remaining <= 0:
                    break
                self._changed.wait(remaining)
            del self._runs[root_pid]
            return {
                "events": sorted(run.events, key=lambda event: int(str(event["ts_ns"]))),
                "lost_events": run.lost_events,
                "trace_incomplete": run.lost_events > 0 or run.corrupted or not run.ended,
            }

    def discard_run(self, root_pid: int) -> None:
        """Forget a run that failed before it could be collected."""
        with self._changed:
            self._runs.pop(root_pid, None)

    def close(self) -> None:
        """Stop and reap bpftrace. Safe to call more than once."""
        if self._proc is None:
            return
        self._proc.terminate()
        try:
            self._proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        for thread in self._threads:
            thread.join(timeout=2)
        with self._changed:
            self._dead = True
            self._changed.notify_all()

    def _drain_stdout(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                with self._changed:
                    self._handle_line(line.rstrip("\n"))
                    self._changed.notify_all()
        finally:
            with self._changed:
                self._dead = True
                self._changed.notify_all()

    def _drain_stderr(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            self._stderr_tail.append(line.strip())

    def _handle_line(self, line: str) -> None:
        if not line.strip() or line.startswith("Attaching "):
            return
        if line == "READY":
            self._ready = True
            return

        lost = parse_lost_events_line(line)
        if lost is not None:
            # bpftrace does not say whose events were dropped, so flag every run.
            for run in self._runs.values():
                run.lost_events += lost
            if not self._runs:
                self._unassigned_lost += lost
            return

        parts = line.split("\t", 2)
        if len(parts) != 3 or parts[0] != self._nonce or not parts[1].isdigit():
            self._mark_corrupted()
            return

        run = self._runs.get(int(parts[1]))
        if run is None:
            return
        run.last_line_at = time.monotonic()
        if parts[2] == "TRACK":
            run.tracked = True
        elif parts[2] == "END":
            run.ended = True
        else:
            try:
                event = parse_bpftrace_line(parts[2], run_id=run.run_id)
            except ValueError:
                event = None
            if event is None:
                self._mark_corrupted()
            else:
                run.events.append(event)

    def _mark_corrupted(self) -> None:
        for run in self._runs.values():
            run.corrupted = True
