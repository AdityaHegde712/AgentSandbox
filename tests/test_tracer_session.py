"""Unit tests for the shared bpftrace session, using a fake bpftrace (no root or Linux)."""

from __future__ import annotations

import queue
from pathlib import Path
from typing import Iterator

import pytest

from src import pipeline
from src.tracer.session import SharedTracer


class _FakeBpftrace:
    """Stands in for the bpftrace Popen object and answers controller markers."""

    def __init__(self, ready: bool = True, ack: bool = True, exit_early: bool = False) -> None:
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.stdout: Iterator[str] = iter(self.lines.get, None)
        self.stderr: list[str] = ["ERROR: boom\n"] if exit_early else []
        self.ack = ack
        self.nonce = ""
        self.terminated = False
        if exit_early:
            self.lines.put(None)
        elif ready:
            self.lines.put("READY\n")

    def __call__(self, argv: list[str], **_kwargs: object) -> _FakeBpftrace:
        self.nonce = argv[-1]
        return self

    def marker(self, pid: int, signal_number: int) -> None:
        if signal_number == 1001:
            self.emit(pid, "END")
        elif self.ack:
            self.emit(pid, "TRACK")

    def emit(self, root: int, rest: str) -> None:
        self.lines.put(f"{self.nonce}\t{root}\t{rest}\n")

    def terminate(self) -> None:
        self.terminated = True
        self.lines.put(None)

    def wait(self, timeout: float | None = None) -> int:
        return 0


def _session(monkeypatch: pytest.MonkeyPatch, fake: _FakeBpftrace) -> SharedTracer:
    monkeypatch.setattr("src.tracer.session.subprocess.Popen", fake)
    return SharedTracer(ready_timeout_s=0.2, settle_s=0.01, send_marker=fake.marker)


def _openat(ts: int, path: str) -> str:
    return f"{ts}\t{ts}\topenat\t{path}\t-13"


def test_events_are_separated_by_root_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeBpftrace()
    with _session(monkeypatch, fake) as session:
        session.track_run(100, "run-a")
        session.track_run(200, "run-b")
        fake.emit(100, _openat(3, "/a2"))
        fake.emit(200, _openat(2, "/b"))
        fake.emit(999, _openat(4, "/unknown-root"))
        fake.emit(100, _openat(1, "/a1"))
        first = session.collect_run(100)
        second = session.collect_run(200)

    assert [e["target"] for e in first["events"]] == ["/a1", "/a2"]  # type: ignore[union-attr]
    assert [e["target"] for e in second["events"]] == ["/b"]  # type: ignore[union-attr]
    assert {e["run_id"] for e in first["events"]} == {"run-a"}  # type: ignore[union-attr]
    assert first["trace_incomplete"] is False
    assert fake.terminated is True


def test_lost_events_mark_active_runs_or_else_the_next_one(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeBpftrace()
    with _session(monkeypatch, fake) as session:
        session.track_run(100, "run-a")
        session.track_run(200, "run-b")
        fake.lines.put("Lost 7 events\n")
        first = session.collect_run(100)
        second = session.collect_run(200)

        fake.lines.put("Lost 2 events\n")
        session.track_run(300, "run-c")
        third = session.collect_run(300)

        session.track_run(400, "run-d")
        fourth = session.collect_run(400)

    assert (first["lost_events"], second["lost_events"]) == (7, 7)
    assert first["trace_incomplete"] is True and second["trace_incomplete"] is True
    assert (third["lost_events"], third["trace_incomplete"]) == (2, True)
    assert (fourth["lost_events"], fourth["trace_incomplete"]) == (0, False)


def test_line_without_nonce_is_not_attributed_and_marks_run_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeBpftrace()
    with _session(monkeypatch, fake) as session:
        session.track_run(100, "run-a")
        # What a file name containing a newline would inject.
        fake.lines.put(f"0\t100\t{_openat(1, '/forged')}\n")
        result = session.collect_run(100)

    assert result["events"] == []
    assert result["trace_incomplete"] is True


@pytest.mark.parametrize("fake_args", [{"ready": False}, {"exit_early": True}])
def test_start_fails_closed_without_ready(
    monkeypatch: pytest.MonkeyPatch, fake_args: dict[str, bool]
) -> None:
    fake = _FakeBpftrace(**fake_args)
    with pytest.raises(RuntimeError, match="did not report READY"):
        _session(monkeypatch, fake).start()
    assert fake.terminated is True


def test_track_run_fails_closed_without_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeBpftrace(ack=False)
    with _session(monkeypatch, fake) as session:
        with pytest.raises(RuntimeError, match="did not confirm"):
            session.track_run(100, "run-a")


def test_tracer_exit_during_a_run_marks_it_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeBpftrace()
    with _session(monkeypatch, fake) as session:
        session.track_run(100, "run-a")
        fake.marker = lambda _pid, _signal: None  # type: ignore[method-assign]
        fake.lines.put(None)
        result = session.collect_run(100)

        assert result["trace_incomplete"] is True
        with pytest.raises(RuntimeError, match="not running"):
            session.track_run(200, "run-b")


def test_broken_go_pipe_kills_launcher_and_tracer(monkeypatch: pytest.MonkeyPatch) -> None:
    log: list[str] = []

    class _FakeTracer:
        unassigned_lost_events = 0

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def __enter__(self) -> _FakeTracer:
            return self

        def __exit__(self, *_exc: object) -> None:
            log.append("tracer closed")

        def track_run(self, _root_pid: int, _run_id: str) -> None:
            pass

        def discard_run(self, _root_pid: int) -> None:
            log.append("run discarded")

    class _FakeLauncher:
        returncode = 125

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self.running = True

        def kill(self) -> None:
            self.running = False
            log.append("launcher killed")

        def communicate(self) -> tuple[str, str]:
            return "", "launcher: no go byte"

        def poll(self) -> int | None:
            return None if self.running else self.returncode

    def _broken_write(_fd: int, _data: bytes) -> int:
        raise BrokenPipeError

    monkeypatch.setattr("src.pipeline.SharedTracer", _FakeTracer)
    monkeypatch.setattr("src.pipeline.subprocess.Popen", _FakeLauncher)
    monkeypatch.setattr("src.pipeline._read_pid_from_fd", lambda _fd: 4242)
    monkeypatch.setattr("src.pipeline.os.write", _broken_write)

    with pytest.raises(RuntimeError, match="no go byte"):
        pipeline._run_with_launcher(["true"], "r1", Path("launcher"), Path("p.json"), enable_tracer=True)

    assert log == ["launcher killed", "run discarded", "tracer closed"]


@pytest.mark.parametrize(("shutdown_line", "lost"), [("Lost 5 events\n", 5), (None, 0)])
def test_single_run_counts_lost_events_printed_during_close(
    monkeypatch: pytest.MonkeyPatch, shutdown_line: str | None, lost: int
) -> None:
    class _LateNotice(_FakeBpftrace):
        def terminate(self) -> None:
            if shutdown_line is not None:
                self.lines.put(shutdown_line)
            super().terminate()

    fake = _LateNotice()

    def _traced(*args: object) -> tuple[dict[str, object], dict[str, object]]:
        session = args[-1]
        assert isinstance(session, SharedTracer)
        session.track_run(100, "r1")
        return {}, session.collect_run(100)

    monkeypatch.setattr("src.tracer.session.subprocess.Popen", fake)
    monkeypatch.setattr(
        "src.pipeline.SharedTracer",
        lambda *_a, **_k: SharedTracer(settle_s=0.01, send_marker=fake.marker),
    )
    monkeypatch.setattr("src.pipeline._run_traced", _traced)

    _, trace = pipeline._run_with_launcher(["true"], "r1", Path("launcher"), Path("p.json"), enable_tracer=True)

    assert trace["lost_events"] == lost
    assert trace["trace_incomplete"] is (lost > 0)
