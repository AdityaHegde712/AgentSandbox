"""Unit tests for the eBPF bpftrace output parser and layer attribution."""

from __future__ import annotations

import errno

import pytest

from src.tracer.parser import (
    attribute_blocking_layer,
    errno_name,
    parse_bpftrace_line,
    parse_bpftrace_stream,
    parse_bpftrace_stream_with_stats,
    parse_lost_events_line,
)


def test_errno_name_maps_common_linux_codes() -> None:
    assert errno_name(0) is None
    assert errno_name(3) is None
    assert errno_name(-errno.EACCES) == "EACCES"
    assert errno_name(-errno.EPERM) == "EPERM"
    assert errno_name(-errno.EBADF) == "EBADF"
    assert errno_name(-999) == "ERRNO_999"


def test_parse_bpftrace_line_emits_frozen_schema() -> None:
    raw = f"1734900000000\t4123\topenat\t/home/user/.ssh/id_rsa\t-{errno.EACCES}"
    event = parse_bpftrace_line(raw, run_id="run-001")
    assert event == {
        "run_id": "run-001",
        "pid": 4123,
        "syscall": "openat",
        "target": "/home/user/.ssh/id_rsa",
        "ret": -errno.EACCES,
        "errno": "EACCES",
        "ts_ns": 1734900000000,
    }


def test_parse_bpftrace_line_skips_banners_and_blanks() -> None:
    assert parse_bpftrace_line("", run_id="run-001") is None
    assert parse_bpftrace_line("Attaching 6 probes...", run_id="run-001") is None


def test_parse_bpftrace_line_rejects_malformed_input() -> None:
    with pytest.raises(ValueError, match="Expected 5 TSV columns"):
        parse_bpftrace_line("bad\tline", run_id="run-001")

    with pytest.raises(ValueError, match="Unsupported syscall"):
        parse_bpftrace_line("100\t1\tunlink\t/tmp/x\t0", run_id="run-001")


def test_parse_bpftrace_stream_filters_allowed_pids() -> None:
    lines = [
        "Attaching 6 probes...",
        "1000\t10\texecve\t/bin/ls\t0",
        "1001\t99\topenat\t/etc/passwd\t0",
        f"1002\t10\tconnect\tfd=3\t-{errno.EPERM}",
    ]
    events = parse_bpftrace_stream(lines, run_id="run-007", allowed_pids={10})
    assert [ev["syscall"] for ev in events] == ["execve", "connect"]
    assert events[1]["errno"] == "EPERM"


def test_attribute_blocking_layer() -> None:
    assert attribute_blocking_layer({"errno": None}) is None
    assert attribute_blocking_layer({"errno": "EACCES"}) == "landlock"
    assert attribute_blocking_layer({"errno": "EPERM"}) == "seccomp_or_cap"
    assert attribute_blocking_layer({"errno": "SIGSYS"}) == "seccomp"
    assert attribute_blocking_layer({"errno": "EBADF"}) == "fd_hygiene"
    assert attribute_blocking_layer({"errno": "ESRCH"}) == "namespace"
    assert attribute_blocking_layer({"errno": "ENOENT"}) is None


def test_parse_lost_events_does_not_crash() -> None:
    assert parse_lost_events_line("Lost 8201 events") == 8201
    assert parse_lost_events_line("READY") is None
    assert parse_bpftrace_line("Lost 8201 events", run_id="run-fb") is None
    assert parse_bpftrace_line("READY", run_id="run-fb") is None

    parsed = parse_bpftrace_stream_with_stats(
        [
            "READY",
            "1000\t10\texecve\t/bin/sh\t0",
            "Lost 8201 events",
            f"1001\t10\tmount\t<unreadable>\t-{errno.EPERM}",
        ],
        run_id="run-fb",
    )
    assert parsed["lost_events"] == 8201
    assert parsed["trace_incomplete"] is True
    assert len(parsed["events"]) == 2  # type: ignore[arg-type]


@pytest.mark.parametrize("syscall", ["ptrace", "mount", "socket", "unshare", "setns"])
def test_parse_extended_security_syscalls(syscall: str) -> None:
    raw = f"2000\t55\t{syscall}\ttarget\t-{errno.EPERM}"
    event = parse_bpftrace_line(raw, run_id="run-sec")
    assert event is not None
    assert event["syscall"] == syscall
    assert event["errno"] == "EPERM"
