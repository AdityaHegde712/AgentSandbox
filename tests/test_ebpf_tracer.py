"""Unit tests for the eBPF bpftrace output parser and layer attribution."""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from src.tracer.parser import (
    attribute_blocking_layer,
    errno_name,
    parse_bpftrace_line,
    parse_bpftrace_stream,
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
    assert attribute_blocking_layer({"errno": "ENOENT"}) == "os_other"


def test_parse_bpftrace_line_supports_ptrace_mount_and_socket() -> None:
    samples = [
        (f"2001\t20\tptrace\tpid=1\t-{errno.EPERM}", "ptrace", "EPERM"),
        (f"2002\t20\tmount\t/tmp\t-{errno.EPERM}", "mount", "EPERM"),
        (f"2003\t20\tsocket\tfamily=2,type=2\t-{errno.EACCES}", "socket", "EACCES"),
    ]
    for raw, expected_syscall, expected_errno in samples:
        event = parse_bpftrace_line(raw, run_id="run-sec")
        assert event is not None
        assert event["syscall"] == expected_syscall
        assert event["errno"] == expected_errno


def test_trace_bt_defines_ptrace_mount_and_socket_tracepoints() -> None:
    trace_bt = Path(__file__).resolve().parents[1] / "src" / "tracer" / "trace.bt"
    content = trace_bt.read_text(encoding="utf-8")
    for syscall in ("ptrace", "mount", "socket"):
        assert f"tracepoint:syscalls:sys_enter_{syscall}" in content
        assert f"tracepoint:syscalls:sys_exit_{syscall}" in content
