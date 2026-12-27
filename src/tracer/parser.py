"""Parser for bpftrace TSV output into the AgentSandbox Trace Event JSONL schema."""

from __future__ import annotations

import argparse
import errno as _errno
import json
import re
import sys
from pathlib import Path
from typing import Iterable, TextIO


_KNOWN_SYSCALLS: frozenset[str] = frozenset(
    {"execve", "openat", "connect", "ptrace", "mount", "socket", "unshare", "setns"}
)
_HEADER_PREFIXES: tuple[str, ...] = ("Attaching ", "BEGIN", "END", "READY")
_LOST_EVENTS_RE: re.Pattern[str] = re.compile(r"^Lost\s+(\d+)\s+events?", re.IGNORECASE)


def errno_name(ret: int) -> str | None:
    """Convert a negative Linux syscall return code into an errno symbol name."""
    if ret >= 0:
        return None

    code: int = -ret
    return _errno.errorcode.get(code, f"ERRNO_{code}")


def attribute_blocking_layer(event: dict[str, object]) -> str | None:
    """Infer the sandbox layer that refused a syscall, or None for harmless errors."""
    err: object = event.get("errno")
    if err is None:
        return None

    if err == "EACCES":
        return "landlock"

    if err == "EPERM":
        return "seccomp_or_cap"

    if err == "SIGSYS":
        return "seccomp"

    if err == "EBADF":
        return "fd_hygiene"

    if err == "ESRCH":
        return "namespace"

    # Ignore non-security errors such as ENOENT from normal runtime lookups.
    return None


def parse_lost_events_line(line: str) -> int | None:
    """Return the dropped event count if line is a bpftrace 'Lost N events' notice."""
    match: re.Match[str] | None = _LOST_EVENTS_RE.match(line.strip())
    if match is None:
        return None
    return int(match.group(1))


def parse_bpftrace_line(line: str, run_id: str) -> dict[str, object] | None:
    """Parse one TSV line from trace.bt into a Trace Event dict.

    Returns None for blank lines, lifecycle banners, and 'Lost N events' notices.
    Raises ValueError on malformed event lines.
    """
    cleaned: str = line.strip()
    if not cleaned:
        return None

    if cleaned.startswith(_HEADER_PREFIXES):
        return None

    if parse_lost_events_line(cleaned) is not None:
        return None

    parts: list[str] = cleaned.split("\t")
    if len(parts) != 5:
        raise ValueError(f"Expected 5 TSV columns from bpftrace, got {len(parts)}: {cleaned!r}")

    ts_raw, pid_raw, syscall, target, ret_raw = parts
    if syscall not in _KNOWN_SYSCALLS:
        raise ValueError(f"Unsupported syscall '{syscall}' in trace line: {cleaned!r}")

    ret_code: int = int(ret_raw)
    return {
        "run_id": run_id,
        "pid": int(pid_raw),
        "syscall": syscall,
        "target": target,
        "ret": ret_code,
        "errno": errno_name(ret_code),
        "ts_ns": int(ts_raw),
    }


def parse_bpftrace_stream_with_stats(
    lines: Iterable[str],
    run_id: str,
    allowed_pids: set[int] | None = None,
) -> dict[str, object]:
    """Parse bpftrace lines into events plus lost-event metadata."""
    events: list[dict[str, object]] = []
    lost_events: int = 0
    for line in lines:
        dropped: int | None = parse_lost_events_line(line)
        if dropped is not None:
            lost_events += dropped
            continue

        event: dict[str, object] | None = parse_bpftrace_line(line, run_id=run_id)
        if event is None:
            continue

        if allowed_pids is not None and event["pid"] not in allowed_pids:
            continue

        events.append(event)

    return {
        "events": events,
        "lost_events": lost_events,
        "trace_incomplete": lost_events > 0,
    }


def parse_bpftrace_stream(
    lines: Iterable[str],
    run_id: str,
    allowed_pids: set[int] | None = None,
) -> list[dict[str, object]]:
    """Parse a stream of bpftrace lines into Trace Event dictionaries."""
    return parse_bpftrace_stream_with_stats(lines, run_id=run_id, allowed_pids=allowed_pids)["events"]  # type: ignore[return-value]


def write_events_jsonl(events: Iterable[dict[str, object]], stream: TextIO) -> None:
    """Serialize Trace Event dictionaries as UTF-8 JSONL lines."""
    for event in events:
        stream.write(json.dumps(event) + "\n")


def _main() -> None:
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description="Convert bpftrace TSV output into Trace Event JSONL."
    )
    parser.add_argument("--run-id", required=True, help="Sandbox run identifier.")
    parser.add_argument("--input", type=Path, help="Optional input file path (defaults to stdin).")
    parser.add_argument("--output", type=Path, help="Optional output JSONL path (defaults to stdout).")
    args: argparse.Namespace = parser.parse_args()

    if args.input is not None:
        raw_lines: list[str] = args.input.read_text(encoding="utf-8").splitlines()
    else:
        raw_lines = sys.stdin.read().splitlines()

    events: list[dict[str, object]] = parse_bpftrace_stream(raw_lines, run_id=args.run_id)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8", newline="\n") as handle:
            write_events_jsonl(events, handle)
    else:
        write_events_jsonl(events, sys.stdout)


if __name__ == "__main__":
    _main()
