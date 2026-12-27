# Tracer loses events and crashes on a fork bomb (2026-12-27)

Issue: https://github.com/AdityaHegde712/AgentSandbox/issues/15 (related: #14, command starts before tracer is ready)

## Summary
- The fork bomb was contained by the launcher, but with the tracer on the pipeline crashed:
  `ValueError: Expected 5 TSV columns from bpftrace, got 1: 'Lost 8201 events'`
- Confirmed: `parser.py` cannot read the lost-events line.
- Likely, not tested: `pipeline.py` reads tracer output only after the command ends, so the pipe fills, bpftrace waits and the kernel buffer overflows. bpftrace may also be too slow for the flood.

## Current flow
```mermaid
flowchart LR
    C[sandboxed command] -->|syscalls| K["kernel event buffer (limited size)"]
    K --> B[bpftrace]
    B --> P["stdout pipe (about 64 KB)"]
    P -. "read only after the command ends" .-> R["pipeline.py + parser.py"]
```

## Suggested flow
```mermaid
flowchart LR
    C[sandboxed command] -->|syscalls| K["kernel event buffer (larger)"]
    K --> B[bpftrace]
    B --> P[stdout pipe]
    P -->|"read while the command runs"| W[reader thread]
    W -->|event line| E[saved events]
    W -->|"Lost N events"| L["lost counter, trace marked incomplete"]
```

## Fix
1. Parser counts `Lost N events` and continues.
2. Result marks the trace incomplete.
3. Background thread reads tracer output while the command runs.
4. Optional: larger buffer (`BPFTRACE_PERF_RB_PAGES`).

## Check
Compare the lost count with and without the reader thread.
