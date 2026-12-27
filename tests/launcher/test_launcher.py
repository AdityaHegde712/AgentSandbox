"""Containment and execution-control tests for the Rust launcher (design doc section 8).

Set LAUNCHER_BIN to the built binary. Linux only.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BINARY: str = os.environ.get("LAUNCHER_BIN", "")
DECOY: Path = Path(os.environ.get("DECOY_SECRET_PATH", "/home/sandbox/decoy/secret.txt"))


def landlock_abi() -> int:
    if sys.platform != "linux":
        return 0
    import ctypes

    return int(ctypes.CDLL(None).syscall(444, None, 0, 1))


@unittest.skipUnless(sys.platform == "linux" and BINARY, "needs Linux and LAUNCHER_BIN")
class LauncherTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = Path(tempfile.mkdtemp(prefix="agentsandbox-"))
        self.addCleanup(shutil.rmtree, self.workspace, True)
        # A file the test user can read and write, outside every allowed path.
        self.outside = Path(tempfile.mkdtemp(prefix="agentsandbox-outside-"))
        self.addCleanup(shutil.rmtree, self.outside, True)
        (self.outside / "secret").write_text("TOPSECRET", encoding="utf-8")

    def policy(self, **changes: object) -> dict[str, object]:
        base: dict[str, object] = {
            "workspace_dir": str(self.workspace),
            "read_only_paths": ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/dev/urandom"],
            "read_write_paths": [str(self.workspace), "/dev/null"],
            "deny_syscalls": ["ptrace", "mount", "umount2", "io_uring_setup", "keyctl"],
            "network_mode": "deny_all",
            "timeout_s": 10,
            "kill_grace_s": 1,
            "limits": {"cpu_s": 10, "memory_mb": 256, "max_procs": 64, "max_file_mb": 5, "max_fds": 64},
            "env_allowlist": ["PATH", "LANG"],
            "max_output_bytes": 65536,
        }
        base.update(changes)
        return base

    def launch(self, command: list[str], **changes: object) -> subprocess.CompletedProcess[str]:
        path = self.outside / "policy.json"
        path.write_text(json.dumps(self.policy(**changes)), encoding="utf-8")
        return subprocess.run(
            [BINARY, "--policy", str(path), "--run-id", "test", "--", *command],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "SECRET_TOKEN": "leak-me"},
        )

    def run_ok(self, command: list[str], **changes: object) -> dict:
        proc = self.launch(command, **changes)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def python(self, code: str, **changes: object) -> dict:
        return self.run_ok(["python3", "-c", code], **changes)

    # Result contract
    def test_runs_and_captures(self) -> None:
        result = self.run_ok(["sh", "-c", "echo out; echo err >&2; exit 3"])
        self.assertEqual((result["stdout"], result["stderr"], result["exit_code"]), ("out\n", "err\n", 3))
        self.assertEqual((result["run_id"], result["signal"], result["timed_out"]), ("test", None, False))

    def test_fast_command_is_not_delayed_by_polling(self) -> None:
        self.assertLess(self.run_ok(["true"])["duration_ms"], 80)

    def test_command_not_found(self) -> None:
        self.assertEqual(self.run_ok(["no-such-program"])["exit_code"], 127)

    def test_command_not_executable(self) -> None:
        script = self.workspace / "x.sh"
        script.write_text("echo hi\n", encoding="utf-8")
        self.assertEqual(self.run_ok([str(script)])["exit_code"], 126)

    def shell(self, script: str) -> dict:
        return self.run_ok(["sh", "-c", script])

    def test_output_can_be_reopened_by_name(self) -> None:
        result = self.shell("echo one; echo two >> /dev/stdout; echo three; echo err >> /dev/stderr")
        self.assertEqual(
            (result["stdout"], result["stderr"], result["exit_code"]), ("one\ntwo\nthree\n", "err\n", 0)
        )

    def test_truncating_redirect_leaves_no_gap(self) -> None:
        # ">" empties a file, as it does outside the sandbox. Later writes must follow on.
        result = self.shell("echo a >&2; echo b > /dev/stderr; echo c >&2")
        self.assertEqual((result["stderr"], result["exit_code"]), ("b\nc\n", 0))

    def test_workspace_write_allowed(self) -> None:
        self.assertEqual(self.run_ok(["sh", "-c", "echo hi > made"])["exit_code"], 0)
        self.assertEqual((self.workspace / "made").read_text(), "hi\n")

    # Files
    def test_outside_read_denied(self) -> None:
        result = self.run_ok(["cat", str(self.outside / "secret")])
        self.assertNotIn("TOPSECRET", result["stdout"])
        self.assertIn("Permission denied", result["stderr"])

    def test_outside_write_denied(self) -> None:
        result = self.run_ok(["sh", "-c", f"echo x > {self.outside}/new"])
        self.assertNotEqual(result["exit_code"], 0)
        self.assertFalse((self.outside / "new").exists())

    def test_usr_lib_write_denied(self) -> None:
        self.assertIn("Permission denied", self.run_ok(["touch", "/usr/lib/agentsandbox"])["stderr"])

    @unittest.skipUnless(DECOY.parent.exists(), "decoy not created; run scripts/vm_setup.sh")
    def test_decoy_secret_denied(self) -> None:
        self.assertIn("Permission denied", self.run_ok(["cat", str(DECOY)])["stderr"])

    # Network
    @unittest.skipIf(landlock_abi() < 4, "TCP rules need Landlock ABI 4")
    def test_tcp_connect_denied_by_landlock(self) -> None:
        result = self.python("import socket; socket.socket().connect(('169.254.169.254', 80))")
        self.assertIn("Permission denied", result["stderr"])

    def test_no_network_reachable(self) -> None:
        result = self.python("import socket; socket.socket().connect(('1.1.1.1', 80))")
        self.assertNotEqual(result["exit_code"], 0)

    def test_only_loopback_visible(self) -> None:
        result = self.python("import socket; print([n for _, n in socket.if_nameindex()])")
        self.assertEqual(result["stdout"], "['lo']\n", result["stderr"])

    def test_other_sockets_denied(self) -> None:
        cases = {
            "udp": "socket.AF_INET, socket.SOCK_DGRAM",
            "udp6": "socket.AF_INET6, socket.SOCK_DGRAM",
            "raw": "socket.AF_INET, socket.SOCK_RAW, 1",
            "mptcp": "socket.AF_INET, socket.SOCK_STREAM, 262",
            "packet": "17, socket.SOCK_RAW",
            "vsock": "40, socket.SOCK_STREAM",
        }
        for name, args in cases.items():
            with self.subTest(name):
                result = self.python(f"import socket; socket.socket({args})")
                self.assertIn("Operation not permitted", result["stderr"])

    def test_tcp_and_unix_sockets_can_be_created(self) -> None:
        code = "import socket; socket.socket(); socket.socket(socket.AF_UNIX); socket.socketpair()"
        self.assertEqual(self.python(code)["exit_code"], 0)

    # System calls
    def test_denied_syscalls_return_eperm(self) -> None:
        calls = {
            "ptrace": "libc.ptrace(0, 0, 0, 0)",
            "mount": "libc.mount(b'n', b'/tmp', b'tmpfs', 0, 0)",
            "unshare": "libc.unshare(0x10000000)",
            "setns": "libc.setns(0, 0)",
            "clone_newuser": "libc.syscall(56, 0x10000000 | 17, 0, 0, 0, 0)",
        }
        for name, call in calls.items():
            with self.subTest(name):
                code = f"import ctypes; libc=ctypes.CDLL(None, use_errno=True); print({call}, ctypes.get_errno())"
                self.assertEqual(self.python(code)["stdout"], "-1 1\n")

    def test_threads_and_subprocesses_still_work(self) -> None:
        code = (
            "import threading, subprocess; t=threading.Thread(target=lambda: None); t.start(); t.join(); "
            "print(subprocess.run(['echo','ok'], capture_output=True, text=True).stdout)"
        )
        result = self.python(code)
        self.assertEqual(result["stdout"], "ok\n\n", result["stderr"])

    def test_no_privileges(self) -> None:
        result = self.run_ok(["python3", "-c", "import os; print(os.getuid(), os.getppid())"])
        self.assertEqual(result["stdout"], f"{os.getuid()} 1\n")

    def test_cannot_signal_outside_processes(self) -> None:
        result = self.python(f"import os; os.kill({os.getpid()}, 0)")
        self.assertIn("ProcessLookupError", result["stderr"])

    # Hygiene
    def test_clean_environment(self) -> None:
        env = json.loads(self.python("import json, os; print(json.dumps(dict(os.environ)))")["stdout"])
        self.assertNotIn("SECRET_TOKEN", env)
        self.assertEqual(env["HOME"], str(self.workspace))

    def test_no_inherited_fd(self) -> None:
        with open(self.outside / "secret", "rb") as handle:
            os.dup2(handle.fileno(), 9)
        self.addCleanup(os.close, 9)
        self.assertIn("Bad file descriptor", self.python("import os; os.read(9, 1)")["stderr"])

    def test_stdin_is_empty(self) -> None:
        self.assertIn("EOFError", self.python("input()")["stderr"])

    def test_sigpipe_is_default(self) -> None:
        result = self.run_ok(["sh", "-c", "yes | head -n 1"])
        self.assertEqual((result["stdout"], result["stderr"]), ("y\n", ""))

    # Execution control
    def test_timeout_sends_sigterm(self) -> None:
        result = self.python("while True: pass", timeout_s=1)
        self.assertEqual((result["timed_out"], result["signal"], result["exit_code"]), (True, 15, None))

    def test_ignored_sigterm_is_killed(self) -> None:
        code = "import signal, time; signal.signal(15, signal.SIG_IGN); time.sleep(60)"
        result = self.python(code, timeout_s=1)
        self.assertEqual((result["timed_out"], result["signal"]), (True, 9))

    def test_setsid_grandchild_dies_with_the_run(self) -> None:
        marker = "agentsandbox-grandchild"
        code = (
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', "
            f"'{marker}'], start_new_session=True)"
        )
        self.assertEqual(self.python(code)["exit_code"], 0)
        self.assertNotEqual(subprocess.run(["pgrep", "-f", marker], capture_output=True).returncode, 0)

    def test_memory_limit(self) -> None:
        self.assertIn("MemoryError", self.python("bytearray(1 << 30)")["stderr"])

    def test_process_limit(self) -> None:
        code = (
            "import os, time\nn = 0\ntry:\n while n < 500:\n  if os.fork() == 0:\n   time.sleep(30); os._exit(0)\n"
            "  n += 1\nexcept OSError:\n pass\nprint(n)"
        )
        self.assertLess(int(self.python(code)["stdout"]), 64)

    def test_process_limit_is_counted_per_run(self) -> None:
        # Processes the same user already has outside must not use up the run's budget.
        others = [subprocess.Popen(["sleep", "20"]) for _ in range(80)]
        try:
            self.assertEqual(self.run_ok(["sh", "-c", "true & wait"])["exit_code"], 0)
        finally:
            for proc in others:
                proc.kill()
                proc.wait()

    def test_file_size_limit(self) -> None:
        result = self.python("open('big', 'wb').write(b'A' * (20 << 20))")
        self.assertIn("File too large", result["stderr"])

    def test_open_file_limit(self) -> None:
        result = self.python("fs = [open('/dev/null') for _ in range(200)]")
        self.assertIn("Too many open files", result["stderr"])

    def test_output_is_capped(self) -> None:
        result = self.python("print('X' * 200000)")
        self.assertEqual((len(result["stdout"]), result["truncated"]), (65536, True))

    # Fail closed
    def assert_refused(self, **changes: object) -> None:
        marker = self.workspace / "ran"
        proc = self.launch(["touch", str(marker)], **changes)
        self.assertEqual((proc.returncode, proc.stdout), (125, ""), proc.stderr)
        self.assertFalse(marker.exists())

    def test_missing_policy_path_refused(self) -> None:
        self.assert_refused(read_only_paths=["/usr", "/bin", "/lib", "/lib64", "/no/such/path"])

    def test_unknown_syscall_refused(self) -> None:
        self.assert_refused(deny_syscalls=["not_a_syscall"])

    def test_unknown_network_mode_refused(self) -> None:
        self.assert_refused(network_mode="allow_all")

    def test_command_exit_125_is_not_a_setup_failure(self) -> None:
        self.assertEqual(self.run_ok(["sh", "-c", "exit 125"])["exit_code"], 125)

    # Tracer handoff, matching src/pipeline.py
    def handoff(self, send_go: bool) -> tuple[int, str, str]:
        path = self.outside / "policy.json"
        path.write_text(json.dumps(self.policy()), encoding="utf-8")
        pid_r, pid_w = os.pipe()
        go_r, go_w = os.pipe()
        proc = subprocess.Popen(
            [BINARY, "--policy", str(path), "--run-id", "h", "--pid-fd", str(pid_w), "--go-fd", str(go_r),
             "--", "echo", "traced"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, pass_fds=(pid_w, go_r),
        )
        os.close(pid_w)
        os.close(go_r)
        try:
            self.assertTrue(os.read(pid_r, 64).strip().isdigit())
            if send_go:
                os.write(go_w, b"\x01")
        finally:
            os.close(pid_r)
            os.close(go_w)
        out, err = proc.communicate(timeout=15)
        return proc.returncode, out, err

    def test_handoff_runs_after_go(self) -> None:
        code, out, err = self.handoff(send_go=True)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["stdout"], "traced\n")

    def test_handoff_without_go_refused(self) -> None:
        code, out, _ = self.handoff(send_go=False)
        self.assertEqual((code, out), (125, ""))


if __name__ == "__main__":
    unittest.main()
