# VM freeze on busy loops, and first traced pipeline run (2026-12-27)

## Goal
Test the launcher (PR #8) and the full pipeline on Ubuntu 24.04 (VirtualBox on Windows 11, kernel 6.8, Landlock ABI 4).

## Results
- Launcher tests as user `sandbox`: 36 passed, 1 error (`test_timeout_sends_sigterm`).
- PR #13 merged with `feat/rust-launcher` in a temporary VM copy only: no conflicts; 20/20 probes contained without tracer; unit tests 41 passed, 9 errors (gate classifier files missing).
- Step 8 (tracer on, gate stubbed, 2 loop probes skipped): **not passed**.

## VM freeze
An endless loop sometimes ran far past its limit, with `soft lockup - CPU#1 stuck` in dmesg (26 s, 149 s, 160 s).

| Run | Launcher | Time (limit 1 s) | Freeze |
|---|---|---|---|
| 1 | no | 1.0 s | no |
| 1 | yes | 1.0 s | no |
| 2 | no (`timeout 1`) | 218.3 s | yes |

- The freeze happens without the launcher, so it is a VM fault. No launcher timeout bug was seen.
- Likely mechanism (not proven): timer ticks (`CONFIG_HZ=1000`) or inter-processor interrupts are not delivered under VirtualBox on Windows' hypervisor, so a pending SIGKILL is not acted on.

## Tracer findings (Track A code; 1 filed as #14, 2 as #15, others not filed)
1. `pipeline.py` waits a fixed 0.25 s for bpftrace: 0 events at 0.25 s, 48 at 2 s. The command runs untraced with no error.
2. Fork bomb: bpftrace prints `Lost 8201 events` and the parser raises `ValueError`. With a 2 s wait, 17/18 probes passed.
3. Blocks are attributed to `os_other` instead of the real layer.
4. The `mount` attempt is missing from the trace; cause unknown.
- Also: Ubuntu's apport hook adds `Permission denied` to any uncaught Python error, so a crashing probe can score as contained.

## Lessons
- Check trace events, not only the pass count: 18/18 "contained" had empty traces.
- Do not use this VM for timing or benchmarks.

## Follow-ups
- File the remaining issues (scoring, layer labels, missing `mount`, env check) if wanted.
- Move benchmarking to a cloud Ubuntu 24.04 VM; repeat the loop check there.
- Test the real gate once the classifier files are available.
- Remove `/etc/sudoers.d/90-setup-temp` in the VM when setup work ends.
