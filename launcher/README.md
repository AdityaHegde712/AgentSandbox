# Launcher

Design: `.agent-tasks/Design_Doc_Final.md` section 5. Linux x86_64 only.

```
cargo build --release
LAUNCHER_BIN=$PWD/target/release/launcher python3 ../tests/launcher/test_launcher.py
```

The launcher needs Landlock ABI 4 (kernel 6.7 or newer) and refuses to run otherwise.
For development on an older kernel, `--features insecure-old-kernel` skips the TCP rules
and prints a warning. Never use that build for results or benchmarks.
