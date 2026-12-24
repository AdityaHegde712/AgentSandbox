# Agent Sandbox — Design Doc

**Author:** Nitish Kumar
**Status:** Draft v0.1 — Module 1 (Launcher) designed, Modules 2–7 to come
**Last updated:** December 23, 2026

---

## 1. The problem (in one line)

An AI agent writes code that nobody has checked. Our server must **run it, send back the result, and stay safe.**

### Why running it normally is dangerous

- The code itself has **no powers**. It **borrows** the powers of whoever runs it.
- If our server runs `python3 fix.py` as user `nitish`, then `fix.py` can do anything `nitish` can do: read files, delete files, use all the memory, and use the internet.
- The harm can be **on purpose** (a bad agent) or **by accident** (a wrong `rm`, a loop that never ends).

**Analogy:** a stranger hands you a USB drive. You didn't write the file on it, but it's your laptop that gets hurt if the file is bad.

---

## 2. The three roles

| Role | What it is | Who starts it |
|---|---|---|
| **Agent** | The AI. It writes `fix.py`, sends it to us, reads the result, and tries again if it failed. | Already running (may be on another server) |
| **Runner** (our sandbox) | The **parent**. It takes the code, runs it safely, and sends back the result. | We start it once; it keeps running |
| **`fix.py`** | The **child**. The AI's code. | The runner, using `fork` + `exec` |

### The agent's loop

1. Write code
2. Ask the runner to run it
3. Read what it printed and what errors it hit
4. Done? Stop. Not done? Write better code and go to step 1.

So the agent **learns from the output**. If we lose the output, the agent is blind.

---

## 3. High-level design (HLD)

```mermaid
flowchart TD
    A["Agent (AI)<br/>writes fix.py"] -->|"1. run this code"| R["Runner (parent)"]

    R -->|"2. fork"| C["Child process<br/>(still our trusted code)"]

    subgraph W["The window: between fork and exec (we set the rules here)"]
        C --> S1["setsid()<br/>own process group"]
        S1 --> S2["fd 0 → /dev/null<br/>fd 1 → stdout.txt<br/>fd 2 → stderr.txt"]
        S2 --> S3["Close every fd above 2<br/>(no leaked secrets)"]
        S3 --> S4["Clean environment<br/>(no API keys)"]
        S4 --> S5["Later modules:<br/>limits, Landlock, seccomp"]
    end

    S5 -->|"3. exec"| F["fix.py runs<br/>(untrusted AI code)"]

    R -->|"4. poll every 0.1s<br/>waitpid(WNOHANG)"| F
    R -.->|"10s: SIGTERM to group<br/>12s: SIGKILL to group"| F

    F -->|"prints"| O["stdout.txt / stderr.txt"]
    O --> R
    R -->|"5. result: output, exit code,<br/>timed_out"| A
```

**In words:** the runner forks a child. In the small window before `exec`, the child is still our code, so it **removes powers from its own card**. Then it calls `exec`, and the AI's code starts with only the small set of powers we left. The runner watches the clock, stops the code if it runs too long, and sends the output back to the agent.

---

## 4. Module 1 — The Launcher (run, capture, kill)

### 4.1 What it must do

1. Start the AI's code as a separate process
2. Capture everything it prints (normal output and errors)
3. Stop it if it runs longer than 10 seconds — even if it tries to ignore us
4. Stop any programs it started, too
5. Clean up after it, and report **how** it ended

### 4.2 Concepts behind it (what we learned)

**Process.** A running program = code + memory + owner. The OS keeps one **card** for each process (PID, owner, state, open files, group). The process can't edit its card — the card lives in the OS's memory, and the CPU blocks normal programs from touching it.

**fork.** Makes a copy of a process. The copy gets a new PID but the **same card** (same owner, same open files). We need it so the runner keeps running while the copy becomes the new program.

**exec.** Turns the copy into a new program.
- **Wiped:** code, variables, heap, stack (the process's memory)
- **Kept:** PID, owner, open files (the OS's card)
- If `exec` works, it never returns — the old code is gone.

**File descriptors (fds).** A small ticket number for something already opened (a file, the screen, a network connection). The OS checks permission once, then the process just uses the number.
- 0 = input, 1 = normal output, 2 = errors. Every process gets these free from its parent.
- fds **survive** `fork` and `exec`. That's useful (we can point fd 1 at our file) and dangerous (our secret files would leak into the child).

**wait / waitpid.** The parent asks, "has my child ended?"
- Gives us the **exit status** (exited with a code, or killed by a signal)
- Lets the OS **remove the dead child** from the process table. Until then the child is a **zombie**. Too many zombies = no new processes can start.

**Signals.** A numbered note that the OS delivers to a process, even while it's busy.
- **SIGTERM (15):** "please stop." The process can catch or ignore it.
- **SIGKILL (9):** the OS removes the process right away. It can **never** be caught or ignored.

**Process group.** One field on the card. Everything the child starts inherits it, so one signal can reach the whole group: `kill(-groupID, signal)`.

### 4.3 Step-by-step design

**In the child (the window between `fork` and `exec`):**

| Step | What we do | Why |
|---|---|---|
| 1 | `setsid()` | New process group, so we can kill everything it starts |
| 2 | fd 0 → `/dev/null` | The code can't wait forever for typing |
| 3 | fd 1 → `stdout.txt`, fd 2 → `stderr.txt` (using `dup2`) | Capture output for the agent |
| 4 | Close every fd above 2 | Don't leak our open files, sockets or database connections |
| 5 | `exec` with a small, clean environment (e.g. only `PATH`, `LANG`) | Don't leak secrets like `OPENAI_API_KEY` |

**In the parent (the runner):**

```
start = now()
term_sent = false
loop:
    pid, status = waitpid(child, WNOHANG)
    if pid == child:                          # finished
        return result from status
    elapsed = now() - start
    if elapsed >= 10 and not term_sent:       # deadline: ask politely
        kill(-child, SIGTERM); term_sent = true
    if elapsed >= 12:                         # still alive: force
        kill(-child, SIGKILL)
    sleep(0.1)
```

- `waitpid(WNOHANG)` returns **0** if the child is still running, or the **child's PID** if it ended.
- We use `>=` and not `==`, because we check every 0.1s and may never hit exactly 10.
- The minus sign in `kill(-child, ...)` means "the whole group."
- After SIGKILL the child becomes a zombie; the next loop's `waitpid` collects it.

### 4.4 Result sent back to the agent

```json
{
  "exit_code": 1,
  "signal": null,
  "timed_out": false,
  "duration_ms": 340,
  "stdout": "starting fix...",
  "stderr": "ZeroDivisionError: division by zero (line 4)",
  "truncated": false
}
```

### 4.5 Failure modes this module covers

| What goes wrong | Example | How we stop it |
|---|---|---|
| Code never ends | `while True: pass` | 10s timer → SIGTERM → SIGKILL |
| Code ignores SIGTERM | `signal.signal(SIGTERM, SIG_IGN)` | SIGKILL 2s later (can't be ignored) |
| Code starts helpers that keep running | `fix.py` starts 3 more programs | Own process group, kill the whole group |
| Dead children pile up | 100 runs, no cleanup | Always `waitpid` → zombie removed |
| Output is lost | Output goes to the server's screen | fd 1 and fd 2 → our files |
| Code reads our open files | Uses fd 3 = our secrets file | Close every fd above 2 |
| Code reads our secrets from the environment | Prints `os.environ` | Clean environment |
| Code waits for typing forever | `input()` | fd 0 → `/dev/null` |

### 4.6 Open items (to solve in later modules)

- **A grandchild can leave the group** by calling `setsid()` itself, and then survive the group kill. → Fix with cgroups (kill everything inside the cgroup). *Discuss later.*
- **Output flood** (code prints 10 GB). → Add an output size cap.
- **The launcher does not yet limit** CPU, memory, files or network. → Modules 2–5.
- **Module 2 uses two layers** (decided Dec 23): Landlock (rule list for allowed paths) and namespaces (own view of files and own process list). Order to settle when we design it: set up the namespace and new root first, then apply Landlock rules to paths inside that new root. Check whether Ubuntu 24.04 allows unprivileged user namespaces (it restricts them by default with AppArmor).

---

## 5. Roadmap: all modules

| # | Module | What it stops | Main tool (KISS) | Status |
|---|---|---|---|---|
| 1 | **Launcher**: run, capture, kill | Endless loops, lost output, leaked files | fork / exec / waitpid, fds, signals, process groups | ✅ Designed |
| 2 | **File limits** | Reading or deleting our files; seeing other processes | **Landlock** first, then **namespaces** (mount + PID, `pivot_root`) as a second layer | ⬜ |
| 3 | **Resource limits** | Using all CPU, memory or processes (fork bomb) | **setrlimit** first, cgroups later | ⬜ |
| 4 | **Block dangerous actions** | System calls like `ptrace` or `mount` | seccomp, `no_new_privs` | ⬜ |
| 5 | **Network limits** | Sending our data out | Landlock (TCP) + seccomp (UDP/DNS gap) | ⬜ |
| 6 | **Run 100 at once** | Slowdowns, mixed-up runs | Worker pool + queue, `waitpid(-1)` | ⬜ |
| 7 | **Save and restore** | Losing progress; trying two fixes at once | Copy the workspace, then overlayfs | ⬜ |

**How we work:** for each module — learn the concepts fully → design its section here → build it → test it → next module.
