# Agent Sandbox — Design Doc

**Author:** Nitish Kumar
**Status:** Draft v0.1 — Module 1 designed; Module 2 in progress (Landlock done, namespaces next)
**Last updated:** December 24, 2026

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
        S4 --> S6["Module 2: new PID namespace<br/>(can't see or kill other processes)"]
        S6 --> S7["Module 2: Landlock rule list<br/>(only allowed paths)"]
        S7 --> S5["Later modules:<br/>limits, seccomp, network"]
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

## 5. Module 2 — File limits (Landlock + namespaces)

**Status:** Landlock learned (Dec 24). **Next session: cgroups first (from Module 3), then namespaces.** Then we finalize this section and build.

### 5.1 The problem

After Module 1, `fix.py` still runs as `nitish`, so it can still:

1. **Read our secrets**, like the SSH private key in `~/.ssh/id_rsa`.
   - An **SSH key** is a secret file that proves who you are when you log in to other computers from the terminal, or `git push` to GitHub.
   - Steal it, and the attacker can push to your GitHub repos and log in to your servers **as you**.
   - How the theft works: open the key file (fd 3) → open a network connection (fd 4) → write the key into fd 4 → it reaches the attacker. To the OS, writing to a socket looks just like writing to a file.
2. **Delete or change our files**, like `~/resume.pdf`.
3. **Kill any process with the same owner** (our runner, your editor, other sandbox runs) by sending SIGKILL.

The normal `rwx` permissions can't stop 1 and 2, because they are set **per user**, not per program. The OS can't tell "nitish's editor" from "nitish's `fix.py`" — the card says the same owner for both.

### 5.2 Layer 1: Landlock (which files it can open)

**Idea:** attach a **rule list of allowed paths** to `fix.py`'s card. Anything not on the list is denied. This is **least privilege**: allow only what the code needs.

**The rule list for each run:**

| Rule | Folder | Allowed actions | Why |
|---|---|---|---|
| R1 | `/tmp/sandbox/run-001/` (the workspace) | read, write | `fix.py` and its output live here |
| R2 | `/usr/bin` | read, execute | The Python program |
| R3 | `/usr/lib`, `/lib` | read | Python's library and the C libraries every program uses |
| — | **Everything else** (`~/.ssh`, `~/resume.pdf` …) | nothing | Denied by default |

`/usr/bin` and `/usr/lib` are **read-only**: if `fix.py` could write there, it could replace Python or a library, and **every program that runs afterwards** would run the attacker's code. (Normally these folders already belong to `root`; Landlock is a second lock — defense in depth.)

**Where each check lives:**

| Check | Stored on | Question it answers |
|---|---|---|
| **rwx** | The **file** (in its info record, the inode — like a label on a jar) | Which **users** may use this file? |
| **Landlock** | The **process's card** | Which **paths** may this process use? |

The Landlock field already exists on every card. Normally it's **empty** (no extra limits). We fill it in.

**What happens on every file request** — `fix.py` asks for a path and an action (read / write / execute); it does **not** send its owner:

```mermaid
flowchart TD
    A["fix.py: open(path, action)"] --> B["System call → CPU switches into the OS"]
    B --> C["OS reads the owner from the process card"]
    C --> D{"Check 1: rwx on the file<br/>owner / group / others set<br/>includes the action?"}
    D -->|no| X["Denied (EACCES)<br/>no fd given"]
    D -->|yes| E{"Check 2: Landlock on the card<br/>path inside an allowed folder?<br/>action allowed by that rule?"}
    E -->|no| X
    E -->|yes| F["Allowed → OS gives an fd"]
```

**Check 1 (rwx):**
1. Process owner = file owner? → use the **owner** set. Else, in the file's group? → **group** set. Else → **others** set.
2. Is the wanted action in that set? Yes → pass.

**Check 2 (Landlock):**
1. Is the path inside one of the allowed folders?
2. Does that rule allow this action? Both yes → pass.

**In math:** `allowed = (rwx says yes) AND (Landlock says yes)`. One "no" is enough to deny.

**Worked examples:**

| Request | Check 1 (rwx) | Check 2 (Landlock) | Result |
|---|---|---|---|
| read `~/.ssh/id_rsa` | ✓ owner set `rw-` | ✗ not on the list | **Denied** |
| write `/tmp/sandbox/run-001/out.txt` | ✓ | ✓ R1 allows write | **Allowed** |
| write `/usr/lib/libc.so` | ✗ others set `r-x`, no w | ✗ R3 is read-only | **Denied** |
| execute `/usr/bin/python3` | ✓ others set `r-x` has x | ✓ R2 allows execute | **Allowed** |

**How we apply it** (in the window before `exec`, while the child is still our code):
1. Create an empty rule list that denies all file access by default
2. Add one rule per allowed path
3. Lock the list onto this process
4. `exec` — the list stays on the card, and every child `fix.py` starts gets a copy

**Why `fix.py` can't remove it:** the OS only lets a process **add** limits to itself, never remove them. Like a ratchet: it only tightens.

### 5.3 What Landlock can't do

Landlock checks **file requests only**. A signal is not a file, so Landlock doesn't look at it.

| Request | Does Landlock check it? |
|---|---|
| `open("~/.ssh/id_rsa")` | ✅ Yes → blocked |
| `os.kill(100, SIGKILL)` (kill our runner) | ❌ No → only the "same owner?" check runs → allowed |

So without anything more, `fix.py` can kill **every process with the same owner** — our runner, your editor, and **the other 99 sandbox runs**. It can't kill `root`'s or other users' processes.

(Newer Linux versions added a Landlock option to limit signals, but not every machine has it.)

### 5.4 Layer 2: PID namespace (which processes exist for it)

**Idea:** give `fix.py` its **own process list**. Inside it, `fix.py` is PID 1 and sees only itself and its own children. Our runner, your editor and other runs simply don't exist for it, so there's nothing to signal.

| | Without namespace | With PID namespace |
|---|---|---|
| Can kill | Every process with the same owner | Only itself and its own children |

**Analogy:**
- **Landlock** = the guest's key card opens only their room.
- **Namespace** = the guest is in a separate building and can't see or reach anyone else.

**Landlock limits what it can open. Namespaces limit what it can see.** Together = two layers (defense in depth).

*Still to learn:* how namespaces are created, the mount namespace and `pivot_root` (its own view of files), and the Ubuntu 24.04 restriction on user namespaces.

### 5.5 Failure modes this module covers

| What goes wrong | Example | How we stop it |
|---|---|---|
| Reads our secrets | `open("~/.ssh/id_rsa")` | Landlock: not on the list |
| Deletes our files | `os.remove("~/resume.pdf")` | Landlock: not on the list |
| Replaces Python or a library | write to `/usr/bin`, `/usr/lib` | rwx (root's folder) + Landlock (read-only) |
| Kills our runner or other runs | `os.kill(100, SIGKILL)` | PID namespace: they don't exist for it |
| Removes its own rules | tries to undo Landlock | Not possible: rules can only get stricter |

---

## 6. Roadmap: all modules

| # | Module | What it does / stops | Main tool (KISS) | Status |
|---|---|---|---|---|
| 0 | **Setup** | Makes sure the machine can run every module | Ubuntu 24.04 Linux VM, `env_check.sh` (Landlock version, seccomp, bpftrace, user namespaces) | ⬜ |
| 1 | **Launcher**: run, capture, kill | Endless loops, lost output, leaked files | fork / exec / waitpid, fds, signals, process groups | ✅ Designed |
| 2 | **File limits** | Reading or deleting our files; seeing other processes | **Landlock** first, then **namespaces** (mount + PID, `pivot_root`) as a second layer | 🟡 Landlock learned; namespaces next |
| 3 | **Resource limits** | Using all CPU, memory or processes (fork bomb) | **setrlimit** first, cgroups later; run as a dedicated sandbox user | ⬜ |
| 4 | **Block dangerous actions** | System calls like `ptrace` or `mount` | seccomp, `no_new_privs` | ⬜ |
| 5 | **Network limits** | Sending our data out | Landlock (TCP) + seccomp (UDP/DNS gap) | ⬜ |
| 6 | **Observe** | Records what the code actually did (files opened, programs run, connections tried) and which wall blocked it | **eBPF** tracer (`bpftrace` first) as a separate privileged helper; log per run ID | ⬜ |
| 7 | **Run 100 at once** | Slowdowns, mixed-up runs | Worker pool + queue, `waitpid(-1)` | ⬜ |
| 8 | **Save and restore** | Losing progress; trying two fixes at once | Copy the workspace, then overlayfs | ⬜ |
| 9 | **Gate** (optional) | Blocks clearly bad commands before they run | MaliceClassifier from the teammate's repo | ⬜ |
| 10 | **Benchmark and report** | Proves it works and shows the cost | Attack suite across `bare` / `sandbox` / `sandbox + eBPF` / `Docker`; containment rate; start-up time p50/p95/p99 | ⬜ |

**Running through every module (not separate modules):**
- **Attack tests:** each module adds the tests that prove its wall works (e.g. Module 2 adds "try to read `~/.ssh`"). Module 10 runs them all together.
- **Per-run workspace:** each run gets a fresh temporary folder, deleted afterwards.

**How we work:** for each module — learn the concepts fully → design its section here → build it → test it → next module.

---

## 7. Responsibilities (from the team repo's `dev` branch, Dec 22, 2026)

Source: `.agent-tasks/TRACK_A.md`, `TRACK_B.md` and `PLAN.md` on `dev` in `AdityaHegde712/AgentSandbox`.

### Who owns what

| Track | Owner | Focus |
|---|---|---|
| **Track B** | **Nitish (me)** | OS security: environment check + the **Rust launcher** (all the walls) + containment tests |
| **Track A** | Teammate (Aditya) | Agentic security, ML and evaluation: gate, eBPF tracer, attack probes, Docker benchmark |

### My work (Track B), mapped to our modules

| Our module | Track B task | Branch |
|---|---|---|
| 0. Setup | `scripts/env_check.sh`: kernel ≥ 6.2, Landlock ABI ≥ 3, seccomp, bpftrace, bpftool, Rust, Docker | `chore/env-check` |
| 1. Launcher | Steps 1–3, 6–8 of the launcher: fork, `setsid`, fd hygiene, clean env, timeout (SIGTERM → SIGKILL to the group), `waitpid`, output cap, Run Result JSON | `feat/rust-launcher` |
| 2. File limits | Step 5: Landlock ruleset | `feat/rust-launcher` |
| 3. Resource limits | Step 4: `setrlimit` (CPU, memory, processes, file size, open files) | `feat/rust-launcher` |
| 4. seccomp | Step 5: `no_new_privs` + seccomp deny list | `feat/rust-launcher` |
| 5. Network | Step 5: Landlock TCP deny + seccomp blocks non-TCP sockets | `feat/rust-launcher` |
| Tests | Containment and execution-control tests | `feat/rust-launcher` |
| — | Print the child PID so Track A's tracer can follow it | `feat/rust-launcher` |

### The 8-step launcher sequence (the team's contract)

1. Parent: `fork`
2. Child: `setsid()` — own process group
3. Child: fd hygiene — stdin → `/dev/null`, stdout/stderr → files or pipes, close every fd above 2
4. Child: `setrlimit`
5. Child: Landlock → `no_new_privs` → seccomp
6. Child: `execve` with a small allowlisted environment
7. Parent: timeout — SIGTERM to the group, wait the grace period, SIGKILL to the group
8. Parent: `waitpid` (no zombies), cap the output, print the Run Result JSON

Rule: **fail closed** — if any step fails, never run the code with weaker protection.

### Teammate's work (Track A), mapped to our modules

| Our module | Track A task | Branch |
|---|---|---|
| 6. Observe | eBPF tracer (`bpftrace` → JSONL), filtered by the child PID | `feat/ebpf-tracer` |
| 9. Gate | MaliceClassifier adapter (`enforce` / `audit` modes) | `feat/malice-gate` |
| 10. Benchmark | Docker wrapper + start-up latency p50/p95/p99, 100+ runs | `feat/docker-benchmark` |
| Tests | Attack probes (escapes, resource bombs, prompt-injection chains) + containment rate | `test/adversarial-probes` |

### Shared contracts (both tracks must agree before changing)
- **Policy JSON** (input to my launcher): paths, denied syscalls, `network_mode: deny_all`, `timeout_s: 10`, `kill_grace_s: 2`, limits (10 s CPU, 256 MB, 64 processes, 50 MB files, 64 fds), env allowlist, 1 MB output cap.
- **Run Result JSON** (output of my launcher): `run_id`, `exit_code`, `signal`, `timed_out`, `duration_ms`, `stdout`, `stderr`, `truncated`.
- Gate Verdict JSON and Trace Event JSONL (Track A's outputs).

### Later versions (no owner yet)
- **v0.2:** run 100 at once (our Module 7) + upgrade to cgroups v2
- **v0.3:** save and restore (our Module 8)

### Differences between this doc and the team plan (to settle with the teammate)

| Topic | This doc | Team plan | Action |
|---|---|---|---|
| **Namespaces** | Second layer in Module 2 (PID + mount) | Listed as a v0.1 non-goal ("not switching from Landlock to namespaces") | Propose adding a PID namespace **on top of** Landlock (not replacing it) — it blocks `fix.py` from killing the launcher or other runs. Needs teammate's OK; else move to v0.2 |
| **Language** | Python examples while learning | **Rust** launcher | Implementation is Rust; the Python examples here still explain each step |
| **Read-only paths** | `/usr/bin`, `/usr/lib`, `/lib` | `/usr`, `/bin`, `/lib`, `/lib64`, `/etc/ld.so.cache` | Use the team's list (it's the contract) |
| **cgroups** | Learning now (Module 3) | v0.2 | v0.1 builds `setrlimit` only; cgroups is learning for v0.2 |

---

## 8. Doubts and open decisions

### Doubts to clear later (parked so we don't go down rabbit holes)
| # | Doubt | Raised during | Status |
|---|---|---|---|
| D1 | What exactly could `fix.py` change in `/usr/bin` and `/usr/lib` if it could write there, and how would that hurt other programs? | Module 2, Landlock allow-list | Parked |
| D2 | How can a grandchild leave the process group with `setsid()`, and how do cgroups catch it? | Module 1, signals | Parked (answer in Module 3) |

### Still to decide
- **How the agent calls the runner:** a command-line tool first (simplest), then an HTTP API when we reach Module 7.
- ~~**Programming language**~~ — decided by the team plan: **Rust** launcher (my track), Python for Track A's tools.
