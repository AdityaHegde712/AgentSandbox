//! AgentSandbox launcher: the trusted parent (design doc section 5).

mod landlock;
mod policy;
mod sandbox;
mod seccomp;
mod sys;

use policy::Args;
use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct RunResult {
    run_id: String,
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    stdout: String,
    stderr: String,
    truncated: bool,
}

/// Map our own user to itself inside the new namespace: non-zero, so execve drops all capabilities.
fn map_user(pid: libc::pid_t) -> Result<(), String> {
    // SAFETY: these calls cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let write = |file: &str, content: String| {
        std::fs::write(format!("/proc/{pid}/{file}"), content).map_err(|e| format!("write {file}: {e}"))
    };
    write("setgroups", "deny".into())?;
    write("uid_map", format!("{uid} {uid} 1"))?;
    write("gid_map", format!("{gid} {gid} 1"))
}

fn read_capped(mut file: File, cap: u64) -> Result<(String, bool), String> {
    let size = file.metadata().map_err(|e| format!("stat output: {e}"))?.len();
    file.seek(SeekFrom::Start(0)).map_err(|e| format!("rewind output: {e}"))?;
    let mut bytes = Vec::new();
    file.take(cap).read_to_end(&mut bytes).map_err(|e| format!("read output: {e}"))?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), size > cap))
}

fn kill_and_reap(pid: libc::pid_t) {
    // SAFETY: pid is our own unreaped child.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
}

fn run(args: &Args) -> Result<RunResult, String> {
    // SAFETY: getuid cannot fail.
    if unsafe { libc::getuid() } == 0 {
        return Err("refusing to run as root; use the sandbox user".into());
    }
    let abi = landlock::check_abi()?;
    let filter = seccomp::build(&args.policy.deny_syscalls)?;
    let stdout = sys::temp_file()?;
    let stderr = sys::temp_file()?;
    let (error_r, error_w) = sys::pipe()?;
    let (status_r, status_w) = sys::pipe()?;
    let (release_r, release_w) = sys::pipe()?;
    let context = sandbox::Context {
        args,
        abi,
        filter,
        stdout_fd: stdout.as_raw_fd(),
        stderr_fd: stderr.as_raw_fd(),
        error_fd: error_w,
        status_fd: status_w,
        release_fd: release_r,
    };

    let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWPID | libc::CLONE_NEWNET | libc::SIGCHLD;
    // SAFETY: with a null stack, clone behaves like fork; we are single-threaded.
    let init = unsafe { libc::syscall(libc::SYS_clone, flags as libc::c_ulong, 0, 0, 0, 0) } as libc::pid_t;
    if init < 0 {
        return Err(format!("create namespaces: {} (check the AppArmor profile)", sys::last_error()));
    }
    if init == 0 {
        sys::close(error_r);
        sys::close(status_r);
        sys::close(release_w);
        sandbox::init(&context);
    }
    sys::close(error_w);
    sys::close(status_w);
    sys::close(release_r);

    if let Err(e) = map_user(init) {
        kill_and_reap(init);
        return Err(e);
    }
    if let Some((pid_fd, go_fd)) = args.handoff {
        sys::write_all(pid_fd, format!("{init}\n").as_bytes());
        sys::close(pid_fd);
        sys::close(go_fd);
    }
    sys::write_all(release_w, &[1]);
    sys::close(release_w);

    // Blocks until execve closes the pipe, or a setup step explains why it will not.
    let mut reason = String::new();
    // SAFETY: we own error_r and nothing else uses it.
    let read = unsafe { File::from_raw_fd(error_r) }.read_to_string(&mut reason);
    if read.is_err() || !reason.is_empty() {
        kill_and_reap(init);
        return Err(if reason.is_empty() { "lost the setup error pipe".into() } else { reason });
    }

    let started = Instant::now();
    let term_at = Duration::from_secs(args.policy.timeout_s);
    let kill_at = term_at + Duration::from_secs(args.policy.kill_grace_s);
    let (mut termed, mut killed) = (false, false);
    loop {
        let elapsed = started.elapsed();
        let next = if !termed { Some(term_at) } else if !killed { Some(kill_at) } else { None };
        if let Some(deadline) = next {
            if elapsed >= deadline {
                // SAFETY: init is our child and not yet reaped.
                unsafe { libc::kill(init, if termed { libc::SIGKILL } else { libc::SIGTERM }) };
                killed = termed;
                termed = true;
                continue;
            }
        }
        // Wakes as soon as the status arrives or the init dies, and at least every 0.1 s.
        let wait = next.map_or(100, |d| (d - elapsed).as_millis().min(100) as i32 + 1);
        if sys::wait_readable(status_r, wait) {
            break;
        }
    }
    let duration_ms = started.elapsed().as_millis() as u64;

    let mut status_bytes = [0u8; 4];
    // SAFETY: we own status_r.
    let have_status = unsafe { File::from_raw_fd(status_r) }.read_exact(&mut status_bytes).is_ok();
    // Reaping the init waits for every process in the namespace, so output is final.
    // SAFETY: init is our child.
    unsafe { libc::waitpid(init, std::ptr::null_mut(), 0) };

    // No status means the init was killed, which takes the command with it.
    let status = if have_status { i32::from_ne_bytes(status_bytes) } else { libc::SIGKILL };
    let signal = libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status));
    let cap = args.policy.max_output_bytes;
    let (stdout, out_cut) = read_capped(stdout, cap)?;
    let (stderr, err_cut) = read_capped(stderr, cap)?;
    Ok(RunResult {
        run_id: args.run_id.clone(),
        exit_code: libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
        signal,
        timed_out: termed,
        duration_ms,
        stdout,
        stderr,
        truncated: out_cut || err_cut,
    })
}

fn main() {
    if cfg!(feature = "insecure-old-kernel") {
        eprintln!("launcher: WARNING: development build, TCP rules are skipped on old kernels");
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let outcome = policy::parse_args(&argv)
        .and_then(|args| run(&args))
        .and_then(|result| serde_json::to_string(&result).map_err(|e| e.to_string()));
    match outcome {
        Ok(json) => println!("{json}"),
        Err(reason) => {
            eprintln!("launcher: {reason}");
            std::process::exit(sandbox::SETUP_FAILED);
        }
    }
}
