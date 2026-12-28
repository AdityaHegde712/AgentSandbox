//! Everything that runs after clone: the tiny init and the child (design doc 5.1).

use crate::policy::{Args, Limits, Policy};
use crate::{landlock, seccomp, sys};
use std::ffi::CString;
use std::sync::atomic::{AtomicI32, Ordering};

pub const SETUP_FAILED: i32 = 125;
const GO_TIMEOUT_MS: i32 = 5000;

pub struct Context<'a> {
    pub args: &'a Args,
    pub abi: i64,
    pub filter: Vec<libc::sock_filter>,
    pub stdout_fd: i32,
    pub stderr_fd: i32,
    /// Setup errors; closing without data means execve happened.
    pub error_fd: i32,
    /// Raw wait status of the command, sent by the init.
    pub status_fd: i32,
    /// The launcher writes one byte here once the user mapping is in place.
    pub release_fd: i32,
}

/// Report why the command will not run, then exit. Never continue with weaker walls.
fn abort(error_fd: i32, reason: &str) -> ! {
    sys::write_all(error_fd, reason.as_bytes());
    // SAFETY: _exit is safe after fork and skips the parent's cleanup handlers.
    unsafe { libc::_exit(SETUP_FAILED) }
}

static COMMAND_GROUP: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_term(_: libc::c_int) {
    let group = COMMAND_GROUP.load(Ordering::SeqCst);
    if group > 0 {
        // SAFETY: kill is async-signal-safe.
        unsafe { libc::kill(-group, libc::SIGTERM) };
    }
}

/// PID 1 of the new namespace: forks the command, forwards SIGTERM, reaps everything.
pub fn init(ctx: &Context) -> ! {
    // SAFETY: die with the launcher so an orphaned run cannot outlive its timeout.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    if sys::read_byte(ctx.release_fd, -1) != Some(1) {
        abort(ctx.error_fd, "launcher went away before the sandbox was ready");
    }
    if let Some((pid_fd, go_fd)) = ctx.args.handoff {
        sys::close(pid_fd);
        // Wait before forking, so the tracer sees the fork.
        if sys::read_byte(go_fd, GO_TIMEOUT_MS).is_none() {
            abort(ctx.error_fd, "no go byte from the tracer within 5 s");
        }
        sys::close(go_fd);
    }
    // SAFETY: the handler only calls async-signal-safe functions.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = forward_term as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }

    // SAFETY: this process is single-threaded.
    let child = unsafe { libc::fork() };
    if child < 0 {
        abort(ctx.error_fd, &format!("fork: {}", sys::last_error()));
    }
    if child == 0 {
        run_command(ctx);
    }
    COMMAND_GROUP.store(child, Ordering::SeqCst);
    sys::close(ctx.error_fd);

    loop {
        let mut status = 0;
        // SAFETY: status is a valid out pointer.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid == child {
            sys::write_all(ctx.status_fd, &status.to_ne_bytes());
            // SAFETY: exiting PID 1 makes the kernel kill all leftover processes.
            unsafe { libc::_exit(0) }
        }
        if pid < 0 && sys::last_errno() != libc::EINTR {
            // SAFETY: as above.
            unsafe { libc::_exit(1) }
        }
    }
}

fn set_limit(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) -> Result<(), String> {
    let mut current = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: current is a valid out pointer.
    if unsafe { libc::getrlimit(resource, &mut current) } != 0 {
        return Err(format!("getrlimit: {}", sys::last_error()));
    }
    // An inherited hard limit that is already stricter stays.
    let hard = hard.min(current.rlim_max);
    let new = libc::rlimit { rlim_cur: soft.min(hard), rlim_max: hard };
    // SAFETY: new is a valid rlimit.
    if unsafe { libc::setrlimit(resource, &new) } != 0 {
        return Err(format!("setrlimit: {}", sys::last_error()));
    }
    Ok(())
}

fn apply_limits(l: &Limits) -> Result<(), String> {
    const MB: u64 = 1024 * 1024;
    set_limit(libc::RLIMIT_CPU, l.cpu_s, l.cpu_s.saturating_add(1))?;
    for (resource, value) in [
        (libc::RLIMIT_AS, l.memory_mb.saturating_mul(MB)),
        (libc::RLIMIT_NPROC, l.max_procs),
        (libc::RLIMIT_FSIZE, l.max_file_mb.saturating_mul(MB)),
        (libc::RLIMIT_NOFILE, l.max_fds),
    ] {
        set_limit(resource, value, value)?;
    }
    Ok(())
}

fn prepare(ctx: &Context) -> Result<(), String> {
    let policy: &Policy = &ctx.args.policy;
    // SAFETY: plain syscalls on descriptors and strings we own.
    unsafe {
        if libc::setsid() < 0 {
            return Err(format!("setsid: {}", sys::last_error()));
        }
        // Rust ignores SIGPIPE; the command must not inherit that.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if null < 0
            || libc::dup2(null, 0) < 0
            || libc::dup2(ctx.stdout_fd, 1) < 0
            || libc::dup2(ctx.stderr_fd, 2) < 0
        {
            return Err(format!("redirect stdio: {}", sys::last_error()));
        }
        const CLOSE_RANGE_CLOEXEC: u32 = 4;
        if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(format!("close_range: {}", sys::last_error()));
        }
    }
    std::env::set_current_dir(&policy.workspace_dir).map_err(|e| format!("chdir to workspace: {e}"))?;
    apply_limits(&policy.limits)?;
    // SAFETY: prctl with constant arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!("no_new_privs: {}", sys::last_error()));
    }
    let outputs = [ctx.stdout_fd, ctx.stderr_fd];
    landlock::apply(ctx.abi, &policy.read_only_paths, &policy.read_write_paths, outputs)?;
    // Last, so it cannot block the setup calls above.
    seccomp::apply(&ctx.filter).map_err(|e| format!("seccomp: {e}"))
}

fn environment(policy: &Policy) -> Vec<CString> {
    let mut env: Vec<CString> = policy
        .env_allowlist
        .iter()
        .filter(|name| name.as_str() != "HOME")
        .filter_map(|name| {
            let value = std::env::var(name).ok()?;
            CString::new(format!("{name}={value}")).ok()
        })
        .collect();
    env.extend(CString::new(format!("HOME={}", policy.workspace_dir)).ok());
    env
}

/// execve with a PATH search. Returns the errno of the most useful failure.
fn exec(command: &[CString], env: &[CString]) -> i32 {
    let argv = sys::pointers(command);
    let envp = sys::pointers(env);
    let name = command[0].to_bytes();
    let path = env
        .iter()
        .find_map(|e| e.to_bytes().strip_prefix(b"PATH="))
        .unwrap_or(b"/usr/bin:/bin");
    let candidates: Vec<Vec<u8>> = if name.contains(&b'/') {
        vec![name.to_vec()]
    } else {
        path.split(|b| *b == b':')
            .filter(|dir| !dir.is_empty())
            .map(|dir| [dir, b"/", name].concat())
            .collect()
    };
    let mut failure = libc::ENOENT;
    for candidate in candidates.into_iter().filter_map(|c| CString::new(c).ok()) {
        // SAFETY: argv and envp are null-terminated and outlive the call.
        unsafe { libc::execve(candidate.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        let errno = sys::last_errno();
        if errno != libc::ENOENT && errno != libc::ENOTDIR {
            failure = errno;
        }
    }
    failure
}

fn run_command(ctx: &Context) -> ! {
    if let Err(reason) = prepare(ctx) {
        abort(ctx.error_fd, &reason);
    }
    let errno = exec(&ctx.args.command, &environment(&ctx.args.policy));
    let message = format!(
        "launcher: cannot run {}: {}\n",
        ctx.args.command[0].to_string_lossy(),
        std::io::Error::from_raw_os_error(errno)
    );
    sys::write_all(2, message.as_bytes());
    // SAFETY: as in abort.
    unsafe { libc::_exit(if errno == libc::ENOENT { 127 } else { 126 }) }
}
