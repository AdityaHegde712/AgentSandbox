//! Policy JSON (design doc 6.1) and command-line arguments (5.7).

use serde::Deserialize;
use std::ffi::CString;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub cpu_s: u64,
    pub memory_mb: u64,
    pub max_procs: u64,
    pub max_file_mb: u64,
    pub max_fds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub workspace_dir: String,
    pub read_only_paths: Vec<String>,
    pub read_write_paths: Vec<String>,
    pub deny_syscalls: Vec<String>,
    pub network_mode: String,
    pub timeout_s: u64,
    pub kill_grace_s: u64,
    pub limits: Limits,
    pub env_allowlist: Vec<String>,
    pub max_output_bytes: u64,
}

pub struct Args {
    pub policy: Policy,
    pub run_id: String,
    /// (pid_fd, go_fd), only when a tracer is attached.
    pub handoff: Option<(i32, i32)>,
    pub command: Vec<CString>,
}

pub fn parse_args(argv: &[String]) -> Result<Args, String> {
    let (mut policy_path, mut run_id, mut pid_fd, mut go_fd) = (None, None, None, None);
    let mut rest = argv.iter();
    loop {
        let flag = rest.next().ok_or("missing '-- <command>'")?;
        if flag == "--" {
            break;
        }
        let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let fd = || value.parse::<i32>().ok().filter(|n| *n > 2).ok_or_else(|| format!("{flag} needs an fd above 2"));
        match flag.as_str() {
            "--policy" => policy_path = Some(value.clone()),
            "--run-id" => run_id = Some(value.clone()),
            "--pid-fd" => pid_fd = Some(fd()?),
            "--go-fd" => go_fd = Some(fd()?),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let command: Vec<CString> = rest
        .map(|a| CString::new(a.as_str()).map_err(|_| "argument contains NUL".to_string()))
        .collect::<Result<_, _>>()?;
    if command.is_empty() {
        return Err("empty command".into());
    }
    let handoff = match (pid_fd, go_fd) {
        (Some(p), Some(g)) => Some((p, g)),
        (None, None) => None,
        _ => return Err("--pid-fd and --go-fd must be given together".into()),
    };

    let path = policy_path.ok_or("missing --policy")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read policy {path}: {e}"))?;
    let policy: Policy = serde_json::from_str(&text).map_err(|e| format!("bad policy: {e}"))?;
    if policy.network_mode != "deny_all" {
        return Err(format!("unsupported network_mode {:?}", policy.network_mode));
    }
    if policy.timeout_s == 0 {
        return Err("timeout_s must be at least 1".into());
    }
    Ok(Args { policy, run_id: run_id.ok_or("missing --run-id")?, handoff, command })
}
