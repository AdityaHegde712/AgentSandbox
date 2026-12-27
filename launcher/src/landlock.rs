//! Landlock file and TCP rules (design doc 5.2 and 5.3).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
/// Rights that are valid on a rule for a single file rather than a directory.
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
pub const MIN_ABI: i64 = 4;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Fail early on kernels that cannot enforce the policy.
pub fn check_abi() -> Result<i64, String> {
    // SAFETY: the version query takes a null attribute and size 0.
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) };
    let min = if cfg!(feature = "insecure-old-kernel") { 1 } else { MIN_ABI };
    if abi < min {
        return Err(format!("Landlock ABI {min} or newer required, kernel offers {}", abi.max(0)));
    }
    Ok(abi)
}

fn all_fs_rights(abi: i64) -> u64 {
    let bits = match abi {
        1 => 13,
        2 => 14,
        3 | 4 => 15,
        _ => 16,
    };
    (1 << bits) - 1
}

fn add_rule(ruleset: &OwnedFd, path: &str, access: u64) -> Result<(), String> {
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
        .map_err(|e| format!("cannot open policy path {path}: {e}"))?;
    let is_dir = file.metadata().map_err(|e| format!("cannot stat {path}: {e}"))?.is_dir();
    let access = if is_dir { access } else { access & FILE_RIGHTS };
    add_fd_rule(ruleset, file.as_raw_fd(), access).map_err(|e| format!("Landlock rule for {path}: {e}"))
}

fn add_fd_rule(ruleset: &OwnedFd, fd: i32, access: u64) -> io::Result<()> {
    let attr = PathBeneathAttr { allowed_access: access, parent_fd: fd };
    // SAFETY: attr and both fds stay alive across the call.
    let rc = unsafe {
        libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PATH_BENEATH, &attr, 0)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Restrict the calling process. `no_new_privs` must already be set.
/// `outputs` are the files capturing stdout and stderr, which `/dev/stderr` reopens.
pub fn apply(abi: i64, read_only: &[String], read_write: &[String], outputs: [i32; 2]) -> Result<(), String> {
    let handled = all_fs_rights(abi);
    let attr = RulesetAttr {
        handled_access_fs: handled,
        // No port rules are added, so every TCP bind and connect is denied.
        handled_access_net: NET_BIND_TCP | NET_CONNECT_TCP,
    };
    let size = if abi >= MIN_ABI { std::mem::size_of::<RulesetAttr>() } else { 8 };
    // SAFETY: attr is valid for `size` bytes.
    let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr, size, 0u32) };
    if fd < 0 {
        return Err(format!("Landlock ruleset: {}", io::Error::last_os_error()));
    }
    // SAFETY: the kernel just returned this descriptor to us.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };

    for path in read_only {
        add_rule(&ruleset, path, handled & (EXECUTE | READ_FILE | READ_DIR) & read_rights(path))?;
    }
    for path in read_write {
        add_rule(&ruleset, path, handled & !EXECUTE)?;
    }
    // Write only: the command already holds these files open, so this grants no new data.
    for fd in outputs {
        add_fd_rule(&ruleset, fd, handled & (WRITE_FILE | TRUNCATE))
            .map_err(|e| format!("Landlock rule for captured output: {e}"))?;
    }
    // SAFETY: plain syscall on our own ruleset fd.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(format!("Landlock restrict: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Single files (ld.so.cache, urandom) are read-only data and get no execute right.
fn read_rights(path: &str) -> u64 {
    if std::path::Path::new(path).is_dir() {
        u64::MAX
    } else {
        !EXECUTE
    }
}
