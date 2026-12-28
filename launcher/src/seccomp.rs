//! seccomp deny list (design doc 5.3 and 5.4), written as raw BPF.

use libc::{c_long, sock_filter, sock_fprog};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Offsets into struct seccomp_data.
const NR: u32 = 0;
const ARCH: u32 = 4;
const ARG0: u32 = 16;
const ARG1: u32 = 24;
const ARG2: u32 = 32;

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const JGE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const JSET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

const NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

fn errno(code: i32) -> sock_filter {
    stmt(RET, libc::SECCOMP_RET_ERRNO | code as u32)
}

fn allow() -> sock_filter {
    stmt(RET, libc::SECCOMP_RET_ALLOW)
}

fn number_of(name: &str) -> Option<c_long> {
    Some(match name {
        "ptrace" => libc::SYS_ptrace,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "keyctl" => libc::SYS_keyctl,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "unshare" => libc::SYS_unshare,
        "setns" => libc::SYS_setns,
        _ => return None,
    })
}

/// Build the filter before forking, so a bad name fails the whole run early.
pub fn build(policy_deny: &[String]) -> Result<Vec<sock_filter>, String> {
    let mut denied = vec![libc::SYS_unshare, libc::SYS_setns];
    for name in policy_deny {
        denied.push(number_of(name).ok_or_else(|| format!("unknown syscall in deny_syscalls: {name}"))?);
    }

    let mut f = vec![
        stmt(LOAD, ARCH),
        jump(JEQ, AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET, libc::SECCOMP_RET_KILL_PROCESS),
        stmt(LOAD, NR),
        // The x32 ABI would bypass the numbers below.
        jump(JGE, X32_SYSCALL_BIT, 0, 1),
        errno(libc::EPERM),
    ];
    for nr in denied {
        f.extend([jump(JEQ, nr as u32, 0, 1), errno(libc::EPERM)]);
    }
    // clone3 passes its flags in memory; ENOSYS makes libc fall back to clone.
    f.extend([jump(JEQ, libc::SYS_clone3 as u32, 0, 1), errno(libc::ENOSYS)]);
    f.extend([
        jump(JEQ, libc::SYS_clone as u32, 0, 4),
        stmt(LOAD, ARG0),
        jump(JSET, NAMESPACE_FLAGS, 0, 1),
        errno(libc::EPERM),
        allow(),
    ]);
    // socket(): Unix and netlink pass; IP only as plain TCP; every other family is refused.
    f.extend([
        jump(JEQ, libc::SYS_socket as u32, 0, 13),
        stmt(LOAD, ARG0),
        jump(JEQ, libc::AF_UNIX as u32, 9, 0),
        jump(JEQ, libc::AF_NETLINK as u32, 8, 0),
        jump(JEQ, libc::AF_INET as u32, 1, 0),
        jump(JEQ, libc::AF_INET6 as u32, 0, 7),
        stmt(LOAD, ARG1),
        stmt(AND, 0xf),
        jump(JEQ, libc::SOCK_STREAM as u32, 0, 4),
        stmt(LOAD, ARG2),
        jump(JEQ, 0, 1, 0),
        jump(JEQ, libc::IPPROTO_TCP as u32, 0, 1),
        allow(),
        errno(libc::EPERM),
    ]);
    f.push(allow());
    Ok(f)
}

pub fn apply(filter: &[sock_filter]) -> std::io::Result<()> {
    let prog = sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut _ };
    // SAFETY: prog points at a live slice for the duration of the call.
    let rc = unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &prog) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
