//! Small wrappers over the libc calls used on both sides of the clone.

use std::ffi::CString;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

pub fn last_error() -> io::Error {
    io::Error::last_os_error()
}

pub fn last_errno() -> i32 {
    last_error().raw_os_error().unwrap_or(0)
}

pub fn close(fd: i32) {
    // SAFETY: closing a descriptor number has no memory effects.
    unsafe { libc::close(fd) };
}

/// Returns (read end, write end), both close-on-exec.
pub fn pipe() -> Result<(i32, i32), String> {
    let mut fds = [0; 2];
    // SAFETY: fds has room for two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", last_error()));
    }
    Ok((fds[0], fds[1]))
}

/// An unnamed file for command output; it disappears when closed.
/// Append mode keeps writes in order if the command reopens or truncates it.
pub fn temp_file() -> Result<std::fs::File, String> {
    let dir = CString::new("/tmp").map_err(|e| e.to_string())?;
    // SAFETY: dir is a valid C string.
    let fd = unsafe { libc::open(dir.as_ptr(), libc::O_TMPFILE | libc::O_RDWR | libc::O_APPEND | libc::O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Err(format!("create output file: {}", last_error()));
    }
    // SAFETY: we own the descriptor just returned.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

pub fn write_all(fd: i32, mut data: &[u8]) {
    while !data.is_empty() {
        // SAFETY: data is valid for data.len() bytes.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n <= 0 {
            return;
        }
        data = &data[n as usize..];
    }
}

/// True when `fd` has data or has been closed within `timeout_ms` (-1 waits forever).
pub fn wait_readable(fd: i32, timeout_ms: i32) -> bool {
    let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    loop {
        // SAFETY: one valid pollfd.
        let n = unsafe { libc::poll(&mut poll, 1, timeout_ms) };
        if n >= 0 || last_errno() != libc::EINTR {
            return n > 0;
        }
    }
}

/// One byte from `fd`, or None on timeout, end of file or error.
pub fn read_byte(fd: i32, timeout_ms: i32) -> Option<u8> {
    if !wait_readable(fd, timeout_ms) {
        return None;
    }
    let mut byte = 0u8;
    // SAFETY: byte is a valid one-byte buffer.
    let n = unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) };
    (n == 1).then_some(byte)
}

/// Null-terminated pointer array for execve.
pub fn pointers(strings: &[CString]) -> Vec<*const libc::c_char> {
    strings.iter().map(|s| s.as_ptr()).chain([std::ptr::null()]).collect()
}
