//! The system calls that no safe wrapper covers.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
};

/// A handle to the process at the other end of a Unix socket. Unlike its pid,
/// the handle cannot end up naming another process. Needs Linux 6.5.
pub fn peer_pidfd(socket: impl AsFd) -> io::Result<OwnedFd> {
    let mut fd: RawFd = -1;
    let mut len = size_of::<RawFd>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into `fd`, which outlives the call.
    let status = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut fd).cast::<c_void>(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if fd < 0 {
        return Err(io::ErrorKind::NotFound.into());
    }
    // SAFETY: the call succeeded, so `fd` is a new descriptor that nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Keeps `buffer` out of swap and out of core dumps, as far as the limits allow.
pub fn lock_memory(buffer: &[u8]) -> io::Result<()> {
    if buffer.is_empty() {
        return Ok(());
    }
    let start = buffer.as_ptr().cast_mut().cast::<c_void>();
    // SAFETY: the range is a live allocation, and locking does not change its contents.
    unsafe { rustix::mm::mlock(start, buffer.len()) }?;
    Ok(())
}

/// Undoes [`lock_memory`].
pub fn unlock_memory(buffer: &[u8]) {
    if !buffer.is_empty() {
        let start = buffer.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: as in `lock_memory`.
        let _ = unsafe { rustix::mm::munlock(start, buffer.len()) };
    }
}
