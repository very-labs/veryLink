//! Kernel-authenticated Unix Domain Socket framed IPC (macOS `getpeereid` / Linux `SO_PEERCRED`),
//! aligned 1:1 with `modules/local_ipc/include/vlink_local_ipc.h`:
//! - `LocalIpcServer::bind_exclusive` (`O_NOFOLLOW` + `fstat` + `flock` first-instance lock)
//! - `LocalIpcServer::wake` + `accept_timeout` (0ms wakeup via non-blocking `wake_pipe`)
//! - `LocalIpcConn::peer_image_path` (macOS `proc_pidpath` / Linux `/proc/<pid>/exe`)
//! - `LocalIpcConn::poll_disconnect` (non-destructive `poll` + `MSG_PEEK`)

use crate::shm_ring::{IPC_HDR_LEN, IPC_MAX_FRAME};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const COALESCE_MAX: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollState {
    Timeout,
    Disconnected,
    Readable,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

#[cfg(target_os = "macos")]
const MSG_PEEK: i32 = 0x2;
#[cfg(target_os = "macos")]
const MSG_DONTWAIT: i32 = 0x80;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(target_os = "linux")]
const MSG_PEEK: i32 = 0x2;
#[cfg(target_os = "linux")]
const MSG_DONTWAIT: i32 = 0x40;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
const O_NOFOLLOW: i32 = 0x20000;

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

#[cfg(target_os = "macos")]
type NfdsT = u32;
#[cfg(target_os = "linux")]
type NfdsT = usize;

extern "C" {
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn recv(fd: i32, buf: *mut core::ffi::c_void, len: usize, flags: i32) -> isize;
}

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0x0800;

fn set_nonblock_cloexec(fd: RawFd) {
    // SAFETY: `fd` is a valid open file descriptor owned by this process; `fcntl` flags are POSIX constants.
    unsafe {
        let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
        let fl = fcntl(fd, F_GETFL, 0);
        if fl >= 0 {
            let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
}

#[cfg(target_os = "macos")]
fn query_peer_cred(fd: i32) -> io::Result<PeerCred> {
    extern "C" {
        fn geteuid() -> u32;
        fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut core::ffi::c_void, optlen: *mut u32) -> i32;
    }
    const SOL_LOCAL: i32 = 0;
    const LOCAL_PEERPID: i32 = 0x002;
    let mut euid: u32 = u32::MAX;
    let mut egid: u32 = u32::MAX;
    let mut pid: i32 = 0;
    let mut plen: u32 = std::mem::size_of::<i32>() as u32;

    // SAFETY: `fd` is a valid open AF_UNIX descriptor; stack pointers are valid and aligned.
    let rc = unsafe { getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pid` and `plen` are valid stack variables matching `LOCAL_PEERPID`'s `pid_t`.
    let prc = unsafe { getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, (&mut pid as *mut i32).cast(), &mut plen) };
    if prc != 0 || plen != std::mem::size_of::<i32>() as u32 {
        pid = 0;
    }
    // SAFETY: `geteuid` has no preconditions.
    let my_uid = unsafe { geteuid() };
    if euid != my_uid {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "peer UID mismatch"));
    }
    Ok(PeerCred { uid: euid, gid: egid, pid: pid.max(0) as u32 })
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86", target_arch = "arm", target_arch = "riscv64")))]
fn query_peer_cred(fd: i32) -> io::Result<PeerCred> {
    #[repr(C)]
    struct Ucred { pid: i32, uid: u32, gid: u32 }
    extern "C" {
        fn geteuid() -> u32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut core::ffi::c_void, optlen: *mut u32) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut uc = Ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut ulen = std::mem::size_of::<Ucred>() as u32;

    // SAFETY: `fd` is an open AF_UNIX socket; `uc` matches Linux kernel `struct ucred`.
    let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_PEERCRED, (&mut uc as *mut Ucred).cast(), &mut ulen) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if ulen != std::mem::size_of::<Ucred>() as u32 || uc.uid == u32::MAX {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid SO_PEERCRED"));
    }
    // SAFETY: `geteuid` has no preconditions.
    let my_uid = unsafe { geteuid() };
    if uc.uid != my_uid {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "peer UID mismatch"));
    }
    Ok(PeerCred { uid: uc.uid, gid: uc.gid, pid: uc.pid.max(0) as u32 })
}

fn current_euid() -> u32 {
    extern "C" { fn geteuid() -> u32; }
    // SAFETY: `geteuid` has no preconditions.
    unsafe { geteuid() }
}

#[derive(Debug)]
pub struct LocalIpcServer {
    listener: UnixListener,
    path: PathBuf,
    wake_r: RawFd,
    wake_w: RawFd,
    _lock_file: Option<File>,
}

impl LocalIpcServer {
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::bind_with_options(path, false)
    }

    /// Exclusive first-instance bind (`O_NOFOLLOW` + owner check + `flock(LOCK_EX | LOCK_NB)`).
    pub fn bind_exclusive(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::bind_with_options(path, true)
    }

    fn bind_with_options(path: impl AsRef<Path>, exclusive: bool) -> io::Result<Self> {
        let p = path.as_ref();
        let lock_file = if exclusive {
            let mut lp = p.as_os_str().to_os_string();
            lp.push(".lock");
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&lp)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() || meta.uid() != current_euid() {
                return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid lock file"));
            }
            // SAFETY: `file` is a valid open regular file owned by current UID.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return Err(io::Error::new(ErrorKind::AddrInUse, "exclusive IPC instance already active"));
            }
            Some(file)
        } else {
            None
        };

        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a valid 2-element mutable i32 array passed to POSIX `pipe`.
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        set_nonblock_cloexec(fds[0]);
        set_nonblock_cloexec(fds[1]);

        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if !meta.file_type().is_socket() || meta.uid() != current_euid() {
                // SAFETY: `fds` were just created by `pipe` and are not yet wrapped in `Self`.
                unsafe { close(fds[0]); close(fds[1]); }
                return Err(io::Error::new(ErrorKind::PermissionDenied, "refusing to unlink non-owned or non-socket"));
            }
            if let Err(e) = std::fs::remove_file(p) {
                // SAFETY: `fds` are open pipe descriptors not yet wrapped in `Self`.
                unsafe { close(fds[0]); close(fds[1]); }
                return Err(e);
            }
        }
        let listener = match UnixListener::bind(p) {
            Ok(l) => l,
            Err(e) => {
                // SAFETY: `fds` are open pipe descriptors not yet wrapped in `Self`.
                unsafe { close(fds[0]); close(fds[1]); }
                return Err(e);
            }
        };
        if let Err(e) = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(p);
            // SAFETY: `fds` are open pipe descriptors not yet wrapped in `Self`.
            unsafe { close(fds[0]); close(fds[1]); }
            return Err(e);
        }
        if let Err(e) = listener.set_nonblocking(true) {
            let _ = std::fs::remove_file(p);
            // SAFETY: `fds` are open pipe descriptors not yet wrapped in `Self`.
            unsafe { close(fds[0]); close(fds[1]); }
            return Err(e);
        }
        Ok(Self {
            listener,
            path: p.to_path_buf(),
            wake_r: fds[0],
            wake_w: fds[1],
            _lock_file: lock_file,
        })
    }

    /// Wake any thread blocked in `accept_timeout` immediately (0 ms).
    pub fn wake(&self) {
        let b: u8 = 1;
        // SAFETY: `wake_w` is an open non-blocking pipe write fd owned by `self`.
        let _ = unsafe { write(self.wake_w, (&b as *const u8).cast(), 1) };
    }

    fn drain_wake(&self) {
        let mut buf = [0u8; 32];
        loop {
            // SAFETY: `wake_r` is an open non-blocking pipe read fd; `buf` is 32 valid writable bytes.
            let n = unsafe { read(self.wake_r, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                continue;
            }
            if n < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }

    pub fn accept(&self) -> io::Result<LocalIpcConn> {
        loop {
            if let Some(conn) = self.accept_timeout(Duration::from_secs(60))? {
                return Ok(conn);
            }
        }
    }

    fn duration_to_poll_ms(timeout: Duration) -> i32 {
        if timeout.is_zero() {
            return 0;
        }
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        if ms == 0 { 1 } else { ms }
    }

    /// Accept a peer connection up to `timeout`. Returns `Ok(None)` on timeout or `wake()`.
    pub fn accept_timeout(&self, timeout: Duration) -> io::Result<Option<LocalIpcConn>> {
        let ms = Self::duration_to_poll_ms(timeout);
        if ms <= 0 {
            self.drain_wake();
        } else {
            let mut pfds = [
                PollFd { fd: self.listener.as_raw_fd(), events: POLLIN, revents: 0 },
                PollFd { fd: self.wake_r, events: POLLIN, revents: 0 },
            ];
            // SAFETY: `pfds` holds 2 valid open descriptors for the duration of `poll`.
            let pr = unsafe { poll(pfds.as_mut_ptr(), 2, ms) };
            if pr == 0 {
                return Ok(None);
            }
            if pr < 0 {
                let err = io::Error::last_os_error();
                return if err.kind() == ErrorKind::Interrupted { Ok(None) } else { Err(err) };
            }
            if (pfds[1].revents & POLLIN) != 0 {
                self.drain_wake();
                if (pfds[0].revents & POLLIN) == 0 {
                    return Ok(None);
                }
            }
        }
        match self.listener.accept() {
            Ok((stream, _)) => {
                let cred = query_peer_cred(stream.as_raw_fd())?;
                Ok(Some(LocalIpcConn { stream, cred, poisoned: false }))
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        // SAFETY: `wake_r` and `wake_w` are uniquely owned by `self` and closed exactly once here.
        unsafe {
            close(self.wake_r);
            close(self.wake_w);
        }
        let _ = std::fs::remove_file(&self.path);
        // Never unlink `_lock_file` on drop (standard flock invariant: all contenders lock the same inode).
    }
}

#[derive(Debug)]
pub struct LocalIpcConn {
    stream: UnixStream,
    cred: PeerCred,
    poisoned: bool,
}

impl LocalIpcConn {
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let cred = query_peer_cred(stream.as_raw_fd())?;
        Ok(Self { stream, cred, poisoned: false })
    }

    pub fn peer_cred(&self) -> PeerCred {
        self.cred
    }

    /// Resolve absolute UTF-8 executable path of the connected peer (macOS `proc_pidpath` / Linux `/proc/<pid>/exe`).
    pub fn peer_image_path(&self) -> io::Result<PathBuf> {
        if self.cred.pid == 0 {
            return Err(io::Error::new(ErrorKind::NotFound, "peer PID unavailable"));
        }
        #[cfg(target_os = "macos")]
        {
            extern "C" {
                fn proc_pidpath(pid: i32, buffer: *mut core::ffi::c_void, buffersize: u32) -> i32;
            }
            let mut buf = [0u8; 4096];
            // SAFETY: `buf` is a 4096-byte writable stack buffer matching `PROC_PIDPATHINFO_MAXSIZE`.
            let n = unsafe { proc_pidpath(self.cred.pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
            if n <= 0 || (n as usize) >= buf.len() {
                return Err(io::Error::last_os_error());
            }
            let s = core::str::from_utf8(&buf[..n as usize])
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-UTF8 image path"))?;
            Ok(PathBuf::from(s))
        }
        #[cfg(target_os = "linux")]
        {
            std::fs::read_link(format!("/proc/{}/exe", self.cred.pid))
        }
    }

    /// Non-destructive disconnect/readability poll (consumes 0 bytes).
    pub fn poll_disconnect(&self, timeout: Duration) -> io::Result<PollState> {
        let ms = LocalIpcServer::duration_to_poll_ms(timeout);
        let mut pfd = PollFd { fd: self.stream.as_raw_fd(), events: POLLIN, revents: 0 };
        // SAFETY: `pfd.fd` is a valid open socket fd owned by `self`.
        let pr = unsafe { poll(&mut pfd, 1, ms) };
        if pr == 0 {
            return Ok(PollState::Timeout);
        }
        if pr < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == ErrorKind::Interrupted { Ok(PollState::Timeout) } else { Err(err) };
        }
        if (pfd.revents & POLLNVAL) != 0 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid socket fd"));
        }
        let mut peek: u8 = 0;
        loop {
            // SAFETY: `peek` is a valid 1-byte stack variable; `MSG_PEEK | MSG_DONTWAIT` never consumes bytes.
            let n = unsafe { recv(self.stream.as_raw_fd(), (&mut peek as *mut u8).cast(), 1, MSG_PEEK | MSG_DONTWAIT) };
            if n > 0 {
                return Ok(PollState::Readable);
            }
            if n == 0 {
                return Ok(PollState::Disconnected);
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::WouldBlock {
                return Ok(if (pfd.revents & (POLLHUP | POLLERR)) != 0 {
                    PollState::Disconnected
                } else {
                    PollState::Timeout
                });
            }
            if matches!(err.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::NotConnected) {
                return Ok(PollState::Disconnected);
            }
            return Err(err);
        }
    }

    fn write_framed_slice(&mut self, data: &[u8]) -> io::Result<()> {
        let mut off = 0usize;
        while off < data.len() {
            match self.stream.write(&data[off..]) {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(io::Error::new(ErrorKind::WriteZero, "peer closed during write"));
                }
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    /* Only poison if partial bytes were already sent; 0-byte backpressure keeps stream intact */
                    if off > 0 {
                        self.poisoned = true;
                    }
                    return Err(e);
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Single-syscall coalesced send for small frames (`<= 4 KiB`), with bounded IME timeout.
    pub fn send_frame(&mut self, lane: u8, msg_type: u8, payload: &[u8], timeout: Duration) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "connection poisoned after partial frame"));
        }
        if payload.len() > IPC_MAX_FRAME {
            return Err(io::Error::new(ErrorKind::InvalidInput, "frame exceeds 1 MiB"));
        }
        let nonblock = timeout.is_zero();
        self.stream.set_nonblocking(nonblock)?;
        if !nonblock {
            self.stream.set_write_timeout(Some(timeout))?;
        }
        if payload.len() <= COALESCE_MAX {
            let mut pkt = [0u8; IPC_HDR_LEN + COALESCE_MAX];
            pkt[0] = lane;
            pkt[1] = msg_type;
            pkt[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            pkt[IPC_HDR_LEN..IPC_HDR_LEN + payload.len()].copy_from_slice(payload);
            self.write_framed_slice(&pkt[..IPC_HDR_LEN + payload.len()])
        } else {
            let mut hdr = [0u8; IPC_HDR_LEN];
            hdr[0] = lane;
            hdr[1] = msg_type;
            hdr[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            self.write_framed_slice(&hdr)?;
            if let Err(e) = self.stream.write_all(payload) {
                self.poisoned = true;
                return Err(e);
            }
            Ok(())
        }
    }

    /// Bounded-timeout receive. Returns `Ok(None)` ONLY when 0 bytes were read before timeout.
    pub fn recv_frame(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<(u8, u8, usize)>> {
        if self.poisoned {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "connection poisoned after partial frame"));
        }
        let nonblock = timeout.is_zero();
        self.stream.set_nonblocking(nonblock)?;
        if !nonblock {
            self.stream.set_read_timeout(Some(timeout))?;
        }
        let mut hdr = [0u8; IPC_HDR_LEN];
        let mut read_n = 0usize;
        while read_n < IPC_HDR_LEN {
            match self.stream.read(&mut hdr[read_n..]) {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(io::Error::new(ErrorKind::UnexpectedEof, "peer closed"));
                }
                Ok(n) => read_n += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if read_n == 0 {
                        return Ok(None);
                    }
                    self.poisoned = true;
                    return Err(e);
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(e);
                }
            }
        }
        let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if len > IPC_MAX_FRAME || len > buf.len() {
            self.poisoned = true;
            return Err(io::Error::new(ErrorKind::InvalidData, "frame too large"));
        }
        if len > 0 {
            if let Err(e) = self.stream.read_exact(&mut buf[..len]) {
                self.poisoned = true;
                return Err(e);
            }
        }
        Ok(Some((hdr[0], hdr[1], len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uds_exclusive_wake_image_path_and_poll_disconnect() {
        let p = format!("/tmp/vlink-rs-ipc-{}.sock", std::process::id());
        let srv = LocalIpcServer::bind_exclusive(&p).unwrap();
        // Second exclusive bind MUST fail with AddrInUse
        assert_eq!(LocalIpcServer::bind_exclusive(&p).unwrap_err().kind(), ErrorKind::AddrInUse);

        // Instant wake() returns Ok(None) without waiting 5 seconds
        srv.wake();
        assert!(srv.accept_timeout(Duration::from_secs(5)).unwrap().is_none());

        let mut cli = LocalIpcConn::connect(&p).unwrap();
        let mut acc = srv.accept_timeout(Duration::from_millis(200)).unwrap().unwrap();
        assert_eq!(acc.peer_cred().uid, cli.peer_cred().uid);
        assert!(acc.peer_cred().pid > 0);
        let img = acc.peer_image_path().unwrap();
        assert!(img.to_string_lossy().contains("verylink_ipc"));

        // Non-destructive poll_disconnect: Timeout -> Readable (bytes intact) -> Disconnected
        assert_eq!(acc.poll_disconnect(Duration::ZERO).unwrap(), PollState::Timeout);
        cli.send_frame(0x01, 0x22, b"ime-commit", Duration::from_millis(50)).unwrap();
        assert_eq!(acc.poll_disconnect(Duration::from_millis(50)).unwrap(), PollState::Readable);
        let mut buf = [0u8; 64];
        let got = acc.recv_frame(&mut buf, Duration::from_millis(50)).unwrap().unwrap();
        assert_eq!(got, (0x01, 0x22, 10));
        assert_eq!(&buf[..10], b"ime-commit");

        assert_eq!(acc.recv_frame(&mut buf, Duration::from_millis(5)).unwrap(), None);
        drop(cli);
        assert_eq!(acc.poll_disconnect(Duration::from_millis(100)).unwrap(), PollState::Disconnected);
        let _ = std::fs::remove_file(format!("{p}.lock"));
    }
}
