//! The dynamic gate: seccomp user-notification.
//!
//! # Why this tier has to exist
//!
//! Landlock bounds what is *ever* permitted, but a provenance floor moves: a
//! write allowed at `Tool` justification must be refused once the window drops
//! to `External`, and allowed again after eviction. A monotonic ruleset cannot
//! express that, so the per-call decision happens here, in userspace, against
//! the live `capsec` table.
//!
//! # The TOCTOU problem, and why ADDFD is the answer
//!
//! A notification carries the syscall *arguments*, meaning a pointer into the
//! target's address space. The naive supervisor reads the path from
//! `/proc/pid/mem`, decides, and then lets the syscall proceed — at which point
//! the target rewrites the buffer and the kernel resolves a different path.
//! Checking and using are separated by a window the attacker controls.
//!
//! So the supervisor never lets the target resolve a path. It opens the file
//! *itself*, under its own ceiling, and injects the descriptor with
//! `SECCOMP_IOCTL_NOTIF_ADDFD | SEND_FD`, which both installs the fd in the
//! target and completes the syscall with that fd as the return value. The
//! target receives a descriptor it could not have obtained, and there is no
//! interval in which the path can change.
//!
//! # Failing closed
//!
//! If the supervisor dies, the listener fd closes and the kernel fails every
//! subsequent gated syscall with ENOSYS rather than allowing it. A dead
//! reference monitor that leaves the agent running would be worse than no
//! monitor; this way the agent loses the ability to open anything at all.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

// ---- seccomp constants ---------------------------------------------------

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;
const SECCOMP_ADDFD_FLAG_SEND_FD: u32 = 1 << 1;

/// Audit arch tokens. The filter must pin these: `seccomp_data.nr` is only
/// meaningful relative to an architecture, and a process that can re-enter
/// under a different personality would otherwise bypass the filter entirely by
/// invoking a syscall whose number means something else.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

#[cfg(target_arch = "x86_64")]
const NR_OPENAT: u32 = 257;
#[cfg(target_arch = "aarch64")]
const NR_OPENAT: u32 = 56;

// ---- kernel structs ------------------------------------------------------

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SeccompNotifAddfd {
    pub id: u64,
    pub flags: u32,
    pub srcfd: u32,
    pub newfd: u32,
    pub newfd_flags: u32,
}

// _IOC(dir, type, nr, size) for the generic Linux encoding.
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> libc::c_ulong {
    ((dir << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
}
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const SECCOMP_IOC_MAGIC: u32 = b'!' as u32;

fn ioctl_notif_recv() -> libc::c_ulong {
    ioc(
        IOC_READ | IOC_WRITE,
        SECCOMP_IOC_MAGIC,
        0,
        std::mem::size_of::<SeccompNotif>() as u32,
    )
}
fn ioctl_notif_send() -> libc::c_ulong {
    ioc(
        IOC_READ | IOC_WRITE,
        SECCOMP_IOC_MAGIC,
        1,
        std::mem::size_of::<SeccompNotifResp>() as u32,
    )
}
fn ioctl_notif_id_valid() -> libc::c_ulong {
    ioc(IOC_WRITE, SECCOMP_IOC_MAGIC, 2, 8)
}
fn ioctl_notif_addfd() -> libc::c_ulong {
    ioc(
        IOC_WRITE,
        SECCOMP_IOC_MAGIC,
        3,
        std::mem::size_of::<SeccompNotifAddfd>() as u32,
    )
}

// ---- filter installation (runs in the child, between fork and exec) -------

/// Install a filter that routes `openat` to the supervisor and allows the rest.
///
/// # Safety
///
/// Intended for use inside `pre_exec`, so everything here must be
/// async-signal-safe: raw syscalls only, no allocation.
pub unsafe fn install_openat_filter() -> io::Result<OwnedFd> {
    // BPF: validate arch, then dispatch on syscall number.
    let prog: [libc::sock_filter; 7] = [
        // A = arch
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        }, // LD_W_ABS offsetof(arch)
        // if arch != AUDIT_ARCH -> kill. Not "deny": a mismatched arch means
        // the filter's syscall numbers are meaningless, so continuing would be
        // enforcing nothing.
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 4,
            k: AUDIT_ARCH,
        }, // JEQ arch, +0, +4
        // A = nr
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 1,
            jf: 0,
            k: NR_OPENAT,
        }, // JEQ openat -> notify
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
    ];
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };

    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_NEW_LISTENER,
        &fprog as *const libc::sock_fprog,
    );
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from_raw_fd(fd as RawFd))
}

// ---- supervisor side -----------------------------------------------------

/// What the supervisor decided about one notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Open the file on the target's behalf and inject the descriptor.
    InjectFd { path: String },
    /// Refuse with this errno.
    Deny { errno: i32 },
}

pub struct Listener {
    fd: OwnedFd,
}

impl Listener {
    pub fn from_fd(fd: OwnedFd) -> Listener {
        Listener { fd }
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Block until the target makes a gated syscall.
    pub fn recv(&self) -> io::Result<SeccompNotif> {
        let mut notif = SeccompNotif::default();
        let r = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                ioctl_notif_recv(),
                &mut notif as *mut SeccompNotif,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(notif)
    }

    /// Is this notification still live?
    ///
    /// Must be re-checked after any slow step (such as reading the target's
    /// memory): if the target was killed meanwhile the id is recycled, and
    /// responding to a stale id would answer somebody else's syscall.
    pub fn id_valid(&self, id: u64) -> bool {
        let r = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                ioctl_notif_id_valid(),
                &id as *const u64,
            )
        };
        r == 0
    }

    /// Read a NUL-terminated path from the target's address space.
    ///
    /// The value is advisory: it is what the path *was*. It is never handed
    /// back to the kernel for resolution, which is what makes the race
    /// irrelevant rather than merely narrow.
    pub fn read_path(&self, pid: u32, addr: u64) -> io::Result<String> {
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
        if n < 0 {
            // A short read near the end of a mapping is expected; retry with a
            // page-bounded length before giving up.
            let bounded = 4096 - (addr as usize % 4096);
            let remote = libc::iovec {
                iov_base: addr as *mut libc::c_void,
                iov_len: bounded,
            };
            let n2 = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
            if n2 < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(0);
        String::from_utf8(buf[..end].to_vec()).map_err(|_| io::Error::other("path is not UTF-8"))
    }

    /// Refuse the syscall.
    pub fn deny(&self, id: u64, errno: i32) -> io::Result<()> {
        let resp = SeccompNotifResp {
            id,
            val: 0,
            error: -errno,
            flags: 0,
        };
        self.send(&resp)
    }

    /// Let the syscall proceed untouched.
    ///
    /// Deliberately **not** used for path-bearing syscalls: continuing is
    /// exactly the TOCTOU-vulnerable path, since the kernel then resolves
    /// whatever the buffer holds at that moment. Safe only for syscalls with no
    /// pointer arguments.
    pub fn allow_continue(&self, id: u64) -> io::Result<()> {
        let resp = SeccompNotifResp {
            id,
            val: 0,
            error: 0,
            flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        };
        self.send(&resp)
    }

    fn send(&self, resp: &SeccompNotifResp) -> io::Result<()> {
        let r = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                ioctl_notif_send(),
                resp as *const SeccompNotifResp,
            )
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            // ENOENT means the target died while we deliberated. Not an error
            // on our side; the syscall it names no longer exists.
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }

    /// Open `path` ourselves and install the descriptor in the target,
    /// completing its `openat` with that fd as the return value.
    pub fn inject_fd(&self, id: u64, path: &str, flags: i32) -> io::Result<i32> {
        let c = std::ffi::CString::new(path).map_err(|_| io::Error::other("NUL in path"))?;
        // Opened by the supervisor, under the supervisor's own ceiling. If the
        // supervisor itself lacks the authority, the target cannot gain it.
        let src = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
        if src < 0 {
            let e = io::Error::last_os_error();
            let _ = self.deny(id, e.raw_os_error().unwrap_or(libc::EACCES));
            return Err(e);
        }
        let src = unsafe { OwnedFd::from_raw_fd(src) };

        let addfd = SeccompNotifAddfd {
            id,
            flags: SECCOMP_ADDFD_FLAG_SEND_FD,
            srcfd: src.as_raw_fd() as u32,
            newfd: 0,
            newfd_flags: 0,
        };
        let r = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                ioctl_notif_addfd(),
                &addfd as *const SeccompNotifAddfd,
            )
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(-1); // target vanished
            }
            let _ = self.deny(id, libc::EACCES);
            return Err(e);
        }
        // With SEND_FD the ioctl itself completes the syscall; sending a
        // response as well would be answering a notification that is already
        // resolved.
        Ok(r as i32)
    }
}

use std::os::fd::AsFd;
