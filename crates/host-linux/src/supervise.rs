//! Spawning a supervised process and adjudicating its gated syscalls.
//!
//! The listener fd is created by `seccomp()` **in the child**, between fork and
//! exec, so it has to be handed back to the parent. That is done over a
//! socketpair with `SCM_RIGHTS` — the standard route, and the only one that
//! does not require the parent to hold ptrace-grade privileges over the child.

use crate::preflight::{inspect_pid, Report};
use crate::seccomp::{install_openat_filter, Listener, SeccompNotif};
use capsec::{Denied, Pattern, Request, Verbs};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

/// Send a single fd over a unix socket.
///
/// # Safety
/// Called inside `pre_exec`; raw syscalls only.
unsafe fn send_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 32];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let cmsg = libc::CMSG_FIRSTHDR(&msg);
    (*cmsg).cmsg_level = libc::SOL_SOCKET;
    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
    (*cmsg).cmsg_len = libc::CMSG_LEN(4) as _;
    std::ptr::copy_nonoverlapping(&fd as *const RawFd, libc::CMSG_DATA(cmsg) as *mut RawFd, 1);
    msg.msg_controllen = libc::CMSG_SPACE(4) as _;

    if libc::sendmsg(sock, &msg, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive a single fd from a unix socket.
fn recv_fd(sock: RawFd) -> io::Result<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = [0u8; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("no fd received from child"));
    }
    let mut fd: RawFd = -1;
    unsafe {
        std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg) as *const RawFd, &mut fd, 1);
    }
    if fd < 0 {
        return Err(io::Error::other("invalid fd received"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A supervised child plus the listener that gates it.
pub struct Supervised {
    pub child: Child,
    pub listener: Listener,
}

/// Spawn `cmd` with `openat` routed to a user-notification listener.
pub fn spawn(cmd: Command) -> io::Result<Supervised> {
    spawn_with_ceiling(cmd, None)
}

/// Spawn `cmd` under a Landlock ceiling *and* the dynamic gate.
///
/// Both tiers are applied in `pre_exec`, ceiling first. Order matters: the
/// ceiling must be in force before any gated syscall can occur, and once
/// applied it cannot be widened — including by us.
pub fn spawn_with_ceiling(mut cmd: Command, ceiling_fd: Option<RawFd>) -> io::Result<Supervised> {
    let mut sv: [RawFd; 2] = [-1, -1];
    // SOCK_CLOEXEC on both ends. Without it the child inherits the PARENT's end
    // of the socketpair as well as its own: `pre_exec` closes the child end but
    // nothing closes the parent end, so a live socket survives into the
    // supervised process. Our own /proc preflight found this, reported as
    // `PreexistingSocket { fd: 3 }` -- an unmediated descriptor held by the
    // agent before its first syscall, which is precisely the failure the check
    // exists to catch.
    //
    // CLOEXEC is the right fix rather than an extra close(): it takes effect at
    // exec, so `pre_exec` can still use the child end to hand back the listener
    // while both ends vanish the moment the real program starts.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let (parent_sock, child_sock) = (sv[0], sv[1]);

    unsafe {
        cmd.pre_exec(move || {
            // Install the filter, then hand the listener to the supervisor. If
            // either step fails the child must not exec: an unsupervised child
            // is an unmediated one.
            if let Some(fd) = ceiling_fd {
                crate::landlock::restrict_self_with(fd)?;
            }
            let listener = install_openat_filter()?;
            send_fd(child_sock, listener.as_raw_fd())?;
            libc::close(child_sock);
            Ok(())
        });
    }

    let child = cmd.spawn();
    unsafe { libc::close(child_sock) };
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(parent_sock) };
            return Err(e);
        }
    };

    let listener_fd = recv_fd(parent_sock);
    unsafe { libc::close(parent_sock) };
    let listener_fd = listener_fd?;

    Ok(Supervised {
        child,
        listener: Listener::from_fd(listener_fd),
    })
}

/// Outcome of one adjudicated syscall, for the trace.
#[derive(Debug, Clone)]
pub struct GateEvent {
    pub pid: u32,
    pub path: String,
    pub verb: &'static str,
    pub allowed: bool,
    pub reason: Option<Denied>,
}

/// Outcome of a spawn that was verified before being allowed to proceed.
pub enum VerifiedSpawn {
    /// Preflight found nothing; the child is suspended on its first gated
    /// syscall, which the caller must pass to [`run_loop_from`].
    Clear {
        sup: Supervised,
        pending: SeccompNotif,
    },
    /// Preflight found an unmediated path. The child has been killed; it never
    /// completed a single syscall.
    Refused { report: Report },
}

/// Spawn, verify, and only then permit the child to proceed.
///
/// The child blocks in the kernel at its first `openat` waiting for us to
/// answer, which is a race-free moment to read `/proc/<pid>`: descriptors
/// cannot open or close while the process is suspended mid-syscall. No
/// `SIGSTOP` choreography and no ptrace — the gate we already have provides the
/// synchronisation.
///
/// If verification fails the pending syscall is denied and the child is killed,
/// so a process holding unmediated authority performs no work at all.
pub fn spawn_and_verify(
    cmd: Command,
    ceiling_fd: Option<RawFd>,
    granted_roots: &[String],
) -> io::Result<VerifiedSpawn> {
    let mut sup = spawn_with_ceiling(cmd, ceiling_fd)?;
    let pending = sup.listener.recv()?;

    let report = inspect_pid(pending.pid, granted_roots)?;
    if !report.is_clear() {
        let _ = sup.listener.deny(pending.id, libc::EACCES);
        let _ = sup.child.kill();
        let _ = sup.child.wait();
        return Ok(VerifiedSpawn::Refused { report });
    }
    Ok(VerifiedSpawn::Clear { sup, pending })
}

/// Run the supervisor loop until the target exits.
///
/// `decide` is handed the path and the write-intent, and answers with the real
/// `capsec` decision. This function deliberately contains no policy: it
/// translates between the kernel and the authority core and nothing else.
pub fn run_loop<F>(sup: &mut Supervised, decide: F) -> io::Result<Vec<GateEvent>>
where
    F: FnMut(&str, bool) -> Result<(), Denied>,
{
    run_loop_from(sup, None, decide)
}

/// As [`run_loop`], but begins with a notification already received — the one
/// [`spawn_and_verify`] consumed to get its synchronisation point. Answering it
/// is what releases the child.
pub fn run_loop_from<F>(
    sup: &mut Supervised,
    mut pending: Option<SeccompNotif>,
    mut decide: F,
) -> io::Result<Vec<GateEvent>>
where
    F: FnMut(&str, bool) -> Result<(), Denied>,
{
    let mut events = Vec::new();
    loop {
        let notif = match pending.take() {
            Some(n) => n,
            None => match sup.listener.recv() {
                Ok(n) => n,
                Err(e) => {
                    // ENOENT/EINTR here mean the target is gone; anything else
                    // is a real failure of the monitor.
                    match e.raw_os_error() {
                        Some(libc::ENOENT) | Some(libc::EINTR) => break,
                        _ => return Err(e),
                    }
                }
            },
        };

        // args for openat(dirfd, pathname, flags, mode)
        let path_ptr = notif.data.args[1];
        let flags = notif.data.args[2] as i32;
        let writing = flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) != 0;

        let path = match sup.listener.read_path(notif.pid, path_ptr) {
            Ok(p) => p,
            Err(_) => {
                // Could not even read the argument: fail closed.
                let _ = sup.listener.deny(notif.id, libc::EFAULT);
                continue;
            }
        };

        // Re-validate after the slow step. If the id died while we were reading
        // the target's memory, responding would answer a recycled id.
        if !sup.listener.id_valid(notif.id) {
            continue;
        }

        let verdict = decide(&path, writing);
        let allowed = verdict.is_ok();
        events.push(GateEvent {
            pid: notif.pid,
            path: path.clone(),
            verb: if writing { "write" } else { "read" },
            allowed,
            reason: verdict.as_ref().err().cloned(),
        });

        match verdict {
            Ok(()) => {
                // Never CONTINUE for a path-bearing syscall; open it ourselves
                // and inject the fd so the path cannot change under us.
                if sup.listener.inject_fd(notif.id, &path, flags).is_err() {
                    // inject_fd already denied on failure.
                }
            }
            Err(_) => {
                let _ = sup.listener.deny(notif.id, libc::EACCES);
            }
        }
    }
    Ok(events)
}

/// Build the `capsec` request for a gated open.
pub fn request_for(path: &str, writing: bool, ctx: capsec::Trust) -> Request {
    Request::new(
        Pattern::file(path),
        if writing { Verbs::WRITE } else { Verbs::READ },
        ctx,
    )
}
