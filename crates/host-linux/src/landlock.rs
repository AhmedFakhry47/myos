//! The static ceiling: `S_max` enforced by the kernel via Landlock.
//!
//! # Why Landlock is the right primitive for attenuation
//!
//! A Landlock ruleset is **monotonic and irrevocable**: once `restrict_self`
//! applies it, the process and every descendant can only ever be restricted
//! *further*. Applying a second ruleset intersects with the first; there is no
//! operation that widens.
//!
//! That is invariant I1 (monotonic attenuation) enforced by the kernel rather
//! than by us. A delegated child gets a narrower ruleset on top of its
//! parent's, and no amount of compromise in the child can recover authority the
//! parent dropped — not because `capsec` refuses, but because the kernel has no
//! syscall for it.
//!
//! # Why it is *only* the ceiling
//!
//! That same monotonicity makes Landlock useless for provenance gating. Floors
//! change as the agent runs: a write permitted at `Tool` justification must be
//! refused once the window drops to `External`, and then permitted again after
//! eviction. A ruleset cannot be relaxed, so the dynamic gate has to live
//! somewhere else — seccomp `USER_NOTIF`, in the supervisor.
//!
//! So: Landlock bounds what is *ever* possible, the supervisor decides what is
//! possible *now*.
//!
//! # Network
//!
//! Host capabilities name DNS names; Landlock names TCP ports. Those do not
//! correspond, and pretending otherwise is unsound — DNS answers change, and
//! one IP serves many names. The ceiling therefore denies outbound TCP
//! entirely except to the loopback port of the myos labelling proxy, and host
//! grants are adjudicated at L7 inside it. That also puts the capability check
//! and the `External` provenance admission in the same code path.

use capsec::{CapSet, Pattern, Verbs};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// Syscall numbers are stable across architectures for these three.
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

// Filesystem access bits.
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;

// Network access bits (ABI >= 4).
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

// The kernel defines this struct as packed; u64 followed by i32 is 12 bytes,
// not 16. Getting this wrong silently passes garbage as the fd.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Which access bits a given ABI level understands.
///
/// Requesting a bit the kernel does not know makes `create_ruleset` fail with
/// EINVAL, so a build that assumes ABI 6 would simply not run on an older
/// kernel. Clamping keeps the ceiling as tight as the kernel allows and
/// degrades visibly rather than refusing to start.
fn supported_fs_access(abi: i32) -> u64 {
    let mut bits = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        bits |= FS_REFER;
    }
    if abi >= 3 {
        bits |= FS_TRUNCATE;
    }
    if abi >= 5 {
        bits |= FS_IOCTL_DEV;
    }
    bits
}

fn supported_net_access(abi: i32) -> u64 {
    if abi >= 4 {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    }
}

/// Landlock ABI level, or `None` when Landlock is unavailable.
pub fn abi_version() -> Option<i32> {
    let r = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if r < 0 {
        None
    } else {
        Some(r as i32)
    }
}

/// Translate myos verbs into Landlock access bits.
///
/// Deliberately conservative: `WRITE` grants file writes, creation and
/// truncation but **not** removal. Deleting is a distinct, irreversible effect
/// and should require its own verb rather than riding along with write.
fn access_for(verbs: Verbs) -> u64 {
    let mut a = 0;
    if verbs.contains(Verbs::READ) {
        a |= FS_READ_FILE | FS_READ_DIR;
    }
    if verbs.contains(Verbs::WRITE) {
        a |= FS_WRITE_FILE | FS_MAKE_REG | FS_MAKE_DIR | FS_TRUNCATE;
    }
    if verbs.contains(Verbs::EXEC) {
        a |= FS_EXECUTE;
    }
    a
}

/// A ruleset under construction.
pub struct Ceiling {
    fd: OwnedFd,
    abi: i32,
    rules: usize,
}

impl Ceiling {
    /// Build a ceiling from a capability set.
    ///
    /// `proxy_port` is the only TCP destination left reachable; everything else
    /// egresses through it so host grants can be adjudicated by name.
    pub fn from_caps(caps: &CapSet, proxy_port: Option<u16>) -> io::Result<Ceiling> {
        let abi =
            abi_version().ok_or_else(|| io::Error::other("landlock unavailable on this kernel"))?;

        let handled_net = supported_net_access(abi);
        let attr = RulesetAttr {
            handled_access_fs: supported_fs_access(abi),
            handled_access_net: handled_net,
        };
        let fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let mut ceiling = Ceiling { fd, abi, rules: 0 };

        for cap in caps.iter() {
            if let Pattern::Path(p) = &cap.on {
                let access = access_for(cap.verbs);
                if access != 0 {
                    ceiling.allow_path(p.trim_end_matches('/'), access)?;
                }
            }
            // Host patterns are intentionally not translated here; see the
            // module header. They are enforced at L7.
        }

        if handled_net != 0 {
            if let Some(port) = proxy_port {
                ceiling.allow_tcp_connect(port)?;
            }
        }

        Ok(ceiling)
    }

    /// Permit `access` on everything beneath `path`.
    pub fn allow_path(&mut self, path: &str, access: u64) -> io::Result<()> {
        let c = CString::new(path).map_err(|_| io::Error::other("path contains NUL"))?;
        // O_PATH: we only need to name the inode, never to read it. Opening for
        // read here would itself require the authority we are busy defining.
        let parent = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if parent < 0 {
            return Err(io::Error::last_os_error());
        }
        let parent = unsafe { OwnedFd::from_raw_fd(parent) };

        let rule = PathBeneathAttr {
            allowed_access: access & supported_fs_access(self.abi),
            parent_fd: parent.as_raw_fd(),
        };
        let r = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        self.rules += 1;
        Ok(())
    }

    /// Permit outbound TCP to a single port.
    pub fn allow_tcp_connect(&mut self, port: u16) -> io::Result<()> {
        if supported_net_access(self.abi) == 0 {
            // Degrade visibly: on an older kernel the network tier simply does
            // not exist, and the caller must know that rather than believe
            // egress is bounded.
            return Err(io::Error::other(format!(
                "landlock ABI {} has no network rules (needs >= 4)",
                self.abi
            )));
        }
        let rule = NetPortAttr {
            allowed_access: NET_CONNECT_TCP,
            port: port as u64,
        };
        let r = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_NET_PORT,
                &rule as *const NetPortAttr,
                0u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        self.rules += 1;
        Ok(())
    }

    pub fn rule_count(&self) -> usize {
        self.rules
    }

    pub fn abi(&self) -> i32 {
        self.abi
    }

    /// Hand the ruleset over as a raw descriptor, for application in a child.
    ///
    /// Delegation builds the ruleset in the **parent** and applies it in the
    /// child's `pre_exec`. That ordering is deliberate: constructing a ruleset
    /// means opening directories, which allocates, and `pre_exec` runs between
    /// fork and exec where only async-signal-safe work is permitted. Building
    /// here and applying there keeps the child side down to two raw syscalls.
    pub fn into_raw_fd(self) -> RawFd {
        let fd = self.fd.as_raw_fd();
        std::mem::forget(self.fd);
        fd
    }

    /// Apply the ceiling to the calling process and all its descendants.
    ///
    /// Irreversible by design. After this returns there is no syscall, in this
    /// process or any child, that widens the set again.
    pub fn restrict_self(self) -> io::Result<()> {
        // no_new_privs is mandatory: without it a setuid binary could escape
        // the restriction, so the kernel refuses restrict_self outright.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, self.fd.as_raw_fd(), 0u32) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Apply a previously built ruleset to the calling process.
///
/// # Safety
///
/// For use inside `pre_exec`: performs only `prctl` and one syscall, both
/// async-signal-safe. `fd` must name a ruleset created by this process.
pub unsafe fn restrict_self_with(fd: RawFd) -> io::Result<()> {
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0u32) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
