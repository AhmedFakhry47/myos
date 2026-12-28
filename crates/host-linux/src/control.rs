//! The control channel: how a native agent manages its own context.
//!
//! # Why a socket rather than a syscall
//!
//! The WASM guest calls `ctx_evict` as a host function. A native process has no
//! such affordance, and inventing one by gating an unrelated syscall would be
//! worse than useless — we would be overloading, say, `ioctl` with meaning the
//! kernel does not give it. So context management is an explicit protocol over
//! a unix socket whose path sits inside the agent's grant, which means the
//! ceiling governs reachability of the control channel itself.
//!
//! # Why eviction is safe to expose and declassification is not
//!
//! Both operations *raise* effective provenance, which is the dangerous
//! direction. They differ in what they assert:
//!
//! - **Eviction** asserts "I am no longer holding this." The kernel can make
//!   that true unilaterally by dropping the item from the window, and anything
//!   already derived from it keeps its own label. Nothing is being vouched for.
//! - **Declassification** asserts "this content is safe despite its origin."
//!   That is a judgement, and an agent that could make it about its own context
//!   would launder taint at will.
//!
//! So `evict` is in the protocol and `declassify` is deliberately absent — not
//! permission-checked, absent. `rejects_declassification_structurally` asserts
//! the parser has no such verb, which is a stronger guarantee than a check that
//! could be mis-configured.

use capsec::Trust;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// Longest command we will read. An unbounded read from the supervised process
/// is its own vulnerability.
const MAX_COMMAND: u64 = 4096;

/// A command the agent may issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// List the active window, so the agent can discover what it is holding.
    Window,
    /// Drop one item from the window.
    Evict { item: usize },
}

/// What the kernel did with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `window` listing: (item, provenance, justification-after).
    Window {
        items: Vec<(usize, Trust)>,
        justification: Trust,
    },
    /// Eviction succeeded; justification moved from `before` to `after`.
    Evicted { before: Trust, after: Trust },
    /// Rejected, with a reason the agent is allowed to see.
    Refused { reason: String },
}

impl Reply {
    pub fn render(&self) -> String {
        match self {
            Reply::Window {
                items,
                justification,
            } => {
                let listed = items
                    .iter()
                    .map(|(i, t)| format!("{i}:{t:?}"))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("window {listed} justification={justification:?}\n")
            }
            Reply::Evicted { before, after } => {
                format!("evicted {before:?}->{after:?}\n")
            }
            Reply::Refused { reason } => format!("refused {reason}\n"),
        }
    }
}

/// Parse one command line.
///
/// Unknown verbs are refused rather than ignored, and `declassify` is not a
/// verb at all. The distinction matters: a refusal tells the agent the channel
/// exists and said no; the absence of a verb means there is nothing to
/// mis-configure.
pub fn parse(line: &str) -> Result<Command, String> {
    let mut parts = line.split_whitespace();
    match parts.next() {
        Some("window") => Ok(Command::Window),
        Some("evict") => {
            let arg = parts
                .next()
                .ok_or_else(|| "evict needs an item".to_string())?;
            let item: usize = arg
                .parse()
                .map_err(|_| format!("not an item handle: {arg}"))?;
            Ok(Command::Evict { item })
        }
        Some(other) => Err(format!("unknown command: {other}")),
        None => Err("empty command".to_string()),
    }
}

pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl ControlSocket {
    /// Bind a control socket at `path`.
    ///
    /// The path belongs inside the agent's grant, so whether the agent can
    /// reach the control channel at all is itself a capability question.
    pub fn bind(path: &Path) -> io::Result<ControlSocket> {
        let _ = std::fs::remove_file(path);
        Ok(ControlSocket {
            listener: UnixListener::bind(path)?,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serve exactly one command. `handle` is the kernel's dispatcher.
    pub fn serve_one<F>(&self, mut handle: F) -> io::Result<Reply>
    where
        F: FnMut(Command) -> Reply,
    {
        let (stream, _) = self.listener.accept()?;
        // Cap the read: an unbounded read from the supervised process is its
        // own vulnerability.
        let mut reader = BufReader::new(stream.try_clone()?.take(MAX_COMMAND));
        let mut line = String::new();
        reader.read_line(&mut line)?;

        let reply = match parse(line.trim_end()) {
            Ok(cmd) => handle(cmd),
            Err(reason) => Reply::Refused { reason },
        };
        let mut out: UnixStream = stream;
        out.write_all(reply.render().as_bytes())?;
        Ok(reply)
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_two_supported_verbs() {
        assert_eq!(parse("window").unwrap(), Command::Window);
        assert_eq!(parse("evict 3").unwrap(), Command::Evict { item: 3 });
    }

    #[test]
    fn rejects_declassification_structurally() {
        // Not "declassification is refused" -- there is no such verb to refuse.
        // An agent that could vouch for its own context would launder taint at
        // will, so the capability is absent from the protocol rather than
        // permission-checked inside it.
        for attempt in [
            "declassify 1",
            "declassify 1 User",
            "DECLASSIFY 1",
            "approve 1",
            "trust 1",
        ] {
            let err = parse(attempt).unwrap_err();
            assert!(
                err.starts_with("unknown command"),
                "{attempt:?} must not parse: {err}"
            );
        }
    }

    #[test]
    fn rejects_malformed_handles() {
        for bad in ["evict", "evict x", "evict -1", "evict 1.5", ""] {
            assert!(parse(bad).is_err(), "should reject {bad:?}");
        }
    }
}
