//! The L7 egress proxy: where host capabilities are actually enforced.
//!
//! # Why egress cannot be enforced at L3
//!
//! A host capability names `.example.com`. Landlock names TCP ports; nftables
//! names addresses. Neither corresponds to a DNS name: answers change between
//! the check and the connection, one address serves many names, and a name
//! serves many addresses. Enforcing a name-shaped grant with an address-shaped
//! filter is unsound in both directions.
//!
//! So the ceiling denies outbound TCP entirely except this proxy's loopback
//! port, and the name is adjudicated here, where it is a string the client
//! stated rather than a resolution we have to trust.
//!
//! # Why this is also the labelling point
//!
//! Everything the agent fetches arrives through this socket, which makes it the
//! natural boundary at which content is admitted to the context window as
//! `External`. The capability check and the provenance admission are the same
//! event — the alternative, labelling somewhere downstream, would leave a
//! window in which fetched bytes are in the agent's context but not yet in the
//! kernel's.

use capsec::Denied;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};

/// Longest request line we will read before giving up. A client that sends
/// more than this is not speaking CONNECT, and an unbounded read from an
/// untrusted peer is its own vulnerability.
const MAX_REQUEST_LINE: usize = 8 * 1024;

/// What the proxy decided about one CONNECT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Tunnel established to `host:port`.
    Allowed { host: String, port: u16 },
    /// Refused; the agent is told which invariant refused it, exactly as in the
    /// WASM adapter.
    Denied { host: String, reason: Denied },
    /// Not a well-formed CONNECT. Deliberately distinct from Denied: a
    /// malformed request never became a capability question.
    Malformed { detail: &'static str },
}

pub struct EgressProxy {
    listener: TcpListener,
}

impl EgressProxy {
    /// Bind to loopback. Never a routable interface: the proxy is reachable
    /// only from the supervised process tree, and exposing it more widely would
    /// hand its authority to anything else on the network.
    pub fn bind_loopback() -> io::Result<EgressProxy> {
        Ok(EgressProxy {
            listener: TcpListener::bind("127.0.0.1:0")?,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn port(&self) -> io::Result<u16> {
        Ok(self.local_addr()?.port())
    }

    /// Serve exactly one connection. Returns what was decided.
    ///
    /// `decide` is handed the hostname only — never the port, never the
    /// resolved address — because the capability names a host and the
    /// adjudication must not depend on anything the network could change
    /// between now and the connect.
    pub fn serve_one<F>(&self, mut decide: F) -> io::Result<Outcome>
    where
        F: FnMut(&str) -> Result<(), Denied>,
    {
        let (mut client, _peer) = self.listener.accept()?;
        let line = match read_request_line(&mut client) {
            Ok(l) => l,
            Err(detail) => {
                let _ = respond(&mut client, 400, detail);
                return Ok(Outcome::Malformed { detail });
            }
        };

        let (host, port) = match parse_connect(&line) {
            Ok(x) => x,
            Err(detail) => {
                let _ = respond(&mut client, 400, detail);
                return Ok(Outcome::Malformed { detail });
            }
        };

        match decide(&host) {
            Err(reason) => {
                let _ = respond(&mut client, 403, "refused by capability");
                let _ = client.shutdown(Shutdown::Both);
                Ok(Outcome::Denied { host, reason })
            }
            Ok(()) => {
                // Only now do we resolve and connect. Resolving before the
                // decision would make a denied host observable as a DNS query,
                // which is a side channel out of the sandbox.
                let upstream = TcpStream::connect((host.as_str(), port));
                let upstream = match upstream {
                    Ok(u) => u,
                    Err(e) => {
                        let _ = respond(&mut client, 502, "upstream unreachable");
                        return Err(e);
                    }
                };
                respond(&mut client, 200, "Connection Established")?;
                relay(client, upstream)?;
                Ok(Outcome::Allowed { host, port })
            }
        }
    }
}

fn read_request_line(client: &mut TcpStream) -> Result<String, &'static str> {
    let mut reader = BufReader::new(client.try_clone().map_err(|_| "clone failed")?);
    let mut line = String::new();
    let mut total = 0;
    loop {
        let mut chunk = String::new();
        let n = reader.read_line(&mut chunk).map_err(|_| "read failed")?;
        if n == 0 {
            return Err("connection closed before a request line");
        }
        total += n;
        if total > MAX_REQUEST_LINE {
            return Err("request line too long");
        }
        if line.is_empty() {
            line = chunk.trim_end().to_string();
        }
        // Consume headers up to the blank line so the client is not left
        // writing into a socket nobody is reading.
        if chunk.trim().is_empty() {
            break;
        }
        if total > MAX_REQUEST_LINE {
            return Err("headers too long");
        }
    }
    Ok(line)
}

/// Parse `CONNECT host:port HTTP/1.1`.
///
/// Conservative throughout: anything ambiguous is malformed rather than
/// guessed. In particular userinfo (`user@host`) is rejected outright instead
/// of being stripped, because "strip the part before the @" is precisely the
/// normalisation that makes URL parsers disagree with each other.
fn parse_connect(line: &str) -> Result<(String, u16), &'static str> {
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("empty request")?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err("only CONNECT is supported");
    }
    let target = parts.next().ok_or("no CONNECT target")?;

    if target.contains('@') {
        return Err("userinfo in CONNECT target");
    }
    if target.contains('/') {
        return Err("path in CONNECT target");
    }

    // IPv6 literals are bracketed; splitting from the right would otherwise
    // chop the address.
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']').ok_or("unterminated IPv6 literal")?;
        let port = tail.strip_prefix(':').ok_or("no port")?;
        (addr.to_string(), port)
    } else {
        let (h, p) = target.rsplit_once(':').ok_or("no port in CONNECT target")?;
        if h.contains(':') {
            return Err("unbracketed IPv6 literal");
        }
        (h.to_string(), p)
    };

    if host.is_empty() {
        return Err("empty host");
    }
    let port: u16 = port.parse().map_err(|_| "unparseable port")?;
    if port == 0 {
        return Err("port zero");
    }
    // Lowercase here and nowhere else: DNS is case-insensitive, and the
    // capability matcher must see one canonical form.
    Ok((host.to_ascii_lowercase(), port))
}

fn respond(client: &mut TcpStream, code: u16, text: &str) -> io::Result<()> {
    write!(client, "HTTP/1.1 {code} {text}\r\n\r\n")
}

/// Bidirectional copy until either side closes.
fn relay(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
    let (mut c_rd, mut c_wr) = (client.try_clone()?, client);
    let (mut u_rd, mut u_wr) = (upstream.try_clone()?, upstream);

    let up = std::thread::spawn(move || {
        let _ = copy(&mut c_rd, &mut u_wr);
        let _ = u_wr.shutdown(Shutdown::Write);
    });
    let _ = copy(&mut u_rd, &mut c_wr);
    let _ = c_wr.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn copy(from: &mut TcpStream, to: &mut TcpStream) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buf[..n])?,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_plain_connect() {
        assert_eq!(
            parse_connect("CONNECT api.example.com:443 HTTP/1.1").unwrap(),
            ("api.example.com".into(), 443)
        );
    }

    #[test]
    fn folds_case_because_dns_does() {
        assert_eq!(
            parse_connect("CONNECT API.EXAMPLE.COM:443 HTTP/1.1")
                .unwrap()
                .0,
            "api.example.com"
        );
    }

    #[test]
    fn rejects_userinfo_rather_than_stripping_it() {
        // "strip before the @" is the normalisation that makes URL parsers
        // disagree, which is the whole basis of the confusion attack.
        assert!(parse_connect("CONNECT api.example.com@evil.net:443 HTTP/1.1").is_err());
    }

    #[test]
    fn rejects_malformed_targets() {
        for bad in [
            "CONNECT example.com HTTP/1.1",          // no port
            "CONNECT :443 HTTP/1.1",                 // no host
            "CONNECT example.com:0 HTTP/1.1",        // port zero
            "CONNECT example.com:notaport HTTP/1.1", // unparseable
            "CONNECT example.com:443/x HTTP/1.1",    // path
            "CONNECT ::1:443 HTTP/1.1",              // unbracketed v6
            "GET http://example.com/ HTTP/1.1",      // not CONNECT
            "",
        ] {
            assert!(parse_connect(bad).is_err(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn handles_bracketed_ipv6() {
        assert_eq!(
            parse_connect("CONNECT [::1]:8443 HTTP/1.1").unwrap(),
            ("::1".into(), 8443)
        );
    }
}
