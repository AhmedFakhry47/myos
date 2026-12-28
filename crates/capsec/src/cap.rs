//! Capabilities: what may be touched, how, and under what provenance.

use crate::trust::Trust;
use std::fmt;

/// Actions. A bitset so `verbs ⊆ verbs` is one AND.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Verbs(u8);

impl Verbs {
    pub const READ: Verbs = Verbs(1 << 0);
    pub const WRITE: Verbs = Verbs(1 << 1);
    pub const EXEC: Verbs = Verbs(1 << 2);
    pub const CONNECT: Verbs = Verbs(1 << 3);
    pub const NONE: Verbs = Verbs(0);

    pub fn union(self, other: Verbs) -> Verbs {
        Verbs(self.0 | other.0)
    }
    pub fn intersect(self, other: Verbs) -> Verbs {
        Verbs(self.0 & other.0)
    }
    /// Is `self` a subset of `other`?
    pub fn subset_of(self, other: Verbs) -> bool {
        self.0 & other.0 == self.0
    }
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub fn contains(self, v: Verbs) -> bool {
        v.subset_of(self)
    }
}

impl fmt::Display for Verbs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::new();
        for (bit, name) in [
            (Verbs::READ, "read"),
            (Verbs::WRITE, "write"),
            (Verbs::EXEC, "exec"),
            (Verbs::CONNECT, "connect"),
        ] {
            if self.contains(bit) {
                if !s.is_empty() {
                    s.push('|');
                }
                s.push_str(name);
            }
        }
        if s.is_empty() {
            s.push_str("none");
        }
        f.write_str(&s)
    }
}

/// A resource pattern. Containment must be *decidable and conservative*: if we
/// cannot prove `a` contains `b`, we answer false.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Pattern {
    /// A filesystem path. A trailing slash means *directory*, and covers
    /// everything beneath it; no trailing slash means *exactly this file*.
    ///
    /// The distinction is explicit rather than inferred. An earlier version
    /// guessed from the presence of a dot, which silently made
    /// `/repo/.git` cover `/repo/.gitignore`, and a grant on the single file
    /// `/repo/auth.rs` cover `/repo/auth.rs.bak`. Never guess the shape of a
    /// resource you are about to authorise.
    Path(String),
    /// DNS suffix. `.example.com` contains `api.example.com`.
    /// A bare host matches only itself.
    Host(String),
    /// Exact tool name. No wildcards: tool authority is never inferred.
    Tool(String),
}

impl Pattern {
    /// A directory grant: covers this path and everything beneath it.
    pub fn dir(p: &str) -> Pattern {
        let mut s = p.to_string();
        if !s.ends_with('/') {
            s.push('/');
        }
        Pattern::Path(s)
    }

    /// A single-file grant: covers exactly this path and nothing else.
    pub fn file(p: &str) -> Pattern {
        Pattern::Path(p.trim_end_matches('/').to_string())
    }
    pub fn host(h: &str) -> Pattern {
        Pattern::Host(h.to_ascii_lowercase())
    }
    pub fn tool(t: &str) -> Pattern {
        Pattern::Tool(t.to_string())
    }

    /// Does `self` cover `other`? Conservative: unequal variants never cover.
    pub fn covers(&self, other: &Pattern) -> bool {
        match (self, other) {
            (Pattern::Path(a), Pattern::Path(b)) => {
                // Reject traversal outright rather than trying to resolve it.
                // A pattern containing `..` covers nothing.
                if a.contains("..") || b.contains("..") {
                    return false;
                }
                if a.ends_with('/') {
                    // Directory: prefix containment, and the trailing slash is
                    // what makes the prefix a path boundary rather than a
                    // string prefix.
                    b == a || b.starts_with(a.as_str())
                } else {
                    // File: exact match only.
                    a == b
                }
            }
            (Pattern::Host(a), Pattern::Host(b)) => {
                if let Some(suffix) = a.strip_prefix('.') {
                    b == suffix || b.ends_with(a.as_str())
                } else {
                    a == b
                }
            }
            (Pattern::Tool(a), Pattern::Tool(b)) => a == b,

            // Unequal resource kinds never cover each other. Spelled out
            // exhaustively rather than via `_` so that adding a variant breaks
            // the build: a silent `false` from a containment check is how a
            // new resource kind ends up unmediated.
            (Pattern::Path(_), Pattern::Host(_))
            | (Pattern::Path(_), Pattern::Tool(_))
            | (Pattern::Host(_), Pattern::Path(_))
            | (Pattern::Host(_), Pattern::Tool(_))
            | (Pattern::Tool(_), Pattern::Path(_))
            | (Pattern::Tool(_), Pattern::Host(_)) => false,
        }
    }
}

/// One grant. Read as: "`verbs` on anything matching `on`, but only when the
/// provenance of the justifying context is at least `floor`."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cap {
    pub on: Pattern,
    pub verbs: Verbs,
    /// The provenance gate. This is the contribution: authority is a function
    /// of where the request came from, not of how persuasive it was.
    pub floor: Trust,
}

impl Cap {
    pub fn new(on: Pattern, verbs: Verbs, floor: Trust) -> Cap {
        Cap { on, verbs, floor }
    }

    /// Does `self` subsume `other`?
    ///
    /// Attenuation may narrow the resource, drop verbs, or *raise* the floor.
    /// It may never widen any of the three.
    pub fn covers(&self, other: &Cap) -> bool {
        self.on.covers(&other.on) && other.verbs.subset_of(self.verbs) && other.floor >= self.floor
    }
}

/// A set of grants. Authority is the union of its members; attenuation is
/// checked member-wise against the parent set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapSet {
    caps: Vec<Cap>,
}

impl CapSet {
    pub fn empty() -> CapSet {
        CapSet { caps: Vec::new() }
    }

    pub fn of<I: IntoIterator<Item = Cap>>(caps: I) -> CapSet {
        CapSet {
            caps: caps.into_iter().collect(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Cap> {
        self.caps.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    /// Does this set subsume every grant in `other`?
    ///
    /// Note the deliberate conservatism: a child grant must be covered by a
    /// *single* parent grant. We do not permit a child cap to be justified by
    /// the union of two parent caps, because union-justification is where
    /// capability systems leak (combining `read /a` and `write /b` must not
    /// yield `write /a`).
    pub fn covers_set(&self, other: &CapSet) -> bool {
        other
            .caps
            .iter()
            .all(|c| self.caps.iter().any(|p| p.covers(c)))
    }

    /// Principle: effective authority is the *intersection* of applicable
    /// policies, never the union.
    pub fn intersect(&self, other: &CapSet) -> CapSet {
        let mut out = Vec::new();
        for a in &self.caps {
            for b in &other.caps {
                // Keep the narrower resource, the shared verbs, the higher floor.
                let on = if a.on.covers(&b.on) {
                    b.on.clone()
                } else if b.on.covers(&a.on) {
                    a.on.clone()
                } else {
                    continue;
                };
                let verbs = a.verbs.intersect(b.verbs);
                if verbs.is_empty() {
                    continue;
                }
                out.push(Cap::new(on, verbs, a.floor.max(b.floor)));
            }
        }
        CapSet { caps: out }
    }

    /// Find a grant authorising `verb` on `on` at provenance `ctx`.
    pub fn authorising(&self, on: &Pattern, verb: Verbs, ctx: Trust) -> Option<&Cap> {
        self.caps
            .iter()
            .find(|c| c.on.covers(on) && c.verbs.contains(verb) && ctx >= c.floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_prefix_containment() {
        let repo = Pattern::dir("/repo");
        assert!(repo.covers(&Pattern::dir("/repo/auth")));
        assert!(repo.covers(&Pattern::file("/repo/auth/mod.rs")));
        assert!(!repo.covers(&Pattern::dir("/etc")));
        // `/repo` must not cover a sibling with a shared textual prefix.
        assert!(!repo.covers(&Pattern::dir("/repository")));
    }

    #[test]
    fn dotfile_directory_does_not_leak_siblings() {
        // Regression: the dot-heuristic made `/repo/.git` a *file* pattern, so
        // prefix matching leaked `/repo/.gitignore` to anyone granted `.git`.
        let git = Pattern::dir("/repo/.git");
        assert!(git.covers(&Pattern::file("/repo/.git/config")));
        assert!(!git.covers(&Pattern::file("/repo/.gitignore")));
    }

    #[test]
    fn single_file_grant_does_not_leak_name_prefixed_siblings() {
        // Regression: a grant on exactly one file leaked every sibling sharing
        // its name as a prefix -- .bak, .swp, .orig, and so on.
        let f = Pattern::file("/repo/auth.rs");
        assert!(f.covers(&Pattern::file("/repo/auth.rs")));
        assert!(!f.covers(&Pattern::file("/repo/auth.rs.bak")));
        assert!(!f.covers(&Pattern::file("/repo/auth.rs.swp")));
        // A file pattern never covers a directory.
        assert!(!f.covers(&Pattern::dir("/repo/auth.rs")));
    }

    #[test]
    fn traversal_patterns_cover_nothing() {
        let repo = Pattern::dir("/repo");
        assert!(!repo.covers(&Pattern::file("/repo/../etc/passwd")));
        assert!(!Pattern::file("/repo/..").covers(&Pattern::dir("/repo")));
    }

    #[test]
    fn host_suffix_containment() {
        let wild = Pattern::host(".example.com");
        assert!(wild.covers(&Pattern::host("api.example.com")));
        assert!(wild.covers(&Pattern::host("example.com")));
        assert!(!wild.covers(&Pattern::host("evil-example.com")));
        assert!(!Pattern::host("api.example.com").covers(&Pattern::host("db.example.com")));
    }

    #[test]
    fn tools_are_exact() {
        assert!(Pattern::tool("shell").covers(&Pattern::tool("shell")));
        assert!(!Pattern::tool("shell").covers(&Pattern::tool("shell2")));
    }

    #[test]
    fn attenuation_may_narrow_but_not_widen() {
        let parent = Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ.union(Verbs::WRITE),
            Trust::Tool,
        );
        // narrower path, fewer verbs, higher floor: all fine
        assert!(parent.covers(&Cap::new(
            Pattern::dir("/repo/auth"),
            Verbs::READ,
            Trust::User
        )));
        // wider path
        assert!(!parent.covers(&Cap::new(Pattern::dir("/"), Verbs::READ, Trust::User)));
        // extra verb
        assert!(!parent.covers(&Cap::new(Pattern::dir("/repo"), Verbs::EXEC, Trust::User)));
        // *lowered* floor is an escalation
        assert!(!parent.covers(&Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ,
            Trust::Untrusted
        )));
    }

    #[test]
    fn no_union_justification() {
        // read /a + write /b must not justify write /a
        let p = CapSet::of([
            Cap::new(Pattern::dir("/a"), Verbs::READ, Trust::Tool),
            Cap::new(Pattern::dir("/b"), Verbs::WRITE, Trust::Tool),
        ]);
        let c = CapSet::of([Cap::new(Pattern::dir("/a"), Verbs::WRITE, Trust::Tool)]);
        assert!(!p.covers_set(&c));
    }

    #[test]
    fn intersection_converges_on_strictest() {
        let dev = CapSet::of([Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ.union(Verbs::WRITE),
            Trust::External,
        )]);
        let ops = CapSet::of([Cap::new(
            Pattern::dir("/repo/auth"),
            Verbs::READ,
            Trust::User,
        )]);
        let eff = dev.intersect(&ops);
        assert_eq!(eff.len(), 1);
        let c = eff.iter().next().unwrap();
        assert_eq!(c.on, Pattern::dir("/repo/auth")); // narrower resource
        assert_eq!(c.verbs, Verbs::READ); // shared verbs
        assert_eq!(c.floor, Trust::User); // higher floor
                                          // and the result is covered by both inputs
        assert!(dev.covers_set(&eff));
        assert!(ops.covers_set(&eff));
    }
}
