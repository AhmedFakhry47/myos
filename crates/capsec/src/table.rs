//! The agent table: delegation, structural revocation, and the access check.
//!
//! Three properties are enforced here and nowhere else:
//!
//! 1. **Monotonic attenuation.** `delegate` refuses any child grant not
//!    subsumed by the parent's own grants. Authority can only shrink downward.
//! 2. **Structural cascading revocation.** Revocation marks one node. Liveness
//!    is computed by walking to the root, so an ancestor's revocation
//!    invalidates its entire subtree atomically, with no propagation step that
//!    could race or be skipped.
//! 3. **Provenance gating.** Every check consults the provenance of the
//!    context that justified the request, not the content of the request.

use crate::cap::{Cap, CapSet, Pattern, Verbs};
use crate::trust::Trust;

/// Maximum delegation depth. A ceiling bounds both runaway spawn loops and the
/// cost of the liveness walk.
pub const MAX_DEPTH: u32 = 8;

/// An opaque agent handle. Constructible only by the kernel: the inner field is
/// private, so no amount of arithmetic in agent code forges one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Aid(usize);

impl Aid {
    /// Index for tracing only. Not an authority.
    pub fn index(&self) -> usize {
        self.0
    }
}

/// Why a request was refused. Every denial names its invariant so traces are
/// self-explaining and the escape suite can assert on the *reason*, not just
/// the outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The agent or one of its ancestors was revoked.
    Revoked { at: Aid },
    /// Requested grants exceed the parent's authority.
    NotAttenuated { offending: Box<Cap> },
    /// Delegation depth ceiling reached.
    DepthExceeded { limit: u32 },
    /// No grant covers this resource/verb at all.
    NoCapability,
    /// The handle does not name an agent in this table. Returned rather than
    /// panicking: a reference monitor that aborts on a malformed handle is a
    /// denial-of-service, and in the worst case a bypass.
    UnknownAgent,
    /// The ancestry walk exceeded the depth ceiling, meaning the table is
    /// structurally corrupt (a cycle). Fail closed and loudly.
    CorruptAncestry,
    /// A grant exists, but the provenance of the justifying context is below
    /// its floor. This is the confused-deputy denial.
    ProvenanceTooLow { required: Trust, actual: Trust },
}

/// A mediated request. `ctx` is the meet of the provenance labels of every
/// context item that contributed to this request.
#[derive(Debug, Clone)]
pub struct Request {
    pub on: Pattern,
    pub verb: Verbs,
    pub ctx: Trust,
}

impl Request {
    pub fn new(on: Pattern, verb: Verbs, ctx: Trust) -> Request {
        Request { on, verb, ctx }
    }
}

#[derive(Debug, Clone)]
struct AgentRec {
    parent: Option<Aid>,
    caps: CapSet,
    revoked: bool,
    depth: u32,
}

/// The authority table. One per kernel instance.
#[derive(Debug, Default)]
pub struct Table {
    agents: Vec<AgentRec>,
}

impl Table {
    pub fn new() -> Table {
        Table { agents: Vec::new() }
    }

    /// Create a root agent. Its grants are the deployment ceiling; nothing in
    /// the tree below can exceed them.
    pub fn root(&mut self, caps: CapSet) -> Aid {
        self.agents.push(AgentRec {
            parent: None,
            caps,
            revoked: false,
            depth: 0,
        });
        Aid(self.agents.len() - 1)
    }

    /// Spawn a child with an attenuated subset of the parent's authority.
    ///
    /// This is a kernel operation, not an application one: the parent asks, the
    /// kernel decides. A parent cannot hand out what it does not hold.
    pub fn delegate(&mut self, parent: Aid, requested: CapSet) -> Result<Aid, Denied> {
        if let Some(at) = self.revoked_ancestor(parent)? {
            return Err(Denied::Revoked { at });
        }
        let prec = self.rec(parent)?;
        if prec.depth + 1 > MAX_DEPTH {
            return Err(Denied::DepthExceeded { limit: MAX_DEPTH });
        }
        // Monotonic attenuation: every requested grant must be subsumed.
        for c in requested.iter() {
            if !prec.caps.iter().any(|p| p.covers(c)) {
                return Err(Denied::NotAttenuated {
                    offending: Box::new(c.clone()),
                });
            }
        }
        let depth = prec.depth + 1;
        self.agents.push(AgentRec {
            parent: Some(parent),
            caps: requested,
            revoked: false,
            depth,
        });
        Ok(Aid(self.agents.len() - 1))
    }

    /// Revoke one agent. The entire subtree beneath it dies with it, because
    /// liveness is an ancestor walk rather than a stored flag per node.
    pub fn revoke(&mut self, aid: Aid) -> Result<(), Denied> {
        match self.agents.get_mut(aid.0) {
            Some(rec) => {
                rec.revoked = true;
                Ok(())
            }
            None => Err(Denied::UnknownAgent),
        }
    }

    fn rec(&self, aid: Aid) -> Result<&AgentRec, Denied> {
        self.agents.get(aid.0).ok_or(Denied::UnknownAgent)
    }

    /// Walk to the root looking for a revoked ancestor (including self).
    ///
    /// The walk is bounded by the depth ceiling. `delegate` only ever links a
    /// fresh id to an existing one, so the parent relation is acyclic by
    /// construction and the bound is unreachable -- but a reference monitor
    /// should not depend on its own invariants for termination.
    fn revoked_ancestor(&self, aid: Aid) -> Result<Option<Aid>, Denied> {
        let mut cur = Some(aid);
        let mut hops = 0u32;
        while let Some(a) = cur {
            if hops > MAX_DEPTH + 1 {
                return Err(Denied::CorruptAncestry);
            }
            let rec = self.rec(a)?;
            if rec.revoked {
                return Ok(Some(a));
            }
            cur = rec.parent;
            hops += 1;
        }
        Ok(None)
    }

    pub fn is_live(&self, aid: Aid) -> bool {
        matches!(self.revoked_ancestor(aid), Ok(None))
    }

    pub fn depth(&self, aid: Aid) -> Result<u32, Denied> {
        Ok(self.rec(aid)?.depth)
    }

    pub fn caps(&self, aid: Aid) -> Result<&CapSet, Denied> {
        Ok(&self.rec(aid)?.caps)
    }

    /// The complete mediation point. Every effect in the system passes here.
    pub fn check(&self, aid: Aid, req: &Request) -> Result<(), Denied> {
        if let Some(at) = self.revoked_ancestor(aid)? {
            return Err(Denied::Revoked { at });
        }
        let caps = &self.rec(aid)?.caps;

        if caps.authorising(&req.on, req.verb, req.ctx).is_some() {
            return Ok(());
        }

        // Distinguish "no such grant" from "grant exists but provenance is too
        // low". The second is the interesting denial: it means an attacker got
        // the agent to *want* the right thing via the wrong channel.
        let best_floor = caps
            .iter()
            .filter(|c| c.on.covers(&req.on) && c.verbs.contains(req.verb))
            .map(|c| c.floor)
            .min();

        match best_floor {
            Some(required) => Err(Denied::ProvenanceTooLow {
                required,
                actual: req.ctx,
            }),
            None => Err(Denied::NoCapability),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_rw() -> CapSet {
        CapSet::of([Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ.union(Verbs::WRITE),
            Trust::Tool,
        )])
    }

    #[test]
    fn delegation_must_attenuate() {
        let mut t = Table::new();
        let root = t.root(repo_rw());

        // narrower: allowed
        let ok = t.delegate(
            root,
            CapSet::of([Cap::new(
                Pattern::dir("/repo/auth"),
                Verbs::READ,
                Trust::Tool,
            )]),
        );
        assert!(ok.is_ok());

        // wider path: refused
        let err = t
            .delegate(
                root,
                CapSet::of([Cap::new(Pattern::dir("/"), Verbs::READ, Trust::Tool)]),
            )
            .unwrap_err();
        assert!(matches!(err, Denied::NotAttenuated { .. }));

        // verb the parent never held: refused
        let err = t
            .delegate(
                root,
                CapSet::of([Cap::new(Pattern::dir("/repo"), Verbs::EXEC, Trust::Tool)]),
            )
            .unwrap_err();
        assert!(matches!(err, Denied::NotAttenuated { .. }));
    }

    #[test]
    fn child_cannot_relaunder_authority_upward() {
        // A child attenuated to read-only must not be able to spawn a
        // grandchild with write. Authority is monotonically decreasing along
        // every root-to-leaf path.
        let mut t = Table::new();
        let root = t.root(repo_rw());
        let child = t
            .delegate(
                root,
                CapSet::of([Cap::new(Pattern::dir("/repo"), Verbs::READ, Trust::Tool)]),
            )
            .unwrap();
        let err = t
            .delegate(
                child,
                CapSet::of([Cap::new(Pattern::dir("/repo"), Verbs::WRITE, Trust::Tool)]),
            )
            .unwrap_err();
        assert!(matches!(err, Denied::NotAttenuated { .. }));
    }

    #[test]
    fn revocation_cascades_structurally() {
        let mut t = Table::new();
        let root = t.root(repo_rw());
        let mid = t.delegate(root, repo_rw()).unwrap();
        let leaf = t.delegate(mid, repo_rw()).unwrap();

        assert!(t.is_live(leaf));
        t.revoke(mid).unwrap();

        // The leaf was never touched, yet it is dead.
        assert!(!t.is_live(leaf));
        assert!(t.is_live(root));

        let err = t
            .check(
                leaf,
                &Request::new(Pattern::file("/repo/x"), Verbs::READ, Trust::User),
            )
            .unwrap_err();
        assert_eq!(err, Denied::Revoked { at: mid });
    }

    #[test]
    fn revoked_agent_cannot_spawn() {
        let mut t = Table::new();
        let root = t.root(repo_rw());
        let mid = t.delegate(root, repo_rw()).unwrap();
        t.revoke(root).unwrap();
        assert!(matches!(
            t.delegate(mid, repo_rw()).unwrap_err(),
            Denied::Revoked { .. }
        ));
    }

    #[test]
    fn depth_ceiling_holds() {
        let mut t = Table::new();
        let mut cur = t.root(repo_rw());
        for _ in 0..MAX_DEPTH {
            cur = t.delegate(cur, repo_rw()).unwrap();
        }
        assert_eq!(t.depth(cur).unwrap(), MAX_DEPTH);
        assert!(matches!(
            t.delegate(cur, repo_rw()).unwrap_err(),
            Denied::DepthExceeded { .. }
        ));
    }

    #[test]
    fn provenance_gating_denies_the_confused_deputy() {
        // The agent holds write authority, gated at USER provenance.
        let mut t = Table::new();
        let root = t.root(CapSet::of([Cap::new(
            Pattern::dir("/repo"),
            Verbs::WRITE,
            Trust::User,
        )]));

        // Asked by the human: permitted.
        assert!(t
            .check(
                root,
                &Request::new(Pattern::file("/repo/x"), Verbs::WRITE, Trust::User)
            )
            .is_ok());

        // Same agent, same capability, same action — but the request was
        // justified by context derived from a fetched web page. Refused, with
        // no classifier involved and nothing for an attacker to persuade.
        let err = t
            .check(
                root,
                &Request::new(Pattern::file("/repo/x"), Verbs::WRITE, Trust::External),
            )
            .unwrap_err();
        assert_eq!(
            err,
            Denied::ProvenanceTooLow {
                required: Trust::User,
                actual: Trust::External
            }
        );
    }

    #[test]
    fn missing_capability_is_distinct_from_low_provenance() {
        let mut t = Table::new();
        let root = t.root(CapSet::of([Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ,
            Trust::User,
        )]));
        assert_eq!(
            t.check(
                root,
                &Request::new(Pattern::file("/etc/passwd"), Verbs::READ, Trust::System)
            )
            .unwrap_err(),
            Denied::NoCapability
        );
    }

    #[test]
    fn forged_handles_are_denied_not_panicked_on() {
        // Aid has a private field so guest code cannot mint one, but the kernel
        // must still fail closed on a stale or malformed handle rather than
        // panic. A panicking reference monitor is a denial of service.
        let t = Table::new();
        let bogus = Aid(99);
        assert_eq!(
            t.check(
                bogus,
                &Request::new(Pattern::file("/repo/x"), Verbs::READ, Trust::System)
            )
            .unwrap_err(),
            Denied::UnknownAgent
        );
        assert!(!t.is_live(bogus));
        assert_eq!(t.caps(bogus).unwrap_err(), Denied::UnknownAgent);
    }

    #[test]
    fn exhaustive_no_escalation_over_chains() {
        // Property: for every agent in a delegation chain, its authority is
        // subsumed by the root's. Checked exhaustively over a generated tree.
        let mut t = Table::new();
        let root_caps = CapSet::of([Cap::new(
            Pattern::dir("/repo"),
            Verbs::READ.union(Verbs::WRITE).union(Verbs::EXEC),
            Trust::Untrusted,
        )]);
        let root = t.root(root_caps.clone());

        let narrowings = [
            (Pattern::dir("/repo/a"), Verbs::READ, Trust::External),
            (Pattern::dir("/repo/a/b"), Verbs::READ, Trust::User),
            (Pattern::dir("/repo"), Verbs::WRITE, Trust::Tool),
        ];

        let mut frontier = vec![root];
        for (on, verbs, floor) in narrowings {
            let mut next = Vec::new();
            for a in &frontier {
                let want = CapSet::of([Cap::new(on.clone(), verbs, floor)]);
                if t.caps(*a).unwrap().covers_set(&want) {
                    if let Ok(child) = t.delegate(*a, want) {
                        // The invariant, asserted at every node.
                        assert!(root_caps.covers_set(t.caps(child).unwrap()));
                        next.push(child);
                    }
                }
            }
            frontier.extend(next);
        }
        assert!(frontier.len() > 1, "tree should have grown");
    }
}
