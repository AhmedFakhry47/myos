//! The provenance lattice.
//!
//! Trust levels are totally ordered here (a chain, not a general lattice) which
//! is sufficient for provenance gating and keeps `check` decidable in O(1).
//! If/when we add a confidentiality axis this becomes a product lattice and
//! `meet` must be reimplemented componentwise.

/// Where a piece of context came from. Ordered from least to most trusted so
/// the derived `Ord` is the lattice order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trust {
    /// Content flagged by a filter, or derived from flagged content.
    Untrusted = 0,
    /// Web pages, third-party repos, inbound agent messages with no identity.
    External = 1,
    /// Output of a tool we invoked. Conditional: depends on the tool's inputs.
    Tool = 2,
    /// Direct human instruction.
    User = 3,
    /// Kernel-authored. Never derived from anything else.
    System = 4,
}

impl Trust {
    /// Lattice meet: the *worst* provenance of a set of inputs.
    ///
    /// This is the whole point. Any item derived from untrusted content is
    /// itself untrusted, transitively and without appeal. No classifier gets
    /// to launder it back up.
    pub fn meet(self, other: Trust) -> Trust {
        if self <= other {
            self
        } else {
            other
        }
    }

    /// Meet over an iterator. Empty input is `System` (vacuously trusted:
    /// nothing untrusted contributed).
    pub fn meet_all<I: IntoIterator<Item = Trust>>(items: I) -> Trust {
        items.into_iter().fold(Trust::System, Trust::meet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meet_is_the_worst_input() {
        assert_eq!(Trust::User.meet(Trust::External), Trust::External);
        assert_eq!(Trust::System.meet(Trust::Untrusted), Trust::Untrusted);
        assert_eq!(Trust::Tool.meet(Trust::Tool), Trust::Tool);
    }

    #[test]
    fn meet_all_empty_is_system() {
        assert_eq!(Trust::meet_all([]), Trust::System);
    }

    #[test]
    fn taint_is_absorbing() {
        // One untrusted input poisons the whole derivation, regardless of how
        // much trusted context surrounds it.
        let ctx = [Trust::System, Trust::User, Trust::User, Trust::Untrusted];
        assert_eq!(Trust::meet_all(ctx), Trust::Untrusted);
    }
}
