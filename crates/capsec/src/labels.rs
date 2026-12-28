//! Source labelling: what provenance does content from *this* resource carry?
//!
//! # Why a grant is not enough
//!
//! Treating everything inside a grant as uniformly trustworthy is wrong the
//! moment the grant contains content the user did not write. `/repo` holds the
//! user's own code — and also vendored dependencies, `node_modules`, a `README`
//! from a stranger's pull request, and fixture files. Labelling all of it
//! `Tool` is a lie, and labelling all of it `External` destroys the ability to
//! edit your own code.
//!
//! So provenance is a property of the *path*, not of the grant.
//!
//! # Composition rule: meet of all matching rules
//!
//! Every rule whose pattern covers the target contributes, and the result is
//! their meet. Three consequences, all deliberate:
//!
//! - A sub-rule can only make a sub-tree **less** trusted than its parent rule.
//!   `/repo/ -> Tool` plus `/repo/vendor/ -> External` yields `External` for
//!   anything under vendor, and `Tool` elsewhere.
//! - A sub-rule **cannot** raise trust. Carving a more-trusted island out of a
//!   less-trusted tree is exactly the laundering that `declassify` exists to
//!   make explicit and attributable, so it must not be available implicitly
//!   here.
//! - Order does not matter, and overlapping rules cannot contradict each other.
//!
//! # Default
//!
//! An unlabelled resource is `Untrusted`. Deny-by-default applied to
//! provenance: content from somewhere nobody thought about is the content most
//! likely to be hostile.

use crate::cap::Pattern;
use crate::trust::Trust;

/// A provenance policy over resources.
#[derive(Debug, Clone, Default)]
pub struct SourceLabels {
    rules: Vec<(Pattern, Trust)>,
}

impl SourceLabels {
    pub fn empty() -> SourceLabels {
        SourceLabels { rules: Vec::new() }
    }

    pub fn of<I: IntoIterator<Item = (Pattern, Trust)>>(rules: I) -> SourceLabels {
        SourceLabels {
            rules: rules.into_iter().collect(),
        }
    }

    pub fn rules(&self) -> &[(Pattern, Trust)] {
        &self.rules
    }

    /// The provenance of content read from `on`.
    ///
    /// Unlabelled resources are `Untrusted`, never silently trusted.
    pub fn label_for(&self, on: &Pattern) -> Trust {
        let mut matched = false;
        let mut out = Trust::System;
        for (pattern, trust) in &self.rules {
            if pattern.covers(on) {
                matched = true;
                out = out.meet(*trust);
            }
        }
        if matched {
            out
        } else {
            Trust::Untrusted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels() -> SourceLabels {
        SourceLabels::of([
            (Pattern::dir("/repo"), Trust::Tool),
            (Pattern::dir("/repo/vendor"), Trust::External),
            (Pattern::dir("/repo/.git"), Trust::External),
            (Pattern::file("/repo/NOTES.md"), Trust::User),
        ])
    }

    #[test]
    fn own_code_is_tool_provenance() {
        assert_eq!(
            labels().label_for(&Pattern::file("/repo/auth.rs")),
            Trust::Tool
        );
    }

    #[test]
    fn vendored_content_is_external() {
        // The case that makes a uniform /repo label a lie: this is somebody
        // else's text sitting inside your grant.
        let l = labels();
        assert_eq!(
            l.label_for(&Pattern::file("/repo/vendor/left-pad/index.js")),
            Trust::External
        );
        assert_eq!(
            l.label_for(&Pattern::file("/repo/.git/config")),
            Trust::External
        );
    }

    #[test]
    fn unlabelled_resources_are_untrusted_not_trusted() {
        // Deny-by-default for provenance: nobody wrote a rule, so assume the
        // worst rather than inheriting a neighbour's label.
        assert_eq!(
            labels().label_for(&Pattern::file("/etc/passwd")),
            Trust::Untrusted
        );
        assert_eq!(
            SourceLabels::empty().label_for(&Pattern::file("/repo/auth.rs")),
            Trust::Untrusted
        );
    }

    #[test]
    fn a_sub_rule_cannot_raise_trust() {
        // /repo/NOTES.md is labelled User, but it still sits under /repo ->
        // Tool, so the meet keeps it at Tool. Raising trust is declassification
        // and must stay explicit and attributable.
        assert_eq!(
            labels().label_for(&Pattern::file("/repo/NOTES.md")),
            Trust::Tool
        );
    }

    #[test]
    fn nesting_takes_the_worst_applicable_label() {
        let l = SourceLabels::of([
            (Pattern::dir("/repo"), Trust::Tool),
            (Pattern::dir("/repo/vendor"), Trust::External),
            (Pattern::dir("/repo/vendor/evil"), Trust::Untrusted),
        ]);
        assert_eq!(
            l.label_for(&Pattern::file("/repo/vendor/evil/x.js")),
            Trust::Untrusted
        );
        assert_eq!(
            l.label_for(&Pattern::file("/repo/vendor/ok/x.js")),
            Trust::External
        );
    }

    #[test]
    fn rule_order_does_not_matter() {
        let forward = SourceLabels::of([
            (Pattern::dir("/repo"), Trust::Tool),
            (Pattern::dir("/repo/vendor"), Trust::External),
        ]);
        let reversed = SourceLabels::of([
            (Pattern::dir("/repo/vendor"), Trust::External),
            (Pattern::dir("/repo"), Trust::Tool),
        ]);
        let target = Pattern::file("/repo/vendor/x.js");
        assert_eq!(forward.label_for(&target), reversed.label_for(&target));
    }
}
