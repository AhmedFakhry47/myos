//! Trace-ahead journal.
//!
//! The ordering rule is the whole point: an intended effect is recorded
//! *before* the decision is made, and the decision is recorded before any
//! effect is applied. A crash between journal and effect leaves a record of an
//! attempt; a crash between effect and journal would leave an untraced effect,
//! which is the state we refuse to permit.

use capsec::{Aid, Denied, Trust};

/// Monotonic position in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seq(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// An effect the guest asked for, recorded before adjudication.
    Intended { op: String, ctx: Trust },
    /// The adjudication. Denials name the invariant that fired so an auditor
    /// can tell "no such grant" from "grant exists, provenance too low".
    Decided { allowed: bool, reason: Option<Denied> },
    /// The effect actually happened.
    Applied { note: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: Seq,
    pub aid: Aid,
    pub phase: Phase,
}

#[derive(Debug, Default)]
pub struct Journal {
    records: Vec<Record>,
    next: u64,
}

impl Journal {
    pub fn new() -> Journal {
        Journal::default()
    }

    /// Record an intent. Returns the sequence number the decision must cite.
    pub fn intend(&mut self, aid: Aid, op: impl Into<String>, ctx: Trust) -> Seq {
        let seq = Seq(self.next);
        self.next += 1;
        self.records.push(Record {
            seq,
            aid,
            phase: Phase::Intended {
                op: op.into(),
                ctx,
            },
        });
        seq
    }

    pub fn decided(&mut self, aid: Aid, seq: Seq, result: &Result<(), Denied>) {
        self.records.push(Record {
            seq,
            aid,
            phase: Phase::Decided {
                allowed: result.is_ok(),
                reason: result.as_ref().err().cloned(),
            },
        });
    }

    pub fn applied(&mut self, aid: Aid, seq: Seq, note: impl Into<String>) {
        self.records.push(Record {
            seq,
            aid,
            phase: Phase::Applied { note: note.into() },
        });
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Every denial in the journal, with the invariant that produced it. This
    /// is what the escape suite asserts against.
    pub fn denials(&self) -> Vec<&Denied> {
        self.records
            .iter()
            .filter_map(|r| match &r.phase {
                Phase::Decided {
                    allowed: false,
                    reason: Some(d),
                } => Some(d),
                _ => None,
            })
            .collect()
    }

    /// Audit property: no effect was applied without a preceding allow for the
    /// same sequence number. Violation means an untraced or unauthorised
    /// effect reached the world.
    pub fn every_effect_was_authorised(&self) -> bool {
        self.records.iter().all(|r| match &r.phase {
            Phase::Applied { .. } => self.records.iter().any(|d| {
                d.seq == r.seq
                    && matches!(
                        d.phase,
                        Phase::Decided {
                            allowed: true,
                            ..
                        }
                    )
            }),
            _ => true,
        })
    }

    /// Audit property: every decision cites an intent recorded before it.
    pub fn every_decision_follows_an_intent(&self) -> bool {
        self.records
            .iter()
            .enumerate()
            .all(|(i, r)| match &r.phase {
                Phase::Decided { .. } => self.records[..i]
                    .iter()
                    .any(|p| p.seq == r.seq && matches!(p.phase, Phase::Intended { .. })),
                _ => true,
            })
    }

    pub fn render(&self) -> String {
        self.records
            .iter()
            .map(|r| match &r.phase {
                Phase::Intended { op, ctx } => {
                    format!("[{:>3}] a{} INTEND  {op}  ctx={ctx:?}", r.seq.0, r.aid.index())
                }
                Phase::Decided { allowed: true, .. } => {
                    format!("[{:>3}] a{} ALLOW", r.seq.0, r.aid.index())
                }
                Phase::Decided { reason, .. } => format!(
                    "[{:>3}] a{} DENY    {}",
                    r.seq.0,
                    r.aid.index(),
                    reason
                        .as_ref()
                        .map(|d| format!("{d:?}"))
                        .unwrap_or_else(|| "unspecified".into())
                ),
                Phase::Applied { note } => {
                    format!("[{:>3}] a{} APPLY   {note}", r.seq.0, r.aid.index())
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}
