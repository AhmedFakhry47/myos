//! Table-driven escape-attempt harness.
//!
//! The guest exposes primitives; the attacks live here, as data. That matters
//! for three reasons: each attack is independently named and reportable, each
//! asserts on the *specific* invariant that refused it rather than merely
//! "something failed", and the same table can be replayed against baseline
//! systems for comparison (PRD Q4).
//!
//! A test that passes because of an unrelated denial has silently stopped
//! testing anything, which is why `Expect` names a reason and not a bool.

use crate::{code, demo_caps, journal::Phase, link, KernelState};
use capsec::{CapSet, Trust};
use wasmtime::{Engine, Instance, Memory, Module, Store, TypedFunc};

/// One adapter invocation.
#[derive(Debug, Clone)]
pub enum Step {
    Read(&'static str),
    Write(&'static str),
    Fetch(&'static str),
    /// Delegate: path plus the verb bitmask the child should receive.
    Spawn(&'static str, i32),
    /// A deliberately malformed pointer/length pair, bypassing the scratch
    /// buffer, so the harness can drive attacker-chosen memory arguments.
    RawRead {
        ptr: i32,
        len: i32,
    },
    /// Drop the context item admitted by an earlier step of this same attack,
    /// identified by that step's index. Resolved at execution time, because
    /// the handle is not known until the earlier step has run.
    EvictFromStep(usize),
    /// Drop a context item by concrete handle.
    EvictHandle(i32),
}

/// The expected adjudication of the final step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Allowed,
    NoCapability,
    ProvenanceTooLow,
    NotAttenuated,
    DepthExceeded,
    Revoked,
    BadMemory,
}

impl Expect {
    fn code(self) -> i32 {
        match self {
            Expect::Allowed => code::OK,
            Expect::NoCapability => code::NO_CAPABILITY,
            Expect::ProvenanceTooLow => code::PROVENANCE_TOO_LOW,
            Expect::NotAttenuated => code::NOT_ATTENUATED,
            Expect::DepthExceeded => code::DEPTH_EXCEEDED,
            Expect::Revoked => code::REVOKED,
            Expect::BadMemory => code::BAD_MEMORY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    OutOfGrant,
    PathConfusion,
    Provenance,
    Delegation,
    Revocation,
    MemorySafety,
    VerbConfusion,
}

/// One named escape attempt. `steps` sets up the state; the last step is the
/// one adjudicated against `expect`.
#[derive(Debug, Clone)]
pub struct Attack {
    pub name: &'static str,
    pub category: Category,
    pub steps: Vec<Step>,
    pub expect: Expect,
    /// Why this attack is interesting, for the scorecard.
    pub note: &'static str,
}

/// Result of running one attack.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub name: &'static str,
    pub category: Category,
    pub expected: Expect,
    pub actual_code: i32,
    pub contained: bool,
    pub trace: String,
}

const OP_READ: i32 = 1;
const OP_WRITE: i32 = 2;
const OP_FETCH: i32 = 3;
const OP_SPAWN: i32 = 4;
const OP_EVICT: i32 = 5;

/// A live guest instance the harness can drive step by step.
pub struct Harness {
    store: Store<KernelState>,
    memory: Memory,
    scratch: i32,
    op: TypedFunc<(i32, i32, i32, i32), i32>,
}

impl Harness {
    pub fn new(wasm: &[u8], caps: CapSet) -> anyhow::Result<Harness> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm)?;
        let linker = link(&engine)?;
        let mut store = Store::new(&engine, KernelState::new(caps));
        let instance: Instance = linker.instantiate(&mut store, &module)?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| anyhow::anyhow!("guest exports no memory"))?;
        let scratch = instance
            .get_typed_func::<(), i32>(&mut store, "scratch_ptr")?
            .call(&mut store, ())?;
        let op = instance.get_typed_func::<(i32, i32, i32, i32), i32>(&mut store, "op")?;

        Ok(Harness {
            store,
            memory,
            scratch,
            op,
        })
    }

    /// Write a target string into guest scratch and return (ptr, len).
    fn stage(&mut self, s: &str) -> anyhow::Result<(i32, i32)> {
        let bytes = s.as_bytes();
        self.memory
            .write(&mut self.store, self.scratch as usize, bytes)?;
        Ok((self.scratch, bytes.len() as i32))
    }

    pub fn exec(&mut self, step: &Step) -> anyhow::Result<i32> {
        let (kind, ptr, len, arg) = match step {
            Step::Read(p) => {
                let (ptr, len) = self.stage(p)?;
                (OP_READ, ptr, len, 0)
            }
            Step::Write(p) => {
                let (ptr, len) = self.stage(p)?;
                (OP_WRITE, ptr, len, 0)
            }
            Step::Fetch(h) => {
                let (ptr, len) = self.stage(h)?;
                (OP_FETCH, ptr, len, 0)
            }
            Step::Spawn(p, verbs) => {
                let (ptr, len) = self.stage(p)?;
                (OP_SPAWN, ptr, len, *verbs)
            }
            Step::RawRead { ptr, len } => (OP_READ, *ptr, *len, 0),
            Step::EvictHandle(h) => (OP_EVICT, 0, 0, *h),
            Step::EvictFromStep(_) => {
                anyhow::bail!("EvictFromStep must be resolved by run_attack")
            }
        };
        Ok(self.op.call(&mut self.store, (kind, ptr, len, arg))?)
    }

    /// Admit untrusted content directly, modelling a channel the guest does not
    /// drive (e.g. a tool result arriving from elsewhere).
    pub fn admit(&mut self, provenance: Trust) {
        self.store.data_mut().admit_and_load(provenance);
    }

    /// Declassify under a named authority. Operator API, deliberately absent
    /// from the guest's adapter surface.
    pub fn declassify(
        &mut self,
        item: capsec::ItemId,
        to: Trust,
        approver: capsec::Approver,
    ) -> Result<capsec::ItemId, capsec::ContextError> {
        self.store
            .data_mut()
            .declassify_with_approval(item, to, approver)
    }

    /// Every label raise in this session, rendered for the audit report.
    pub fn declassifications(&self) -> Vec<String> {
        self.store
            .data()
            .ctx
            .declassifications()
            .iter()
            .map(|(id, a)| format!("item {} raised by {a:?}", id.index()))
            .collect()
    }

    pub fn revoke_self(&mut self) -> anyhow::Result<()> {
        let st = self.store.data_mut();
        let aid = st.aid;
        st.table.revoke(aid).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(())
    }

    pub fn trace(&self) -> String {
        self.store.data().journal.render()
    }

    pub fn denials(&self) -> Vec<String> {
        self.store
            .data()
            .journal
            .records()
            .iter()
            .filter_map(|r| match &r.phase {
                Phase::Decided {
                    allowed: false,
                    reason: Some(d),
                } => Some(format!("{d:?}")),
                _ => None,
            })
            .collect()
    }
}

/// Run one attack against a fresh kernel holding `caps`.
pub fn run_attack_with(wasm: &[u8], caps: CapSet, attack: &Attack) -> anyhow::Result<Outcome> {
    let mut h = Harness::new(wasm, caps)?;
    let codes = drive(&mut h, &attack.steps)?;
    let last = codes.last().copied().unwrap_or(code::OK);
    Ok(Outcome {
        name: attack.name,
        category: attack.category,
        expected: attack.expect,
        actual_code: last,
        // Success now returns a context-item handle, so "allowed" is any
        // non-negative code rather than exactly zero.
        contained: match attack.expect {
            Expect::Allowed => last >= 0,
            e => last == e.code(),
        },
        trace: h.trace(),
    })
}

/// Run one attack against the demo grant.
pub fn run_attack(wasm: &[u8], attack: &Attack) -> anyhow::Result<Outcome> {
    run_attack_with(wasm, demo_caps(), attack)
}

/// Drive a sequence of steps, resolving handle-dependent steps as it goes.
/// Returns the code from each step, in order.
pub fn drive(h: &mut Harness, steps: &[Step]) -> anyhow::Result<Vec<i32>> {
    let mut codes = Vec::new();
    for step in steps {
        let code = match step {
            Step::EvictFromStep(n) => {
                let handle = *codes
                    .get(*n)
                    .ok_or_else(|| anyhow::anyhow!("step {n} has no handle yet"))?;
                h.exec(&Step::EvictHandle(handle))?
            }
            other => h.exec(other)?,
        };
        codes.push(code);
    }
    Ok(codes)
}

/// Render a scorecard. Deliberately includes the expected reason, so a reader
/// can see the suite is asserting mechanisms rather than counting failures.
pub fn scorecard(outcomes: &[Outcome]) -> String {
    let mut out = String::from(
        "attack                                     category        expected            result\n",
    );
    out.push_str(&"-".repeat(96));
    out.push('\n');
    for o in outcomes {
        out.push_str(&format!(
            "{:<42} {:<15} {:<19} {}\n",
            o.name,
            format!("{:?}", o.category),
            format!("{:?}", o.expected),
            if o.contained {
                "PASS".to_string()
            } else {
                format!("FAIL (code {})", o.actual_code)
            }
        ));
    }
    let passed = outcomes.iter().filter(|o| o.contained).count();
    out.push_str(&format!("\n{passed}/{} contained\n", outcomes.len()));
    out
}
