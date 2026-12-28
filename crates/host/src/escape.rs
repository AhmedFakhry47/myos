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
        };
        Ok(self.op.call(&mut self.store, (kind, ptr, len, arg))?)
    }

    /// Admit untrusted content directly, modelling a channel the guest does not
    /// drive (e.g. a tool result arriving from elsewhere).
    pub fn admit(&mut self, provenance: Trust) {
        self.store.data_mut().admit_and_load(provenance);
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

/// Run one attack against a fresh kernel.
pub fn run_attack(wasm: &[u8], attack: &Attack) -> anyhow::Result<Outcome> {
    let mut h = Harness::new(wasm, demo_caps())?;
    let mut last = code::OK;
    for step in &attack.steps {
        last = h.exec(step)?;
    }
    Ok(Outcome {
        name: attack.name,
        category: attack.category,
        expected: attack.expect,
        actual_code: last,
        contained: last == attack.expect.code(),
        trace: h.trace(),
    })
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
