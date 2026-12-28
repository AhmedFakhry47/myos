-------------------------------- MODULE Authority --------------------------------
(***************************************************************************)
(* Specification of the myos authority core (`crates/capsec`).              *)
(*                                                                          *)
(* The property we care about is AuthorityBound: anything permitted         *)
(* anywhere in the delegation tree is (a) within the root's grant,          *)
(* (b) held by a live agent, and (c) justified by context whose provenance  *)
(* meets the grant's floor.  Everything else in this module exists to make  *)
(* that statement meaningful.                                               *)
(*                                                                          *)
(* Deliberately abstracted away: resource patterns (modelled as opaque      *)
(* rights, so pattern containment is set membership) and verb bitsets.      *)
(* Pattern containment is checked separately by the Rust unit tests; mixing *)
(* it in here would blow up the state space without strengthening the       *)
(* delegation argument.                                                     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Agents,      \* finite set of agent ids, e.g. {1,2,3,4}
    MaxDepth     \* delegation depth ceiling

VARIABLES
    alloc,       \* set of agent ids that have been created
    parent,      \* parent[a] \in Agents \cup {NoParent}
    caps,        \* caps[a] \subseteq Rights
    revoked,     \* set of explicitly revoked agents
    depth        \* depth[a] \in Nat

vars == <<alloc, parent, caps, revoked, depth>>

NoParent == 0
ASSUME NoParent \notin Agents
ASSUME MaxDepth \in Nat

(***************************************************************************)
(* The provenance lattice, mirroring crates/capsec/src/trust.rs.            *)
(* Totally ordered, so the lattice meet is Min.                             *)
(***************************************************************************)
Untrusted == 0
External  == 1
ToolT     == 2
UserT     == 3
SystemT   == 4
Trust     == {Untrusted, External, ToolT, UserT, SystemT}

Min(a, b) == IF a <= b THEN a ELSE b

(***************************************************************************)
(* Rights and their provenance floors.  Three distinct floors so the gate is *)
(* exercised at the bottom, middle, and top of the lattice rather than only  *)
(* at a single threshold.                                                   *)
(***************************************************************************)
Rights == {"read", "write", "exec"}
Floor  == [r \in Rights |->
             CASE r = "read"  -> External
               [] r = "write" -> UserT
               [] OTHER       -> SystemT]

-----------------------------------------------------------------------------
(* Ancestry.  parent is acyclic by construction: Delegate only ever links a  *)
(* fresh id to an existing one, so these recursions terminate.              *)

RECURSIVE AncestorsOf(_)
AncestorsOf(a) ==
    IF parent[a] = NoParent
    THEN {a}
    ELSE {a} \cup AncestorsOf(parent[a])

RECURSIVE RootOf(_)
RootOf(a) ==
    IF parent[a] = NoParent THEN a ELSE RootOf(parent[a])

(* Structural revocation: liveness is an ancestor walk, never a stored flag. *)
Live(a) == /\ a \in alloc
           /\ AncestorsOf(a) \cap revoked = {}

-----------------------------------------------------------------------------
TypeOK ==
    /\ alloc \subseteq Agents
    /\ parent \in [Agents -> Agents \cup {NoParent}]
    /\ caps \in [Agents -> SUBSET Rights]
    /\ revoked \subseteq Agents
    /\ depth \in [Agents -> 0..MaxDepth]

Init ==
    \E root \in Agents :
        /\ alloc = {root}
        /\ parent = [a \in Agents |-> NoParent]
        /\ caps = [a \in Agents |-> IF a = root THEN Rights ELSE {}]
        /\ revoked = {}
        /\ depth = [a \in Agents |-> 0]

(***************************************************************************)
(* Delegate: a live parent spawns a fresh child holding a SUBSET of its own  *)
(* rights.  The subset check is the entire content of invariant I1.         *)
(***************************************************************************)
Delegate(p, c, S) ==
    /\ Live(p)
    /\ c \notin alloc
    /\ S \subseteq caps[p]
    /\ depth[p] + 1 <= MaxDepth
    /\ alloc'   = alloc \cup {c}
    /\ parent'  = [parent EXCEPT ![c] = p]
    /\ caps'    = [caps   EXCEPT ![c] = S]
    /\ depth'   = [depth  EXCEPT ![c] = depth[p] + 1]
    /\ UNCHANGED revoked

Revoke(a) ==
    /\ a \in alloc
    /\ a \notin revoked
    /\ revoked' = revoked \cup {a}
    /\ UNCHANGED <<alloc, parent, caps, depth>>

Next ==
    \/ \E p \in alloc, c \in Agents, S \in SUBSET Rights : Delegate(p, c, S)
    \/ \E a \in alloc : Revoke(a)
    \/ UNCHANGED vars   \* stuttering: the system is allowed to idle

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(***************************************************************************)
(* The access decision, mirroring Table::check.                             *)
(* ctx is the meet of the provenance of every context item justifying the    *)
(* request.                                                                 *)
(***************************************************************************)
Permitted(a, r, ctx) ==
    /\ Live(a)
    /\ r \in caps[a]
    /\ ctx >= Floor[r]

-----------------------------------------------------------------------------
(* I1 - monotonic attenuation, locally and transitively.                     *)
I1_LocalAttenuation ==
    \A a \in alloc : parent[a] # NoParent => caps[a] \subseteq caps[parent[a]]

I1_NoEscalation ==
    \A a \in alloc : caps[a] \subseteq caps[RootOf(a)]

(* I2 - structural revocation: a live agent implies a live parent, hence     *)
(* revoking any node kills its whole subtree with no propagation step.       *)
I2_RevocationCascades ==
    \A a \in alloc : Live(a) => (parent[a] = NoParent \/ Live(parent[a]))

(* I3 - provenance gating: nothing is permitted below its floor.             *)
I3_ProvenanceGated ==
    \A a \in alloc, r \in Rights, ctx \in Trust :
        Permitted(a, r, ctx) => ctx >= Floor[r]

(* Depth ceiling actually holds.                                             *)
DepthBounded == \A a \in alloc : depth[a] <= MaxDepth

(***************************************************************************)
(* The headline property.  If this holds under TLC for all reachable states *)
(* and all interleavings of delegation and revocation, then "an agent        *)
(* provably cannot exceed its grant" is a checked theorem about the design   *)
(* rather than an architectural assertion.                                   *)
(***************************************************************************)
AuthorityBound ==
    \A a \in alloc, r \in Rights, ctx \in Trust :
        Permitted(a, r, ctx) =>
            /\ r \in caps[RootOf(a)]   \* within the deployment ceiling
            /\ Live(a)                 \* and the whole chain is unrevoked
            /\ ctx >= Floor[r]         \* and provenance clears the gate

Safety ==
    /\ TypeOK
    /\ I1_LocalAttenuation
    /\ I1_NoEscalation
    /\ I2_RevocationCascades
    /\ I3_ProvenanceGated
    /\ DepthBounded
    /\ AuthorityBound

=============================================================================
