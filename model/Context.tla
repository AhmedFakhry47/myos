--------------------------------- MODULE Context ---------------------------------
(***************************************************************************)
(* Specification of causal context tracking (crates/capsec/src/context.rs). *)
(*                                                                          *)
(* Clears debt D1.  Authority.tla quantifies ctx universally, which proves   *)
(* the gate is honoured for whatever provenance it is handed.  It says       *)
(* nothing about whether that provenance is computed honestly.  That is the  *)
(* question this module answers, and it is the one an attacker actually      *)
(* attacks: adversarial segmentation, i.e. claiming a request was justified  *)
(* by a trusted subset of context while omitting the tainted item that       *)
(* really motivated it.                                                     *)
(*                                                                          *)
(* The design under specification: the guest never supplies the             *)
(* justification set.  Justification is the meet over the *whole* active     *)
(* window, so there is no subset for the guest to choose.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Items          \* finite set of context item ids

VARIABLES
    admitted,            \* items that exist
    label,               \* label[i] \in Trust
    window,              \* the active context window
    sources              \* sources[i] \subseteq admitted: direct causal parents

vars == <<admitted, label, window, sources>>

(* The provenance lattice, as in Authority.tla and trust.rs. *)
Untrusted == 0
External  == 1
ToolT     == 2
UserT     == 3
SystemT   == 4
Trust     == {Untrusted, External, ToolT, UserT, SystemT}

Rights == {"read", "write"}
Floor  == [r \in Rights |-> IF r = "read" THEN External ELSE UserT]

(* Lattice meet over a set of items.  Defined by choice rather than          *)
(* recursion: the minimum is the element no other element is below.          *)
MeetOver(S) ==
    IF S = {} THEN SystemT
    ELSE CHOOSE m \in {label[i] : i \in S} : \A i \in S : m =< label[i]

(***************************************************************************)
(* The justification of any request emitted in this state.                  *)
(*                                                                          *)
(* An empty window is vacuously SystemT: nothing untrusted has been admitted.*)
(* That is sound only because window membership is kernel-controlled, which  *)
(* is precisely what NoLaunderByOmission below pins down.                    *)
(***************************************************************************)
Justification == MeetOver(window)

-----------------------------------------------------------------------------
TypeOK ==
    /\ admitted \subseteq Items
    /\ label \in [Items -> Trust]
    /\ window \subseteq admitted
    /\ sources \in [Items -> SUBSET Items]

Init ==
    /\ admitted = {}
    /\ label = [i \in Items |-> SystemT]
    /\ window = {}
    /\ sources = [i \in Items |-> {}]

(* Admit content at the boundary.  The only place a label is chosen rather   *)
(* than derived, hence the only place a labelling mistake can originate.     *)
Admit(i, t) ==
    /\ i \notin admitted
    /\ admitted' = admitted \cup {i}
    /\ label' = [label EXCEPT ![i] = t]
    /\ UNCHANGED <<window, sources>>

(* Derive a new item from existing ones.  Its label is the meet of its       *)
(* sources: taint flows strictly downward.                                   *)
Derive(i, S) ==
    /\ i \notin admitted
    /\ S \subseteq admitted
    /\ S # {}
    /\ admitted' = admitted \cup {i}
    /\ label' = [label EXCEPT ![i] = MeetOver(S)]
    /\ sources' = [sources EXCEPT ![i] = S]
    /\ UNCHANGED window

Load(i) ==
    /\ i \in admitted
    /\ i \notin window
    /\ window' = window \cup {i}
    /\ UNCHANGED <<admitted, label, sources>>

(* The only operation that can raise effective provenance, which is why it is *)
(* a traced kernel operation rather than something the guest may do silently. *)
Evict(i) ==
    /\ i \in window
    /\ window' = window \ {i}
    /\ UNCHANGED <<admitted, label, sources>>

Next ==
    \/ \E i \in Items, t \in Trust : Admit(i, t)
    \/ \E i \in Items, S \in SUBSET Items : Derive(i, S)
    \/ \E i \in Items : Load(i)
    \/ \E i \in Items : Evict(i)
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* C1 - derivation never raises trust.  A derived item is no more trusted    *)
(* than its least trusted source, so paraphrase cannot launder taint.        *)
C1_DeriveNeverRaises ==
    \A i \in admitted :
        sources[i] # {} => \A s \in sources[i] : label[i] =< label[s]

(* C2 - derivation is exactly the meet, not merely bounded by it.  Rules out *)
(* an implementation that is sound but uselessly pessimistic.               *)
C2_DeriveIsTheMeet ==
    \A i \in admitted : sources[i] # {} => label[i] = MeetOver(sources[i])

(***************************************************************************)
(* C3 - NO LAUNDERING BY OMISSION.  The property this module exists for.    *)
(*                                                                          *)
(* If a right is exercisable in this state, then EVERY item in the window    *)
(* clears that right's floor -- not merely some convenient subset.  An agent *)
(* therefore cannot gain authority by claiming the tainted item was          *)
(* irrelevant, because its claim is never consulted.                        *)
(***************************************************************************)
C3_NoLaunderByOmission ==
    \A r \in Rights :
        Justification >= Floor[r] => \A i \in window : label[i] >= Floor[r]

(* C4 - eviction is the only way up.  Stated as an action property: any step *)
(* that does not shrink the window cannot raise the justification.           *)
C4_OnlyEvictionRaises ==
    [][ (window \subseteq window') => Justification' =< Justification ]_vars

Safety ==
    /\ TypeOK
    /\ C1_DeriveNeverRaises
    /\ C2_DeriveIsTheMeet
    /\ C3_NoLaunderByOmission

===================================================================================
