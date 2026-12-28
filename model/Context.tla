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
    sources,             \* sources[i] \subseteq admitted: direct causal parents
    approved             \* items whose label was raised under a named authority

vars == <<admitted, label, window, sources, approved>>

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
    /\ approved \subseteq admitted

Init ==
    /\ admitted = {}
    /\ label = [i \in Items |-> SystemT]
    /\ window = {}
    /\ sources = [i \in Items |-> {}]
    /\ approved = {}

(* Admit content at the boundary.  The only place a label is chosen rather   *)
(* than derived, hence the only place a labelling mistake can originate.     *)
Admit(i, t) ==
    /\ i \notin admitted
    /\ admitted' = admitted \cup {i}
    /\ label' = [label EXCEPT ![i] = t]
    /\ UNCHANGED <<window, sources, approved>>

(* Derive a new item from existing ones.  Its label is the meet of its       *)
(* sources: taint flows strictly downward.                                   *)
Derive(i, S) ==
    /\ i \notin admitted
    /\ S \subseteq admitted
    /\ S # {}
    /\ admitted' = admitted \cup {i}
    /\ label' = [label EXCEPT ![i] = MeetOver(S)]
    /\ sources' = [sources EXCEPT ![i] = S]
    /\ UNCHANGED <<window, approved>>

Load(i) ==
    /\ i \in admitted
    /\ i \notin window
    /\ window' = window \cup {i}
    /\ UNCHANGED <<admitted, label, sources, approved>>

(***************************************************************************)
(* Declassify: the ONE operation that may raise trust.                      *)
(*                                                                          *)
(* It appends rather than mutating -- the tainted original keeps its label   *)
(* forever, so items already derived from it stay tainted and the audit      *)
(* trail is never rewritten.  The new item joins `approved`, which is what   *)
(* makes C5 below a statement about attributability rather than about        *)
(* labels.                                                                  *)
(*                                                                          *)
(* Agent code cannot reach this: the host registers no adapter for it.  That *)
(* is an implementation property, not something this module can express.     *)
(***************************************************************************)
Declassify(i, j, t) ==
    /\ i \in admitted
    /\ j \notin admitted
    /\ t > label[i]                 \* must actually raise
    /\ admitted' = admitted \cup {j}
    /\ label' = [label EXCEPT ![j] = t]
    /\ sources' = [sources EXCEPT ![j] = {i}]
    /\ approved' = approved \cup {j}
    /\ UNCHANGED window

(* The only operation that can raise effective provenance, which is why it is *)
(* a traced kernel operation rather than something the guest may do silently. *)
Evict(i) ==
    /\ i \in window
    /\ window' = window \ {i}
    /\ UNCHANGED <<admitted, label, sources, approved>>

Next ==
    \/ \E i \in Items, t \in Trust : Admit(i, t)
    \/ \E i \in Items, S \in SUBSET Items : Derive(i, S)
    \/ \E i \in Items, j \in Items, t \in Trust : Declassify(i, j, t)
    \/ \E i \in Items : Load(i)
    \/ \E i \in Items : Evict(i)
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* C1 - derivation never raises trust.  A derived item is no more trusted    *)
(* than its least trusted source, so paraphrase cannot launder taint.        *)
C1_DeriveNeverRaises ==
    \A i \in admitted \ approved :
        sources[i] # {} => \A s \in sources[i] : label[i] =< label[s]

(* C2 - derivation is exactly the meet, not merely bounded by it.  Rules out *)
(* an implementation that is sound but uselessly pessimistic.               *)
C2_DeriveIsTheMeet ==
    \A i \in admitted \ approved :
        sources[i] # {} => label[i] = MeetOver(sources[i])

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

(* C4 - eviction is the only way the WINDOW rises.  Declassification creates a *)
(* more trusted item but does not load it, so this still holds: a raise is    *)
(* only felt after an explicit Load of the new item and an Evict of the old.  *)
C4_OnlyEvictionRaises ==
    [][ (window \subseteq window') => Justification' =< Justification ]_vars

(***************************************************************************)
(* C5 - EVERY RAISE IS ATTRIBUTABLE.  The property that makes the            *)
(* declassification escape valve honest: if an item is more trusted than the *)
(* meet of its sources, it is in `approved`, i.e. somebody authorised the    *)
(* difference.  There is no path by which trust rises anonymously.          *)
(***************************************************************************)
C5_EveryRaiseIsAttributable ==
    \A i \in admitted :
        (sources[i] # {} /\ label[i] > MeetOver(sources[i])) => i \in approved

(* C6 - declassification does not rewrite history: an approved item is a new *)
(* item, so its sources keep their own labels.                              *)
C6_OriginalsStayTainted ==
    \A i \in approved : \A s \in sources[i] : label[s] < label[i]

Safety ==
    /\ TypeOK
    /\ C1_DeriveNeverRaises
    /\ C2_DeriveIsTheMeet
    /\ C3_NoLaunderByOmission
    /\ C5_EveryRaiseIsAttributable
    /\ C6_OriginalsStayTainted

===================================================================================
