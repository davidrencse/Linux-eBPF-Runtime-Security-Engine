--------------------------- MODULE Quarantine ---------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Pids, Policies, NoPolicy
VARIABLES active, owner, revoked, enforce, killed, lastKillAllowed
vars == <<active, owner, revoked, enforce, killed, lastKillAllowed>>
Init == /\ active = {}
        /\ owner = [p \in Pids |-> NoPolicy]
        /\ revoked = {}
        /\ enforce = FALSE
        /\ killed = {}
        /\ lastKillAllowed = TRUE
Install(p, id) ==
    /\ id \notin active \cup revoked
    /\ active' = active \cup {id}
    /\ owner' = [owner EXCEPT ![p] = id]
    /\ UNCHANGED <<revoked, enforce, killed, lastKillAllowed>>
Fork(p, child) ==
    /\ p # child
    /\ owner' = [owner EXCEPT ![child] = owner[p]]
    /\ UNCHANGED <<active, revoked, enforce, killed, lastKillAllowed>>
Revoke(id) ==
    /\ id \in active
    /\ active' = active \ {id}
    /\ revoked' = revoked \cup {id}
    /\ UNCHANGED <<owner, enforce, killed, lastKillAllowed>>
Exit(p) ==
    /\ owner' = [owner EXCEPT ![p] = NoPolicy]
    /\ UNCHANGED <<active, revoked, enforce, killed, lastKillAllowed>>
Mode == /\ enforce' = ~enforce
        /\ UNCHANGED <<active, owner, revoked, killed, lastKillAllowed>>
Kill(p) ==
    /\ killed' = IF enforce THEN killed \cup {p} ELSE killed
    /\ lastKillAllowed' = ((killed' \ killed = {}) \/ enforce)
    /\ UNCHANGED <<active, owner, revoked, enforce>>
Next == (\E p \in Pids, id \in Policies : Install(p, id))
     \/ (\E p, child \in Pids : Fork(p, child))
     \/ (\E id \in Policies : Revoke(id))
     \/ (\E p \in Pids : Exit(p) \/ Kill(p))
     \/ Mode
TypeOK == /\ active \subseteq Policies
          /\ revoked \subseteq Policies
          /\ owner \in [Pids -> Policies \cup {NoPolicy}]
          /\ enforce \in BOOLEAN
          /\ killed \subseteq Pids
          /\ lastKillAllowed \in BOOLEAN
RevocationWins == active \cap revoked = {}
RevokedChildrenInactive == \A p \in Pids :
    owner[p] \in revoked => owner[p] \notin active
MonitorKillSafe == lastKillAllowed
Spec == Init /\ [][Next]_vars
=============================================================================
