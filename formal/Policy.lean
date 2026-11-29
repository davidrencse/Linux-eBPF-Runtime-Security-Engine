import Std

namespace EDR

structure State where
  active : Nat → Bool
  owner : Nat → Option Nat
  monitor : Bool

def restricted (s : State) (pid : Nat) : Bool :=
  match s.owner pid with
  | none => false
  | some id => s.active id

def revoke (s : State) (id : Nat) : State :=
  { s with active := fun k => if k = id then false else s.active k }

def fork (s : State) (parent child : Nat) : State :=
  { s with owner := fun p => if p = child then s.owner parent else s.owner p }

theorem revoked_family_inactive (s : State) (pid id : Nat)
    (h : s.owner pid = some id) : restricted (revoke s id) pid = false := by
  simp [restricted, revoke, h]

theorem revoke_preserves_other_policy (s : State) (pid id other : Nat)
    (h : s.owner pid = some other) (hne : other ≠ id) :
    restricted (revoke s id) pid = restricted s pid := by
  simp [restricted, revoke, h, hne]

theorem fork_after_revoke_cannot_escape (s : State) (parent child id : Nat)
    (h : s.owner parent = some id) :
    restricted (fork (revoke s id) parent child) child = false := by
  simp [restricted, fork, revoke, h]

theorem revoke_after_fork_cannot_escape (s : State) (parent child id : Nat)
    (h : s.owner parent = some id) :
    restricted (revoke (fork s parent child) id) child = false := by
  simp [restricted, fork, revoke, h]

def killRecorded (monitor syscallSucceeded : Bool) : Bool :=
  !monitor && syscallSucceeded

theorem monitor_never_records_kill (ok : Bool) : killRecorded true ok = false := by
  simp [killRecorded]

theorem failed_kill_is_retryable (monitor : Bool) : killRecorded monitor false = false := by
  simp [killRecorded]

def flush (pending : List Nat) (success : Bool) : List Nat :=
  if success then [] else pending

theorem failed_flush_preserves_evidence (pending : List Nat) :
    flush pending false = pending := by rfl

#print axioms revoked_family_inactive
#print axioms revoke_preserves_other_policy
#print axioms fork_after_revoke_cannot_escape
#print axioms revoke_after_fork_cannot_escape
#print axioms monitor_never_records_kill
#print axioms failed_kill_is_retryable
#print axioms failed_flush_preserves_evidence

end EDR
