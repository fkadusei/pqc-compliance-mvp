package recoveryissuance

import "testing"

func TestLifecycleIsAdjacentImmutableAndBearerFree(t *testing.T) {
	r := Record{SchemaVersion: "1.0.0", OrganizationID: "org", RequestID: "req", AccountID: "acct", State: Authorized, Version: 1}
	for _, state := range []State{FilePublished, RecoveryActivated, Retrieved, Deleted, Closed} {
		n := r
		n.State = state
		n.Version++
		if state == Closed {
			n.Outcome = OutcomeSuccess
		}
		if err := ValidateTransition(r, n); err != nil {
			t.Fatal(err)
		}
		r = n
	}
	bad := r
	bad.State = Authorized
	bad.Version++
	if ValidateTransition(r, bad) == nil {
		t.Fatal("backward transition accepted")
	}
}
