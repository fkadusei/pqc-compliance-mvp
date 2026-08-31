package recoveryissuance

import (
	"strings"
	"testing"
)

func TestLifecycleIsAdjacentImmutableAndBearerFree(t *testing.T) {
	r := Record{SchemaVersion: "1.0.0", OrganizationID: "org", RequestID: "req", AccountID: "acct", CapabilityDigest: strings.Repeat("a", 96), State: Authorized, Version: 1}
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

func TestFailureAndExpiryRequireCleanupBeforeClosure(t *testing.T) {
	for _, start := range []State{Authorized, FilePublished, RecoveryActivated} {
		current := Record{SchemaVersion: SchemaVersion, OrganizationID: "org", RequestID: "req", AccountID: "acct", CapabilityDigest: strings.Repeat("a", 96), State: start, Version: 1}
		cleanup := current
		cleanup.State = CleanupRequired
		cleanup.Version++
		cleanup.Outcome = OutcomeExpired
		deleted := cleanup
		deleted.State = Deleted
		deleted.Version++
		closed := deleted
		closed.State = Closed
		closed.Version++
		closed.Outcome = OutcomeExpired
		if ValidateTransition(current, cleanup) != nil || ValidateTransition(cleanup, deleted) != nil || ValidateTransition(deleted, closed) != nil {
			t.Fatal("cleanup path rejected")
		}
		skip := current
		skip.State = Closed
		skip.Version++
		skip.Outcome = OutcomeFailed
		if ValidateTransition(current, skip) == nil {
			t.Fatal("cleanup skip accepted")
		}
	}
}
