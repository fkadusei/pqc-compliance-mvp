package recoveryissuance

import (
	"context"
	"errors"
	"github.com/example/pqcscan/internal/webaccess"
	"strings"
	"testing"
	"time"
)

type fakeLedger struct {
	current       Record
	failActivated bool
}

func (f *fakeLedger) Create(_ context.Context, r Record, _ time.Time, _ time.Time) error {
	f.current = r
	return nil
}
func (f *fakeLedger) Transition(_ context.Context, c, n Record, _ time.Time) error {
	if f.current != c {
		return errors.New("conflict")
	}
	if f.failActivated && n.State == RecoveryActivated {
		f.failActivated = false
		return errors.New("crash")
	}
	f.current = n
	return nil
}

type fakeHandoff struct{ exists bool }

func (f *fakeHandoff) Publish(context.Context, string, webaccess.OpaqueValue) error {
	f.exists = true
	return nil
}
func (f *fakeHandoff) Delete(context.Context, string) error         { f.exists = false; return nil }
func (f *fakeHandoff) Exists(context.Context, string) (bool, error) { return f.exists, nil }

type fakeActivator struct {
	status    ActivationStatus
	cancelled bool
}

func (f *fakeActivator) Activate(context.Context, string, webaccess.CorrelationDigest, time.Time) error {
	f.status = ActivationExact
	return nil
}
func (f *fakeActivator) Status(context.Context, string, string) (ActivationStatus, error) {
	return f.status, nil
}
func (f *fakeActivator) Cancel(context.Context, string, string) error {
	f.cancelled = true
	f.status = ActivationNotActive
	return nil
}

func coordinatorRecord() Record {
	return Record{SchemaVersion: SchemaVersion, OrganizationID: "org", RequestID: "req", AccountID: "acct", State: Authorized, Version: 1}
}

func TestCoordinatorPublishesActivatesAndRecoversActivationCommitCrash(t *testing.T) {
	ledger, handoff, activator := &fakeLedger{}, &fakeHandoff{}, &fakeActivator{}
	c, _ := NewCoordinator(ledger, handoff, activator)
	now := time.Now().UTC()
	ledger.failActivated = true
	if err := c.Start(context.Background(), coordinatorRecord(), now.Add(time.Hour), now); err == nil {
		t.Fatal("injected commit failure missing")
	}
	if ledger.current.State != FilePublished || !handoff.exists || activator.status != ActivationExact || ledger.current.CapabilityDigest == "" {
		t.Fatal("crash state lost")
	}
	if err := c.Reconcile(context.Background(), OpenRecord{Record: ledger.current}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if ledger.current.State != RecoveryActivated {
		t.Fatal("exact provider activation was not reconciled")
	}
}

func TestCoordinatorExpiryCancelsDeletesAndCloses(t *testing.T) {
	ledger, handoff, activator := &fakeLedger{}, &fakeHandoff{}, &fakeActivator{}
	c, _ := NewCoordinator(ledger, handoff, activator)
	now := time.Now().UTC()
	if err := c.Start(context.Background(), coordinatorRecord(), now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := c.Reconcile(context.Background(), OpenRecord{Record: ledger.current, Expired: true}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ledger.current.State != Closed || ledger.current.Outcome != OutcomeExpired || handoff.exists || !activator.cancelled {
		t.Fatal("expired activation was not safely closed")
	}
}

type fakeOpenSource struct{ records []OpenRecord }

func (f fakeOpenSource) ListOpenRecoveryIssuances(context.Context, string, time.Time, int) ([]OpenRecord, error) {
	return f.records, nil
}
func TestReconcilerPollsAndClosesOrphanedAuthorization(t *testing.T) {
	ledger := &fakeLedger{current: Record{SchemaVersion: SchemaVersion, OrganizationID: "org", RequestID: "orphan", AccountID: "acct", CapabilityDigest: strings.Repeat("d", 96), State: Authorized, Version: 1}}
	handoff := &fakeHandoff{}
	activator := &fakeActivator{status: ActivationNotActive}
	c, _ := NewCoordinator(ledger, handoff, activator)
	r := Reconciler{Coordinator: c, Source: fakeOpenSource{records: []OpenRecord{{Record: ledger.current}}}, OrganizationID: "org", Limit: 10}
	if err := r.RunOnce(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if ledger.current.State != Closed || ledger.current.Outcome != OutcomeFailed {
		t.Fatal("orphan was not closed")
	}
}
