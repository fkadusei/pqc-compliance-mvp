package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type staticAuthenticator struct {
	identity SourceIdentity
	err      error
	calls    atomic.Int64
}

func (authenticator *staticAuthenticator) Authenticate(_ context.Context, _ Delivery) (SourceIdentity, error) {
	authenticator.calls.Add(1)
	return authenticator.identity, authenticator.err
}

func TestDocumentedDiscoverySchemasMatchEmbeddedContracts(t *testing.T) {
	for path, embedded := range map[string][]byte{
		"../../docs/schema/repository-observation-event.schema.json": RepositoryEventSchema(),
		"../../docs/schema/asset-observation.schema.json":            ObservationSchema(),
		"../../docs/schema/webhook-secret-governance.schema.json":    WebhookSecretGovernanceSchema(),
	} {
		documented, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(documented, embedded) {
			t.Fatalf("documented schema %s drifted from embedded contract", path)
		}
	}
}

func TestSimulatedRepositoryWebhookLifecycleAndReplay(t *testing.T) {
	processor, err := NewProcessor(ProcessorConfig{MaxDeliveries: 20})
	if err != nil {
		t.Fatal(err)
	}
	authenticator := &staticAuthenticator{identity: SourceIdentity{OrganizationID: "org-001", IntegrationID: "github-001"}}
	intake, err := NewIntake(IntakeConfig{Authenticator: authenticator, Processor: processor, MaxFutureSkew: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	observed := testTime()
	received := observed.Add(10 * time.Second)
	firstDelivery := testDelivery(t, "delivery-001", testEvent(observed, "event-001", strings.Repeat("a", 40)))
	first, err := intake.Accept(t.Context(), firstDelivery, received)
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.Lifecycle != LifecycleNew || first.Replay {
		t.Fatalf("first observation was not NEW: %+v", first)
	}
	if first.Record.Observation.OrganizationID != "org-001" || first.Record.Observation.Source.IntegrationID != "github-001" || first.Record.Observation.Source.DeliveryID != "delivery-001" {
		t.Fatalf("authenticated identity was not stamped: %+v", first.Record.Observation)
	}
	if !strings.HasPrefix(first.Record.ObservationDigest, "sha3-384:") || !strings.HasPrefix(first.Record.StateDigest, "sha3-384:") {
		t.Fatalf("closed default digest was not used: %+v", first.Record)
	}

	replay, err := intake.Accept(t.Context(), firstDelivery, received.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !replay.Replay || replay.Record != first.Record {
		t.Fatalf("exact replay was not idempotent: %+v", replay)
	}

	unchanged, err := intake.Accept(t.Context(), testDelivery(t, "delivery-002", testEvent(observed.Add(time.Minute), "event-002", strings.Repeat("a", 40))), received.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Record.Lifecycle != LifecycleUnchanged || unchanged.Replay {
		t.Fatalf("same immutable state was not UNCHANGED: %+v", unchanged)
	}

	changed, err := intake.Accept(t.Context(), testDelivery(t, "delivery-003", testEvent(observed.Add(2*time.Minute), "event-003", strings.Repeat("b", 40))), received.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if changed.Record.Lifecycle != LifecycleChanged || changed.Record.StateDigest == unchanged.Record.StateDigest {
		t.Fatalf("new immutable commit was not CHANGED: %+v", changed)
	}
	if authenticator.calls.Load() != 4 {
		t.Fatalf("unexpected authentication count: %d", authenticator.calls.Load())
	}
}

func TestReplayConflictOutOfOrderAndEqualTimeConflictFailClosed(t *testing.T) {
	processor, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 20})
	intake := testIntake(t, processor, "org-001")
	observed := testTime()
	received := observed.Add(time.Minute)
	accepted, err := intake.Accept(t.Context(), testDelivery(t, "delivery-001", testEvent(observed, "event-001", strings.Repeat("a", 40))), received)
	if err != nil || accepted.Record.Lifecycle != LifecycleNew {
		t.Fatalf("seed observation: %+v, %v", accepted, err)
	}

	_, err = intake.Accept(t.Context(), testDelivery(t, "delivery-001", testEvent(observed.Add(time.Minute), "event-002", strings.Repeat("b", 40))), received.Add(2*time.Minute))
	if !errors.Is(err, ErrReplayConflict) {
		t.Fatalf("changed delivery replay was accepted: %v", err)
	}
	_, err = intake.Accept(t.Context(), testDelivery(t, "delivery-002", testEvent(observed.Add(-time.Second), "event-002", strings.Repeat("b", 40))), received.Add(2*time.Minute))
	if !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("out-of-order observation was accepted: %v", err)
	}
	_, err = intake.Accept(t.Context(), testDelivery(t, "delivery-003", testEvent(observed, "event-003", strings.Repeat("b", 40))), received.Add(2*time.Minute))
	if !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("equal-time conflicting state was accepted: %v", err)
	}
}

func TestDeliveryAuthenticationStampsTenantAndIsolatesReplayKeys(t *testing.T) {
	processor, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 20})
	event := testEvent(testTime(), "event-001", strings.Repeat("a", 40))
	delivery := testDelivery(t, "delivery-001", event)
	first, err := testIntake(t, processor, "org-001").Accept(t.Context(), delivery, testTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	second, err := testIntake(t, processor, "org-002").Accept(t.Context(), delivery, testTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.Lifecycle != LifecycleNew || second.Record.Lifecycle != LifecycleNew || second.Replay {
		t.Fatalf("tenant replay identities collided: first=%+v second=%+v", first, second)
	}

	badAuth := &staticAuthenticator{err: errors.New("signature included a secret canary")}
	intake, _ := NewIntake(IntakeConfig{Authenticator: badAuth, Processor: processor, MaxFutureSkew: time.Minute})
	_, err = intake.Accept(t.Context(), Delivery{ID: "delivery-bad", Signature: "bad", Body: []byte(`{"not":"valid"}`)}, testTime())
	if err == nil || err.Error() != "discovery intake: delivery authentication failed" || strings.Contains(err.Error(), "canary") {
		t.Fatalf("authentication failure leaked provider details: %v", err)
	}
}

func TestProviderBodyCannotClaimTenantSourceOrCarryOpaquePayload(t *testing.T) {
	valid, err := json.Marshal(testEvent(testTime(), "event-001", strings.Repeat("a", 40)))
	if err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{
		"organization": `"organization_id":"spoofed"`,
		"integration":  `"integration_id":"spoofed"`,
		"credential":   `"credential":"PQC-SECRET-CANARY"`,
		"payload":      `"payload":{"private_key":"PQC-SECRET-CANARY"}`,
	} {
		t.Run(name, func(t *testing.T) {
			candidate := append([]byte(nil), valid[:len(valid)-1]...)
			candidate = append(candidate, ',')
			candidate = append(candidate, field...)
			candidate = append(candidate, '}')
			if _, err := ParseRepositoryEvent(candidate); err == nil {
				t.Fatal("provider-controlled field was accepted")
			}
		})
	}
}

func TestRepositoryIdentityTimeAndCapacityBounds(t *testing.T) {
	event := testEvent(testTime(), "event-001", strings.Repeat("a", 40))
	for name, mutate := range map[string]func(*RepositoryEvent){
		"clone URL":        func(value *RepositoryEvent) { value.RepositoryID = "https://example.com/acme/repo" },
		"ambiguous path":   func(value *RepositoryEvent) { value.RepositoryID = "acme/../repo" },
		"branch shorthand": func(value *RepositoryEvent) { value.Ref = "main" },
		"mutable revision": func(value *RepositoryEvent) { value.CommitSHA = "main" },
		"uppercase digest": func(value *RepositoryEvent) { value.CommitSHA = strings.Repeat("A", 40) },
		"non UTC":          func(value *RepositoryEvent) { value.ObservedAt = value.ObservedAt.In(time.FixedZone("offset", 3600)) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := event
			mutate(&candidate)
			if err := ValidateRepositoryEvent(candidate); err == nil {
				t.Fatal("invalid event was accepted")
			}
		})
	}

	processor, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 1})
	intake := testIntake(t, processor, "org-001")
	if _, err := intake.Accept(t.Context(), testDelivery(t, "delivery-001", event), testTime().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, err := intake.Accept(t.Context(), testDelivery(t, "delivery-002", testEvent(testTime().Add(time.Second), "event-002", strings.Repeat("a", 40))), testTime().Add(time.Minute))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("bounded ledger capacity was not enforced: %v", err)
	}

	processor, _ = NewProcessor(ProcessorConfig{MaxDeliveries: 2})
	intake = testIntake(t, processor, "org-001")
	_, err = intake.Accept(t.Context(), testDelivery(t, "delivery-future", testEvent(testTime().Add(2*time.Minute), "event-future", strings.Repeat("a", 40))), testTime())
	if err == nil || !strings.Contains(err.Error(), "future skew") {
		t.Fatalf("future observation was accepted: %v", err)
	}
}

func TestObservationDigestsAreDeterministic(t *testing.T) {
	processorA, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 2})
	processorB, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 2})
	delivery := testDelivery(t, "delivery-001", testEvent(testTime(), "event-001", strings.Repeat("a", 40)))
	first, err := testIntake(t, processorA, "org-001").Accept(t.Context(), delivery, testTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	second, err := testIntake(t, processorB, "org-001").Accept(t.Context(), delivery, testTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.ObservationDigest != second.Record.ObservationDigest || first.Record.StateDigest != second.Record.StateDigest {
		t.Fatalf("deterministic digests differ: first=%+v second=%+v", first, second)
	}
}

func TestPureReconcileRejectsCrossAssetHistory(t *testing.T) {
	observation := Observation{SchemaVersion: ObservationSchemaVersion, ObservationID: "event-001",
		OrganizationID: "org-001", AssetID: "payments-api",
		Source:     ObservationSource{Kind: "repository-webhook", IntegrationID: "github-001", DeliveryID: "delivery-001"},
		Target:     RepositoryTarget{Kind: "repository", RepositoryID: "github:acme/payments", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)},
		ObservedAt: testTime()}
	first, err := Reconcile(nil, observation, testTime().Add(time.Minute))
	if err != nil || first.Lifecycle != LifecycleNew {
		t.Fatalf("first reconcile=%+v error=%v", first, err)
	}
	changedAsset := observation
	changedAsset.ObservationID = "event-002"
	changedAsset.Source.DeliveryID = "delivery-002"
	changedAsset.AssetID = "identity-api"
	changedAsset.ObservedAt = changedAsset.ObservedAt.Add(time.Minute)
	if _, err := Reconcile(&first, changedAsset, testTime().Add(2*time.Minute)); err == nil || !strings.Contains(err.Error(), "different tenant asset") {
		t.Fatalf("cross-asset history was accepted: %v", err)
	}
}

func TestConcurrentExactDeliveryProducesOneNewDecision(t *testing.T) {
	processor, _ := NewProcessor(ProcessorConfig{MaxDeliveries: 20})
	intake := testIntake(t, processor, "org-001")
	delivery := testDelivery(t, "delivery-concurrent", testEvent(testTime(), "event-concurrent", strings.Repeat("a", 40)))
	const callers = 32
	results := make(chan Acceptance, callers)
	errorsFound := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := intake.Accept(t.Context(), delivery, testTime().Add(time.Minute))
			if err != nil {
				errorsFound <- err
				return
			}
			results <- result
		}()
	}
	group.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	newCount := 0
	replayCount := 0
	for result := range results {
		if result.Replay {
			replayCount++
		} else if result.Record.Lifecycle == LifecycleNew {
			newCount++
		}
	}
	if newCount != 1 || replayCount != callers-1 {
		t.Fatalf("concurrent replay was not atomic: new=%d replay=%d", newCount, replayCount)
	}
}

func FuzzParseRepositoryObservationEvent(f *testing.F) {
	seed, _ := json.Marshal(testEvent(testTime(), "event-001", strings.Repeat("a", 40)))
	f.Add(seed)
	f.Add([]byte(`{"organization_id":"spoofed"}`))
	f.Add([]byte(`{"payload":{"private_key":"-----BEGIN PRIVATE KEY-----"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		event, err := ParseRepositoryEvent(data)
		if err != nil {
			return
		}
		if err := ValidateRepositoryEvent(event); err != nil {
			t.Fatalf("parsed event failed semantic validation: %v", err)
		}
	})
}

func testIntake(t testing.TB, processor *Processor, organizationID string) *Intake {
	t.Helper()
	intake, err := NewIntake(IntakeConfig{Authenticator: &staticAuthenticator{identity: SourceIdentity{OrganizationID: organizationID, IntegrationID: "github-001"}}, Processor: processor, MaxFutureSkew: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return intake
}

func testDelivery(t testing.TB, id string, event RepositoryEvent) Delivery {
	t.Helper()
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return Delivery{ID: id, Signature: "simulated-valid-signature", Body: body}
}

func testEvent(observedAt time.Time, eventID, commit string) RepositoryEvent {
	return RepositoryEvent{SchemaVersion: EventSchemaVersion, EventID: eventID, AssetID: "payments-api",
		RepositoryID: "github:acme/payments", Ref: "refs/heads/main", CommitSHA: commit, ObservedAt: observedAt}
}

func testTime() time.Time { return time.Date(2026, time.August, 15, 20, 0, 0, 0, time.UTC) }
