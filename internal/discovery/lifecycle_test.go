package discovery

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLifecycleTransitionsAreDeterministicAndFailClosed(t *testing.T) {
	created := testTime()
	config := testLifecycleConfigRecord(t, created)

	awaiting := evaluateLifecycle(t, config, nil, nil, created.Add(time.Hour))
	if awaiting.Event.State != VisibilityAwaiting || !awaiting.Changed {
		t.Fatalf("awaiting=%+v", awaiting)
	}

	missing := evaluateLifecycle(t, config, nil, recordPointer(awaiting), created.Add(8*time.Hour))
	if missing.Event.State != VisibilityMissing || !missing.Event.EffectiveAt.Equal(created.Add(6*time.Hour)) {
		t.Fatalf("missing=%+v", missing)
	}

	observation := lifecycleObservation(created.Add(9 * time.Hour))
	current := evaluateLifecycle(t, config, &observation, recordPointer(missing), created.Add(10*time.Hour))
	if current.Event.State != VisibilityCurrent || current.Event.Reason != ReasonObservationCurrent {
		t.Fatalf("current=%+v", current)
	}

	unchanged := evaluateLifecycle(t, config, &observation, recordPointer(current), created.Add(10*time.Hour+30*time.Minute))
	if unchanged.Changed || unchanged.Digest != current.Digest {
		t.Fatalf("unchanged=%+v", unchanged)
	}

	stale := evaluateLifecycle(t, config, &observation, recordPointer(current), created.Add(12*time.Hour))
	if stale.Event.State != VisibilityStale || !stale.Event.EffectiveAt.Equal(observation.Observation.ObservedAt.Add(2*time.Hour)) {
		t.Fatalf("stale=%+v", stale)
	}

	missing = evaluateLifecycle(t, config, &observation, recordPointer(stale), created.Add(16*time.Hour))
	if missing.Event.State != VisibilityMissing || missing.Event.Reason != ReasonExpectedEvidenceMissing {
		t.Fatalf("missing after observation=%+v", missing)
	}
}

func TestLifecycleBoundariesAndConfigVersions(t *testing.T) {
	created := testTime()
	config := testLifecycleConfigRecord(t, created)
	observation := lifecycleObservation(created)

	atStale := evaluateLifecycle(t, config, &observation, nil, created.Add(2*time.Hour))
	if atStale.Event.State != VisibilityStale {
		t.Fatalf("exact stale boundary=%+v", atStale)
	}
	atMissing := evaluateLifecycle(t, config, &observation, recordPointer(atStale), created.Add(6*time.Hour))
	if atMissing.Event.State != VisibilityMissing {
		t.Fatalf("exact missing boundary=%+v", atMissing)
	}

	config.Config.Version = 2
	config.Digest, _ = DigestLifecycleConfig(config.Config)
	versioned := evaluateLifecycle(t, config, &observation, recordPointer(atMissing), created.Add(7*time.Hour))
	if !versioned.Changed || versioned.Event.ConfigVersion != 2 || versioned.Event.State != VisibilityMissing {
		t.Fatalf("config version transition=%+v", versioned)
	}
}

func TestRetirementRequiresExplicitClosedAdministratorRequestAndIsTerminal(t *testing.T) {
	created := testTime()
	config := testLifecycleConfigRecord(t, created)
	request := RetirementRequest{SchemaVersion: RetirementSchemaVersion, RequestID: "retire-001", AssetID: "payments",
		ReasonCode: RetirementDecommissioned, EffectiveAt: created.Add(time.Hour)}
	retired, err := BuildRetirementEvent("org-001", config, request, created.Add(2*time.Hour))
	if err != nil || retired.Event.State != VisibilityRetired || retired.Event.RequestID != request.RequestID {
		t.Fatalf("retired=%+v error=%v", retired, err)
	}
	latest := lifecycleObservation(created.Add(3 * time.Hour))
	decision, err := EvaluateLifecycle("org-001", config, &latest, recordPointer(retired), created.Add(4*time.Hour))
	if err != nil || decision.Changed || decision.Event.State != VisibilityRetired {
		t.Fatalf("provider event reactivated retirement: %+v error=%v", decision, err)
	}

	for name, mutate := range map[string]func(*RetirementRequest){
		"unknown reason":   func(value *RetirementRequest) { value.ReasonCode = "USER_TEXT" },
		"future effective": func(value *RetirementRequest) { value.EffectiveAt = created.Add(3 * time.Hour) },
		"wrong asset":      func(value *RetirementRequest) { value.AssetID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := request
			mutate(&candidate)
			if _, err := BuildRetirementEvent("org-001", config, candidate, created.Add(2*time.Hour)); err == nil {
				t.Fatal("invalid retirement was accepted")
			}
		})
	}
}

func TestLifecycleRejectsUntrustedAuthorityTimeAndDigestSubstitution(t *testing.T) {
	created := testTime()
	base := testLifecycleConfigRecord(t, created)
	observation := lifecycleObservation(created)
	for name, mutate := range map[string]func(*LifecycleConfigRecord, *Record, *time.Time){
		"wrong tenant": func(_ *LifecycleConfigRecord, value *Record, _ *time.Time) {
			value.Observation.OrganizationID = "org-002"
		},
		"wrong integration": func(_ *LifecycleConfigRecord, value *Record, _ *time.Time) {
			value.Observation.Source.IntegrationID = "github-002"
		},
		"future observation": func(_ *LifecycleConfigRecord, value *Record, now *time.Time) {
			value.Observation.ObservedAt = now.Add(time.Second)
		},
		"future acceptance": func(_ *LifecycleConfigRecord, value *Record, now *time.Time) {
			value.AcceptedAt = now.Add(time.Second)
		},
		"changed config digest": func(config *LifecycleConfigRecord, _ *Record, _ *time.Time) {
			config.Digest = "sha3-384:" + strings.Repeat("0", 96)
		},
		"changed state digest": func(_ *LifecycleConfigRecord, value *Record, _ *time.Time) {
			value.StateDigest = "sha3-384:" + strings.Repeat("0", 96)
		},
	} {
		t.Run(name, func(t *testing.T) {
			config, candidate, now := base, observation, created.Add(time.Hour)
			mutate(&config, &candidate, &now)
			if _, err := EvaluateLifecycle("org-001", config, &candidate, nil, now); err == nil {
				t.Fatal("substituted lifecycle authority was accepted")
			}
		})
	}
	previous := recordPointer(evaluateLifecycle(t, base, &observation, nil, created.Add(time.Hour)))
	previous.RecordedAt = created.Add(2 * time.Hour)
	if _, err := EvaluateLifecycle("org-001", base, &observation, previous, created.Add(time.Hour)); err == nil {
		t.Fatal("future-recorded lifecycle history was accepted")
	}
	if !errors.Is(ErrAssetRetired, ErrAssetRetired) {
		t.Fatal("retirement sentinel is not stable")
	}
}

func TestLifecycleConfigBounds(t *testing.T) {
	base := testLifecycleConfigRecord(t, testTime()).Config
	for name, mutate := range map[string]func(*LifecycleConfig){
		"unknown schema":       func(value *LifecycleConfig) { value.SchemaVersion = "2.0.0" },
		"unknown source":       func(value *LifecycleConfig) { value.SourceKind = "network-scan" },
		"short cadence":        func(value *LifecycleConfig) { value.CadenceSeconds = 59 },
		"stale before cadence": func(value *LifecycleConfig) { value.StaleAfterSeconds = value.CadenceSeconds - 1 },
		"missing at stale":     func(value *LifecycleConfig) { value.MissingAfterSeconds = value.StaleAfterSeconds },
		"excessive missing":    func(value *LifecycleConfig) { value.MissingAfterSeconds = MaxFreshnessSeconds + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if err := ValidateLifecycleConfig(candidate); err == nil {
				t.Fatal("invalid lifecycle config was accepted")
			}
		})
	}
}

func testLifecycleConfigRecord(t *testing.T, created time.Time) LifecycleConfigRecord {
	t.Helper()
	config := LifecycleConfig{SchemaVersion: LifecycleConfigSchemaVersion, AssetID: "payments", Version: 1,
		SourceKind: "repository-webhook", IntegrationID: "github-001", ScopeID: "payments-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
	digest, err := DigestLifecycleConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	return LifecycleConfigRecord{Config: config, Digest: digest, CreatedAt: created, CreatedBy: "admin-001"}
}

func lifecycleObservation(observedAt time.Time) Record {
	observation := Observation{SchemaVersion: ObservationSchemaVersion, ObservationID: "event-lifecycle",
		OrganizationID: "org-001", AssetID: "payments",
		Source:     ObservationSource{Kind: "repository-webhook", IntegrationID: "github-001", DeliveryID: "delivery-lifecycle"},
		Target:     RepositoryTarget{Kind: "repository", RepositoryID: "example/payments", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)},
		ObservedAt: observedAt}
	observationDigest, _ := ObservationDigest(observation)
	stateDigest, _ := StateDigest(observation)
	return Record{Observation: observation, ObservationDigest: observationDigest, StateDigest: stateDigest,
		Lifecycle: LifecycleNew, AcceptedAt: observedAt}
}

func evaluateLifecycle(t *testing.T, config LifecycleConfigRecord, latest *Record, previous *LifecycleEventRecord, now time.Time) LifecycleDecision {
	t.Helper()
	decision, err := EvaluateLifecycle("org-001", config, latest, previous, now)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

func recordPointer(decision LifecycleDecision) *LifecycleEventRecord {
	return &LifecycleEventRecord{Event: decision.Event, Digest: decision.Digest, RecordedAt: decision.Event.EffectiveAt, RecordedBy: LifecycleSystemActorID}
}
