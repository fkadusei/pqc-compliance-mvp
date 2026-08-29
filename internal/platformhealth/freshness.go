// Package platformhealth defines the tenant-free aggregate workload freshness
// contract. Individual organization and workload identities never enter the
// exported snapshot.
package platformhealth

import (
	"errors"
	"time"
)

const SchemaVersion = "1.0.0"

const (
	DefaultFreshnessWindow = 10 * time.Minute
	MaximumSnapshotAge     = 30 * time.Second
)

type Component string

const (
	ComponentWorker    Component = "worker"
	ComponentCollector Component = "collector"
)

type State string

const (
	StateFresh   State = "FRESH"
	StateStale   State = "STALE"
	StateUnknown State = "UNKNOWN"
)

type Aggregate struct {
	State      State     `json:"state"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
}

type Snapshot struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Worker        Aggregate `json:"worker"`
	Collector     Aggregate `json:"collector"`
}

// BuildSnapshot converts server-received heartbeat times into a closed,
// identifier-free aggregate. A missing heartbeat remains UNKNOWN.
func BuildSnapshot(generatedAt time.Time, freshnessWindow time.Duration, workerSeenAt, collectorSeenAt time.Time) (Snapshot, error) {
	if !canonicalTime(generatedAt) || freshnessWindow < time.Minute || freshnessWindow > 30*time.Minute {
		return Snapshot{}, errors.New("platform health: invalid snapshot authority")
	}
	worker, err := aggregate(generatedAt, freshnessWindow, workerSeenAt)
	if err != nil {
		return Snapshot{}, err
	}
	collector, err := aggregate(generatedAt, freshnessWindow, collectorSeenAt)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{SchemaVersion: SchemaVersion, GeneratedAt: generatedAt, Worker: worker, Collector: collector}
	if ValidateSnapshot(snapshot) != nil {
		return Snapshot{}, errors.New("platform health: built snapshot failed validation")
	}
	return snapshot, nil
}

func ValidateSnapshot(snapshot Snapshot) error {
	if snapshot.SchemaVersion != SchemaVersion || !canonicalTime(snapshot.GeneratedAt) ||
		validateAggregate(snapshot.Worker, snapshot.GeneratedAt) != nil || validateAggregate(snapshot.Collector, snapshot.GeneratedAt) != nil {
		return errors.New("platform health: invalid snapshot")
	}
	return nil
}

// ValidateSnapshotAt independently re-evaluates freshness chronology at a
// relying party. This prevents an old or substituted FRESH label from being
// trusted merely because its JSON shape is valid.
func ValidateSnapshotAt(snapshot Snapshot, evaluatedAt time.Time, freshnessWindow time.Duration) error {
	if ValidateSnapshot(snapshot) != nil || !canonicalTime(evaluatedAt) || freshnessWindow != DefaultFreshnessWindow ||
		snapshot.GeneratedAt.After(evaluatedAt) || evaluatedAt.Sub(snapshot.GeneratedAt) > MaximumSnapshotAge {
		return errors.New("platform health: snapshot is not current")
	}
	rebuilt, err := BuildSnapshot(evaluatedAt, freshnessWindow, snapshot.Worker.ObservedAt, snapshot.Collector.ObservedAt)
	if err != nil || rebuilt.Worker != snapshot.Worker || rebuilt.Collector != snapshot.Collector {
		return errors.New("platform health: freshness label failed independent evaluation")
	}
	return nil
}

func (snapshot Snapshot) DefensiveCopy() Snapshot { return snapshot }

func aggregate(now time.Time, window time.Duration, observedAt time.Time) (Aggregate, error) {
	if observedAt.IsZero() {
		return Aggregate{State: StateUnknown}, nil
	}
	observedAt = observedAt.UTC().Truncate(time.Microsecond)
	if !canonicalTime(observedAt) || observedAt.After(now) {
		return Aggregate{}, errors.New("platform health: invalid heartbeat chronology")
	}
	state := StateStale
	if now.Sub(observedAt) <= window {
		state = StateFresh
	}
	return Aggregate{State: state, ObservedAt: observedAt}, nil
}

func validateAggregate(value Aggregate, generatedAt time.Time) error {
	switch value.State {
	case StateUnknown:
		if !value.ObservedAt.IsZero() {
			return errors.New("platform health: unknown aggregate contains observation")
		}
	case StateFresh, StateStale:
		if !canonicalTime(value.ObservedAt) || value.ObservedAt.After(generatedAt) {
			return errors.New("platform health: aggregate has invalid observation")
		}
	default:
		return errors.New("platform health: invalid aggregate state")
	}
	return nil
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}
