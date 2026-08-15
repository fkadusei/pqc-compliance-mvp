package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
)

var (
	ErrReplayConflict      = errors.New("discovery intake: delivery replay conflicts with accepted content")
	ErrOutOfOrder          = errors.New("discovery intake: observation is older than current asset state")
	ErrObservationConflict = errors.New("discovery intake: equal-time observation conflicts with current asset state")
	ErrCapacity            = errors.New("discovery intake: bounded simulation ledger is full")
)

type ProcessorConfig struct {
	MaxDeliveries int
}

// Processor is a bounded, in-memory reference implementation for cloud-free
// tests and demonstrations. Production persistence will implement the same
// atomic replay and lifecycle rules in the tenant-isolated control plane.
type Processor struct {
	mu            sync.Mutex
	maxDeliveries int
	deliveries    map[string]Record
	latest        map[string]Record
}

func NewProcessor(config ProcessorConfig) (*Processor, error) {
	if config.MaxDeliveries < 1 || config.MaxDeliveries > 100000 {
		return nil, errors.New("discovery processor: max deliveries must be between 1 and 100000")
	}
	return &Processor{maxDeliveries: config.MaxDeliveries, deliveries: make(map[string]Record), latest: make(map[string]Record)}, nil
}

func (processor *Processor) Accept(observation Observation, acceptedAt time.Time) (Acceptance, error) {
	if processor == nil {
		return Acceptance{}, errors.New("discovery processor: processor is required")
	}
	if err := ValidateObservation(observation); err != nil {
		return Acceptance{}, err
	}
	if acceptedAt.IsZero() || !isUTC(acceptedAt) {
		return Acceptance{}, errors.New("discovery processor: accepted_at must be a non-zero UTC timestamp")
	}
	observationDigest, err := digestValue(observation)
	if err != nil {
		return Acceptance{}, fmt.Errorf("discovery processor: digest observation: %w", err)
	}
	stateDigest, err := digestValue(struct {
		AssetID string           `json:"asset_id"`
		Target  RepositoryTarget `json:"target"`
	}{AssetID: observation.AssetID, Target: observation.Target})
	if err != nil {
		return Acceptance{}, fmt.Errorf("discovery processor: digest state: %w", err)
	}
	deliveryKey := observation.OrganizationID + "\x00" + observation.Source.IntegrationID + "\x00" + observation.Source.DeliveryID
	assetKey := observation.OrganizationID + "\x00" + observation.AssetID

	processor.mu.Lock()
	defer processor.mu.Unlock()
	if prior, exists := processor.deliveries[deliveryKey]; exists {
		if prior.ObservationDigest != observationDigest {
			return Acceptance{}, ErrReplayConflict
		}
		return Acceptance{Record: prior, Replay: true}, nil
	}
	if len(processor.deliveries) >= processor.maxDeliveries {
		return Acceptance{}, ErrCapacity
	}

	lifecycle := LifecycleNew
	if previous, exists := processor.latest[assetKey]; exists {
		if observation.ObservedAt.Before(previous.Observation.ObservedAt) {
			return Acceptance{}, ErrOutOfOrder
		}
		if observation.ObservedAt.Equal(previous.Observation.ObservedAt) && stateDigest != previous.StateDigest {
			return Acceptance{}, ErrObservationConflict
		}
		if stateDigest == previous.StateDigest {
			lifecycle = LifecycleUnchanged
		} else {
			lifecycle = LifecycleChanged
		}
	}
	record := Record{Observation: observation, ObservationDigest: observationDigest, StateDigest: stateDigest, Lifecycle: lifecycle, AcceptedAt: acceptedAt}
	processor.deliveries[deliveryKey] = record
	processor.latest[assetKey] = record
	return Acceptance{Record: record}, nil
}

func digestValue(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return contentdigest.Compute(data, contentdigest.DefaultAlgorithm)
}
