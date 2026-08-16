package discovery

import (
	"context"
	"errors"
	"time"
)

var (
	ErrProviderAuthentication = errors.New("discovery provider: authentication failed")
	ErrProviderEvent          = errors.New("discovery provider: event rejected")
)

// ProviderDelivery is the bounded HTTP-to-provider adapter contract. RouteID
// is an opaque operator-owned lookup key, not tenant or integration authority.
type ProviderDelivery struct {
	RouteID   string
	ID        string
	EventType string
	Signature string
	Body      []byte
}

// AuthenticatedRepositoryEvent contains only authority returned by the
// configured provider adapter and the safe normalized event projection.
type AuthenticatedRepositoryEvent struct {
	Identity SourceIdentity
	Event    RepositoryEvent
}

type ProviderAdapter interface {
	AuthenticateAndMap(context.Context, ProviderDelivery, time.Time) (AuthenticatedRepositoryEvent, error)
}

type DurableObservationStore interface {
	AcceptAssetObservation(context.Context, string, Observation, time.Time) (DurableAcceptance, error)
}

func ObservationFromAuthenticated(value AuthenticatedRepositoryEvent, deliveryID string) (Observation, error) {
	if !identityPattern.MatchString(value.Identity.OrganizationID) || !identityPattern.MatchString(value.Identity.IntegrationID) {
		return Observation{}, ErrProviderAuthentication
	}
	if err := ValidateRepositoryEvent(value.Event); err != nil {
		return Observation{}, ErrProviderEvent
	}
	observation := Observation{SchemaVersion: ObservationSchemaVersion, ObservationID: value.Event.EventID,
		OrganizationID: value.Identity.OrganizationID, AssetID: value.Event.AssetID,
		Source: ObservationSource{Kind: SourceRepositoryWebhook, IntegrationID: value.Identity.IntegrationID, DeliveryID: deliveryID},
		Target: RepositoryTarget{Kind: "repository", RepositoryID: value.Event.RepositoryID,
			Ref: value.Event.Ref, CommitSHA: value.Event.CommitSHA}, ObservedAt: value.Event.ObservedAt}
	if err := ValidateObservation(observation); err != nil {
		return Observation{}, ErrProviderEvent
	}
	return observation, nil
}
