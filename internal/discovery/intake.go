package discovery

import (
	"context"
	"errors"
	"time"
)

type DeliveryAuthenticator interface {
	Authenticate(context.Context, Delivery) (SourceIdentity, error)
}

type IntakeConfig struct {
	Authenticator DeliveryAuthenticator
	Processor     *Processor
	MaxFutureSkew time.Duration
}

type Intake struct {
	authenticator DeliveryAuthenticator
	processor     *Processor
	maxFutureSkew time.Duration
}

func NewIntake(config IntakeConfig) (*Intake, error) {
	if config.Authenticator == nil || config.Processor == nil {
		return nil, errors.New("discovery intake: authenticator and processor are required")
	}
	if config.MaxFutureSkew < 0 || config.MaxFutureSkew > 5*time.Minute {
		return nil, errors.New("discovery intake: max future skew must be between zero and five minutes")
	}
	return &Intake{authenticator: config.Authenticator, processor: config.Processor, maxFutureSkew: config.MaxFutureSkew}, nil
}

func (intake *Intake) Accept(ctx context.Context, delivery Delivery, receivedAt time.Time) (Acceptance, error) {
	if intake == nil {
		return Acceptance{}, errors.New("discovery intake: intake is required")
	}
	if err := ctx.Err(); err != nil {
		return Acceptance{}, err
	}
	if !identityPattern.MatchString(delivery.ID) || len(delivery.Signature) < 1 || len(delivery.Signature) > 4096 || len(delivery.Body) < 1 || len(delivery.Body) > MaxEventBytes {
		return Acceptance{}, errors.New("discovery intake: invalid delivery metadata or body size")
	}
	if receivedAt.IsZero() || !isUTC(receivedAt) {
		return Acceptance{}, errors.New("discovery intake: received_at must be a non-zero UTC timestamp")
	}
	identity, err := intake.authenticator.Authenticate(ctx, delivery)
	if err != nil {
		return Acceptance{}, errors.New("discovery intake: delivery authentication failed")
	}
	if !identityPattern.MatchString(identity.OrganizationID) || !identityPattern.MatchString(identity.IntegrationID) {
		return Acceptance{}, errors.New("discovery intake: authenticated source identity is invalid")
	}
	event, err := ParseRepositoryEvent(delivery.Body)
	if err != nil {
		return Acceptance{}, err
	}
	if event.ObservedAt.After(receivedAt.Add(intake.maxFutureSkew)) {
		return Acceptance{}, errors.New("discovery intake: observation timestamp exceeds allowed future skew")
	}
	observation := Observation{SchemaVersion: ObservationSchemaVersion, ObservationID: event.EventID,
		OrganizationID: identity.OrganizationID, AssetID: event.AssetID,
		Source:     ObservationSource{Kind: SourceRepositoryWebhook, IntegrationID: identity.IntegrationID, DeliveryID: delivery.ID},
		Target:     RepositoryTarget{Kind: "repository", RepositoryID: event.RepositoryID, Ref: event.Ref, CommitSHA: event.CommitSHA},
		ObservedAt: event.ObservedAt}
	return intake.processor.Accept(observation, receivedAt)
}
