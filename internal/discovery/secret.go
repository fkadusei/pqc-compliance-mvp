package discovery

import (
	"context"
	"errors"
	"strings"
	"time"
)

var ErrWebhookSecretUnavailable = errors.New("discovery webhook secret unavailable")

type WebhookSecretReference struct {
	Reference string    `json:"reference"`
	Version   string    `json:"version"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// WebhookSecretResolver returns a fresh secret copy for one opaque governed
// reference. Callers zero that copy immediately after signature verification.
type WebhookSecretResolver interface {
	ResolveWebhookSecret(context.Context, string) ([]byte, error)
}

type WebhookSecretResolverFunc func(context.Context, string) ([]byte, error)

func (function WebhookSecretResolverFunc) ResolveWebhookSecret(ctx context.Context, reference string) ([]byte, error) {
	return function(ctx, reference)
}

func validateWebhookSecretReferences(values []WebhookSecretReference) error {
	if len(values) < 1 || len(values) > 2 {
		return errors.New("GitHub discovery hook requires one active and at most one overlapping secret reference")
	}
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		if !validSecretReference(value.Reference) || !identityPattern.MatchString(value.Version) ||
			value.NotBefore.IsZero() || !isUTC(value.NotBefore) || value.NotAfter.IsZero() ||
			!isUTC(value.NotAfter) || !value.NotBefore.Before(value.NotAfter) ||
			value.NotAfter.Sub(value.NotBefore) > 366*24*time.Hour {
			return errors.New("GitHub discovery hook contains an invalid secret reference")
		}
		if _, found := seen[value.Reference]; found {
			return errors.New("GitHub discovery hook contains a duplicate secret reference")
		}
		seen[value.Reference] = struct{}{}
		if index > 0 && !value.NotAfter.Before(values[0].NotAfter) {
			return errors.New("GitHub discovery previous secret must expire before the active secret")
		}
		if index > 0 {
			overlapStart := value.NotBefore
			if values[0].NotBefore.After(overlapStart) {
				overlapStart = values[0].NotBefore
			}
			overlapEnd := value.NotAfter
			if values[0].NotAfter.Before(overlapEnd) {
				overlapEnd = values[0].NotAfter
			}
			if !overlapStart.Before(overlapEnd) || overlapEnd.Sub(overlapStart) > 24*time.Hour {
				return errors.New("GitHub discovery secret rotation requires an overlap of at most 24 hours")
			}
		}
	}
	return nil
}

func validSecretReference(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && len(value) >= 8 && len(value) <= 512 &&
		!strings.ContainsAny(value, "\x00\r\n\t ")
}
