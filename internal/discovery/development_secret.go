package discovery

import (
	"context"
	"errors"
	"sync"
)

// DevelopmentWebhookSecretResolver is evaluation-only. Production
// configuration must select an approved external custody adapter explicitly.
type DevelopmentWebhookSecretResolver struct {
	mu      sync.RWMutex
	secrets map[string][]byte
}

func NewDevelopmentWebhookSecretResolver(values map[string][]byte) (*DevelopmentWebhookSecretResolver, error) {
	if len(values) < 1 || len(values) > 10000 {
		return nil, errors.New("development webhook secret resolver requires between 1 and 10000 secrets")
	}
	resolver := &DevelopmentWebhookSecretResolver{secrets: make(map[string][]byte, len(values))}
	for reference, secret := range values {
		if !validSecretReference(reference) || len(secret) < 32 || len(secret) > 256 {
			resolver.Destroy()
			return nil, errors.New("development webhook secret resolver contains invalid material")
		}
		resolver.secrets[reference] = append([]byte(nil), secret...)
	}
	return resolver, nil
}

func (resolver *DevelopmentWebhookSecretResolver) ResolveWebhookSecret(ctx context.Context, reference string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolver.mu.RLock()
	defer resolver.mu.RUnlock()
	secret, found := resolver.secrets[reference]
	if !found {
		return nil, ErrWebhookSecretUnavailable
	}
	return append([]byte(nil), secret...), nil
}

func (resolver *DevelopmentWebhookSecretResolver) Destroy() {
	if resolver == nil {
		return
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	for reference, secret := range resolver.secrets {
		zeroBytes(secret)
		delete(resolver.secrets, reference)
	}
}
