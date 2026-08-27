// Package memory provides a bounded, one-time, evaluation-only OIDC login
// intent store. Production deployments must select a durable protected adapter.
package memory

import (
	"context"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const AdapterName = "development-memory-intents"

type Store struct {
	mu      sync.Mutex
	maximum int
	intents map[string]webaccess.AuthenticationIntent
}

func New(maximum int) (*Store, error) {
	if maximum < 1 || maximum > 4096 {
		return nil, webaccess.ErrInvalidContract
	}
	return &Store{maximum: maximum, intents: make(map[string]webaccess.AuthenticationIntent)}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassEvaluation}
}

func (store *Store) Put(ctx context.Context, intent webaccess.AuthenticationIntent) error {
	if err := ctx.Err(); err != nil {
		return webaccess.ErrUnavailable
	}
	if webaccess.ValidateAuthenticationIntent(intent) != nil {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.deleteExpiredLocked(intent.RequestedAt)
	if len(store.intents) >= store.maximum {
		return webaccess.ErrUnavailable
	}
	if _, exists := store.intents[intent.StateDigest.Value]; exists {
		return webaccess.ErrConflict
	}
	store.intents[intent.StateDigest.Value] = intent
	return nil
}

func (store *Store) Consume(ctx context.Context, state, binding webaccess.OpaqueValue, now time.Time) (webaccess.AuthenticationIntent, error) {
	if err := ctx.Err(); err != nil {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnavailable
	}
	if now.IsZero() || now.Location() != time.UTC || now.Nanosecond()%1000 != 0 {
		return webaccess.AuthenticationIntent{}, webaccess.ErrInvalidContract
	}
	digest, err := webaccess.DigestOpaque(state, webaccess.PurposeOAuthState)
	if err != nil {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	intent, exists := store.intents[digest.Value]
	if !exists {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	if now.Before(intent.RequestedAt) || now.After(intent.ExpiresAt) {
		delete(store.intents, digest.Value)
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	if !webaccess.MatchCorrelation(state, intent.StateDigest) || !webaccess.MatchCorrelation(binding, intent.LoginBinding) {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	delete(store.intents, digest.Value)
	return intent, nil
}

func (store *Store) deleteExpiredLocked(now time.Time) {
	for key, intent := range store.intents {
		if !now.Before(intent.ExpiresAt) {
			delete(store.intents, key)
		}
	}
}
