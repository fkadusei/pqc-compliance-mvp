// Package localmemory provides a bounded one-time evaluation-only store for
// local activation and login form intents. It is not production custody.
package localmemory

import (
	"context"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const AdapterName = "development-memory-local-forms"

type Store struct {
	mu      sync.Mutex
	maximum int
	intents map[string]webaccess.LocalFormIntent
}

func New(maximum int) (*Store, error) {
	if maximum < 1 || maximum > 4096 {
		return nil, webaccess.ErrInvalidContract
	}
	return &Store{maximum: maximum, intents: make(map[string]webaccess.LocalFormIntent)}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassEvaluation}
}

func (store *Store) Put(ctx context.Context, intent webaccess.LocalFormIntent) error {
	if ctx == nil || ctx.Err() != nil {
		return webaccess.ErrUnavailable
	}
	if webaccess.ValidateLocalFormIntent(intent) != nil {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.deleteExpiredLocked(intent.RequestedAt)
	if len(store.intents) >= store.maximum {
		return webaccess.ErrUnavailable
	}
	if _, exists := store.intents[intent.FormToken.Value]; exists {
		return webaccess.ErrConflict
	}
	store.intents[intent.FormToken.Value] = intent.DefensiveCopy()
	return nil
}

func (store *Store) Consume(ctx context.Context, token, binding webaccess.OpaqueValue, kind webaccess.LocalFormKind, now time.Time) (webaccess.LocalFormIntent, error) {
	if ctx == nil || ctx.Err() != nil {
		return webaccess.LocalFormIntent{}, webaccess.ErrUnavailable
	}
	if now.IsZero() || now.Location() != time.UTC || now.Nanosecond()%1000 != 0 || !validKind(kind) {
		return webaccess.LocalFormIntent{}, webaccess.ErrInvalidContract
	}
	digest, err := webaccess.DigestOpaque(token, webaccess.PurposeLocalForm)
	if err != nil {
		return webaccess.LocalFormIntent{}, webaccess.ErrUnauthenticated
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	intent, exists := store.intents[digest.Value]
	if !exists {
		return webaccess.LocalFormIntent{}, webaccess.ErrUnauthenticated
	}
	if now.Before(intent.RequestedAt) || !now.Before(intent.ExpiresAt) {
		delete(store.intents, digest.Value)
		return webaccess.LocalFormIntent{}, webaccess.ErrUnauthenticated
	}
	if intent.Kind != kind || !webaccess.MatchCorrelation(token, intent.FormToken) || !webaccess.MatchCorrelation(binding, intent.LoginBinding) {
		return webaccess.LocalFormIntent{}, webaccess.ErrUnauthenticated
	}
	delete(store.intents, digest.Value)
	return intent.DefensiveCopy(), nil
}

func validKind(kind webaccess.LocalFormKind) bool {
	switch kind {
	case webaccess.LocalFormLogin, webaccess.LocalFormActivation, webaccess.LocalFormPasswordChange, webaccess.LocalFormRecovery:
		return true
	case webaccess.LocalFormAdministratorAdd, webaccess.LocalFormAdministratorDisable, webaccess.LocalFormAdministratorRemove:
		return true
	default:
		return false
	}
}

func (store *Store) deleteExpiredLocked(now time.Time) {
	for key, intent := range store.intents {
		if !now.Before(intent.ExpiresAt) {
			delete(store.intents, key)
		}
	}
}
