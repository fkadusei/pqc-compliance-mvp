// Package memory provides an explicitly evaluation-only token-custody adapter.
// It is bounded and authority-binding, but keeps token bodies in process memory
// and therefore cannot support a production-qualified deployment.
package memory

import (
	"context"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const AdapterName = "development-memory"

type entry struct {
	authority webaccess.CustodyAuthority
	bundle    webaccess.TokenBundle
}

type Store struct {
	mu         sync.Mutex
	maximum    int
	now        func() time.Time
	references map[string]entry
}

func New(maximum int, now func() time.Time) (*Store, error) {
	if maximum < 1 || maximum > 4096 || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &Store{maximum: maximum, now: now, references: make(map[string]entry)}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassEvaluation}
}

func (store *Store) Store(ctx context.Context, authority webaccess.CustodyAuthority, bundle webaccess.TokenBundle) (webaccess.CustodyReference, error) {
	if err := ctx.Err(); err != nil {
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateTokenBundle(bundle) != nil || !bundle.ExpiresAt.After(store.now().UTC()) {
		return webaccess.CustodyReference{}, webaccess.ErrInvalidContract
	}
	_, digest, err := webaccess.IssueCorrelation(webaccess.PurposeSession)
	if err != nil {
		return webaccess.CustodyReference{}, err
	}
	reference := webaccess.CustodyReference{Adapter: AdapterName, Value: "memory://session/" + digest.Value, Version: 1}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.deleteExpiredLocked()
	if len(store.references) >= store.maximum {
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	if _, exists := store.references[reference.Value]; exists {
		return webaccess.CustodyReference{}, webaccess.ErrConflict
	}
	store.references[reference.Value] = entry{authority: authority, bundle: bundle.DefensiveCopy()}
	return reference, nil
}

func (store *Store) Load(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) (webaccess.TokenBundle, error) {
	if err := ctx.Err(); err != nil {
		return webaccess.TokenBundle{}, webaccess.ErrUnavailable
	}
	if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateCustodyReference(reference) != nil || reference.Adapter != AdapterName {
		return webaccess.TokenBundle{}, webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	value, exists := store.references[reference.Value]
	if !exists {
		return webaccess.TokenBundle{}, webaccess.ErrNotFound
	}
	if value.authority != authority {
		return webaccess.TokenBundle{}, webaccess.ErrForbidden
	}
	if !value.bundle.ExpiresAt.After(store.now().UTC()) {
		delete(store.references, reference.Value)
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	return value.bundle.DefensiveCopy(), nil
}

func (store *Store) Validate(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if err := ctx.Err(); err != nil {
		return webaccess.ErrUnavailable
	}
	if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateCustodyReference(reference) != nil || reference.Adapter != AdapterName {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	value, exists := store.references[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if value.authority != authority {
		return webaccess.ErrForbidden
	}
	if !value.bundle.ExpiresAt.After(store.now().UTC()) {
		delete(store.references, reference.Value)
		return webaccess.ErrUnauthenticated
	}
	return nil
}

func (store *Store) Delete(ctx context.Context, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) error {
	if err := ctx.Err(); err != nil {
		return webaccess.ErrUnavailable
	}
	if webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateCustodyReference(reference) != nil || reference.Adapter != AdapterName {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	value, exists := store.references[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if value.authority != authority {
		return webaccess.ErrForbidden
	}
	delete(store.references, reference.Value)
	return nil
}

func (store *Store) deleteExpiredLocked() {
	now := store.now().UTC()
	for reference, value := range store.references {
		if !value.bundle.ExpiresAt.After(now) {
			delete(store.references, reference)
		}
	}
}
