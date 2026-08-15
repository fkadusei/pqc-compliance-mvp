package controlplane

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"time"
)

type WorkloadIdentitySnapshot struct {
	TrustDomain string
	Identities  []WorkloadIdentity
}

type WorkloadIdentitySource interface {
	LoadWorkloadIdentities(context.Context) (WorkloadIdentitySnapshot, error)
}

type WorkloadIdentitySourceFunc func(context.Context) (WorkloadIdentitySnapshot, error)

func (f WorkloadIdentitySourceFunc) LoadWorkloadIdentities(ctx context.Context) (WorkloadIdentitySnapshot, error) {
	return f(ctx)
}

type WorkloadIdentityLifecycleConfig struct {
	ReloadInterval time.Duration
	MaxStaleness   time.Duration
	Now            func() time.Time
}

type RefreshingMTLSWorkloadAuthenticator struct {
	source         WorkloadIdentitySource
	trustDomain    string
	reloadInterval time.Duration
	maxStaleness   time.Duration
	now            func() time.Time

	mu        sync.Mutex
	current   *MTLSWorkloadAuthenticator
	loadedAt  time.Time
	nextCheck time.Time
}

func NewRefreshingMTLSWorkloadAuthenticator(ctx context.Context, source WorkloadIdentitySource, config WorkloadIdentityLifecycleConfig) (*RefreshingMTLSWorkloadAuthenticator, error) {
	if source == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("control plane mTLS lifecycle: identity source is required")
	}
	if config.ReloadInterval == 0 {
		config.ReloadInterval = 30 * time.Second
	}
	if config.MaxStaleness == 0 {
		config.MaxStaleness = 2 * time.Minute
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.ReloadInterval < time.Second || config.ReloadInterval > time.Hour ||
		config.MaxStaleness < time.Second || config.MaxStaleness > 24*time.Hour {
		return nil, errors.New("control plane mTLS lifecycle: reload and staleness bounds are invalid")
	}
	manager := &RefreshingMTLSWorkloadAuthenticator{source: source, reloadInterval: config.ReloadInterval,
		maxStaleness: config.MaxStaleness, now: config.Now}
	if err := manager.refreshLocked(ctx, true); err != nil {
		return nil, err
	}
	return manager, nil
}

func (a *RefreshingMTLSWorkloadAuthenticator) AuthenticateWorkload(ctx context.Context, state *tls.ConnectionState) (Principal, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return Principal{}, ErrUnauthenticated
	}
	a.mu.Lock()
	if err := a.refreshLocked(ctx, false); err != nil {
		a.mu.Unlock()
		return Principal{}, ErrUnauthenticated
	}
	current := a.current
	a.mu.Unlock()
	return current.AuthenticateWorkload(ctx, state)
}

// Refresh forces a complete registry read. Invalid input never replaces the
// current immutable authority snapshot.
func (a *RefreshingMTLSWorkloadAuthenticator) Refresh(ctx context.Context) error {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("control plane mTLS lifecycle: authenticator is required")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refreshLocked(ctx, true)
}

func (a *RefreshingMTLSWorkloadAuthenticator) refreshLocked(ctx context.Context, force bool) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("control plane mTLS lifecycle: identity registry is unavailable or invalid")
	}
	now := a.now().UTC()
	if !force && a.current != nil && now.Before(a.nextCheck) {
		return nil
	}
	snapshot, err := a.source.LoadWorkloadIdentities(ctx)
	if err == nil && a.trustDomain != "" && snapshot.TrustDomain != a.trustDomain {
		err = errors.New("control plane mTLS lifecycle: trust domain cannot change during reload")
	}
	if err == nil {
		var next *MTLSWorkloadAuthenticator
		next, err = NewMTLSWorkloadAuthenticator(snapshot.TrustDomain, snapshot.Identities, a.now)
		if err == nil {
			a.current = next
			a.trustDomain = snapshot.TrustDomain
			a.loadedAt = now
			a.nextCheck = now.Add(a.reloadInterval)
			return nil
		}
	}
	if !force && a.current != nil && !now.Before(a.loadedAt) && now.Sub(a.loadedAt) <= a.maxStaleness {
		a.nextCheck = now.Add(a.reloadInterval)
		return nil
	}
	return errors.New("control plane mTLS lifecycle: identity registry is unavailable or invalid")
}

var _ WorkloadAuthenticator = (*RefreshingMTLSWorkloadAuthenticator)(nil)
var _ WorkloadIdentitySource = WorkloadIdentitySourceFunc(nil)
