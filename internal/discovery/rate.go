package discovery

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrRateAuthorityUnavailable = errors.New("discovery rate authority unavailable")

type RateDecision struct {
	Allowed    bool
	RetryAfter time.Duration
}

// RateAuthority coordinates authenticated provider intake. Implementations
// must scope decisions to the complete organization/integration identity.
type RateAuthority interface {
	Allow(context.Context, SourceIdentity, time.Time, int, time.Duration) (RateDecision, error)
}

// MemoryRateAuthority is evaluation-only. It is useful for cloud-free tests
// and a single process, but it does not coordinate replicas.
type MemoryRateAuthority struct {
	mu      sync.Mutex
	windows map[string]ingressWindow
}

func NewMemoryRateAuthority() *MemoryRateAuthority {
	return &MemoryRateAuthority{windows: make(map[string]ingressWindow)}
}

func (authority *MemoryRateAuthority) Allow(_ context.Context, identity SourceIdentity, now time.Time,
	limit int, windowDuration time.Duration) (RateDecision, error) {
	if authority == nil || !identityPattern.MatchString(identity.OrganizationID) ||
		!identityPattern.MatchString(identity.IntegrationID) || now.IsZero() || !isUTC(now) ||
		limit < 1 || limit > 10000 || windowDuration < time.Second || windowDuration > time.Hour {
		return RateDecision{}, ErrRateAuthorityUnavailable
	}
	key := identity.OrganizationID + "\x00" + identity.IntegrationID
	authority.mu.Lock()
	defer authority.mu.Unlock()
	current, found := authority.windows[key]
	if !found {
		if len(authority.windows) >= maxIngressRateKeys {
			return RateDecision{}, ErrRateAuthorityUnavailable
		}
		current = ingressWindow{startedAt: now}
	}
	if now.Sub(current.startedAt) >= windowDuration || now.Before(current.startedAt) {
		current = ingressWindow{startedAt: now}
	}
	if current.count >= limit {
		authority.windows[key] = current
		retry := windowDuration - now.Sub(current.startedAt)
		if retry < time.Second {
			retry = time.Second
		}
		return RateDecision{RetryAfter: retry}, nil
	}
	current.count++
	authority.windows[key] = current
	return RateDecision{Allowed: true}, nil
}
