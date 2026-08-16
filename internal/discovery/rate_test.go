package discovery

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestMemoryRateAuthorityIsTenantIntegrationScopedAndConcurrent(t *testing.T) {
	authority := NewMemoryRateAuthority()
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	identity := SourceIdentity{OrganizationID: "org-a", IntegrationID: "github-a"}
	const limit = 8
	var wait sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			decision, err := authority.Allow(context.Background(), identity, now, limit, time.Minute)
			if err != nil {
				t.Errorf("allow: %v", err)
				return
			}
			if decision.Allowed {
				mu.Lock()
				allowed++
				mu.Unlock()
			} else if decision.RetryAfter != time.Minute {
				t.Errorf("retry after=%s", decision.RetryAfter)
			}
		}()
	}
	wait.Wait()
	if allowed != limit {
		t.Fatalf("allowed=%d want=%d", allowed, limit)
	}
	other, err := authority.Allow(context.Background(), SourceIdentity{OrganizationID: "org-b", IntegrationID: "github-a"}, now, 1, time.Minute)
	if err != nil || !other.Allowed {
		t.Fatalf("other tenant decision=%+v error=%v", other, err)
	}
}

func TestMemoryRateAuthorityFailsClosedOnInvalidAuthority(t *testing.T) {
	decision, err := NewMemoryRateAuthority().Allow(context.Background(), SourceIdentity{OrganizationID: "bad org", IntegrationID: "github"},
		time.Now().UTC(), 1, time.Minute)
	if err == nil || decision.Allowed {
		t.Fatalf("decision=%+v error=%v", decision, err)
	}
}
