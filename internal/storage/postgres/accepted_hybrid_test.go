package postgres

import (
	"context"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

func TestAcceptedHybridCheckRejectsAbsentStore(t *testing.T) {
	var absent *Store
	for _, store := range []*Store{absent, {}} {
		if err := store.CheckAcceptedHybridResult(context.Background(), "org-001", "job-001", execution.CompatibilityPolicy{}); err != ErrAcceptedResultUnavailable {
			t.Fatalf("expected fixed denial, got %v", err)
		}
	}
}
