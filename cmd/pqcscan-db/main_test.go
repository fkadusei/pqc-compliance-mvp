package main

import (
	"context"
	"strings"
	"testing"
)

func TestRunRejectsMissingCommandAndDSN(t *testing.T) {
	if err := run(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected usage error, got %v", err)
	}
	t.Setenv("PQC_POSTGRES_ADMIN_DSN", "")
	if err := run(context.Background(), []string{"migrate"}); err == nil || !strings.Contains(err.Error(), "PQC_POSTGRES_ADMIN_DSN") {
		t.Fatalf("expected DSN error, got %v", err)
	}
}
