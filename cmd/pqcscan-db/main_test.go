package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunRejectsMissingCommandAndDSN(t *testing.T) {
	if err := run(context.Background(), nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected usage error, got %v", err)
	}
	t.Setenv("PQC_POSTGRES_ADMIN_DSN", "")
	if err := run(context.Background(), []string{"migrate"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "PQC_POSTGRES_ADMIN_DSN") {
		t.Fatalf("expected DSN error, got %v", err)
	}
	if err := run(context.Background(), []string{"unknown"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected unknown-command usage error, got %v", err)
	}
	if err := run(context.Background(), []string{"provision-organization", "--id", "org-001"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("expected incomplete-provision usage error, got %v", err)
	}
}
