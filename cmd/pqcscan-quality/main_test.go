package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestQualityCommandRejectsTargetsAndCancellation(t *testing.T) {
	var out bytes.Buffer
	if run(t.Context(), []string{"/private/customer-repository"}, &out) == nil || out.Len() != 0 {
		t.Fatal("custom target accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if run(ctx, nil, &out) == nil || out.Len() != 0 {
		t.Fatal("partial cancelled report published")
	}
}
func TestQualityCommandEmitsOnlyMinimizedMeasurements(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"parser_build_mode"`) || !strings.Contains(out.String(), `"parameter_accuracy"`) || strings.Contains(out.String(), `"source":`) {
		t.Fatal("unexpected report contract")
	}
	if !strings.Contains(out.String(), `"licensed-public-example"`) || !strings.Contains(out.String(), `"original-synthetic"`) || strings.Contains(out.String(), "The fog is getting thicker") {
		t.Fatal("source provenance missing or raw fixture text exposed")
	}
}
