package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestCommandVersionAndClosedArguments(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("output=%q error=%v", output.String(), err)
	}
	for _, args := range [][]string{nil, {"run"}, {"run", "--plan", "a", "--output", "b", "--interval-seconds", "0"}} {
		if err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("invalid args accepted: %v", args)
		}
	}
}
