package jsonbound

import (
	"bytes"
	"errors"
	"testing"
)

func TestValidateRejectsAmbiguityAndBounds(t *testing.T) {
	valid := []byte(`{"outer":{"id":"x"},"items":[1,2]}`)
	if err := Validate(valid, 1024, 4, 100); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	for name, body := range map[string][]byte{
		"duplicate root":   []byte(`{"id":"x","id":"x"}`),
		"duplicate nested": []byte(`{"outer":{"id":"x","id":"x"}}`),
		"invalid UTF-8":    []byte{'{', '"', 0xff, '"', ':', '1', '}'},
		"two values":       []byte(`{} {}`),
		"truncated":        []byte(`{"id":`),
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(body, 1024, 4, 100); !errors.Is(err, ErrInvalid) {
				t.Fatalf("ambiguous input accepted: %v", err)
			}
		})
	}
	if Validate(append(valid, bytes.Repeat([]byte(" "), 1024)...), 1024, 4, 100) == nil {
		t.Fatal("oversized JSON accepted")
	}
	if Validate([]byte(`[[null]]`), 1024, 2, 100) != nil ||
		Validate([]byte(`[[[null]]]`), 1024, 2, 100) == nil {
		t.Fatal("depth boundary was not enforced")
	}
	if Validate(valid, 1024, 4, 3) == nil {
		t.Fatal("token budget was not enforced")
	}
}
