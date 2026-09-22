package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/example/pqcscan/internal/supportmatrix"
)

func TestCapabilitiesPublishesCatalogAndRejectsUnknownArguments(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if err := Run(context.Background(), []string{"capabilities", "--format", "json"}, &out, &diagnostics); err != nil {
		t.Fatal(err)
	}
	var matrix supportmatrix.Matrix
	if err := json.Unmarshal(out.Bytes(), &matrix); err != nil || supportmatrix.Validate(matrix) != nil {
		t.Fatal("invalid capability document")
	}
	for _, args := range [][]string{{"capabilities", "--format", "xml"}, {"capabilities", "target"}, {"capabilities", "--unknown"}} {
		out.Reset()
		diagnostics.Reset()
		if err := Run(context.Background(), args, &out, &diagnostics); err == nil {
			t.Fatal("invalid arguments accepted")
		}
		if out.Len() != 0 {
			t.Fatal("invalid request returned partial catalog")
		}
	}
}
