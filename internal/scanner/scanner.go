package scanner

import (
	"context"
	"github.com/example/pqcscan/internal/model"
)

type Target struct{ Path string }
type Result struct {
	Findings   []model.Finding
	Components []model.Component
	Errors     []model.ScanError
	Coverage   model.Coverage
}

// Scanner is the stable plugin boundary. Implementations must be deterministic
// and must never return private-key material as evidence.
type Scanner interface {
	Name() string
	Supports(Target) bool
	Scan(context.Context, Target) Result
}
