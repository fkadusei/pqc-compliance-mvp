package scanner

import (
	"context"
	"github.com/example/pqcscan/internal/model"
	"time"
)

type Target struct {
	Path                     string
	RequireNPMReconciliation bool
	CaptureCoveragePaths     bool
	Endpoint                 string
	ServerName               string
	AllowHosts               []string
	Timeout                  time.Duration
}
type Result struct {
	Findings           []model.Finding
	Components         []model.Component
	Errors             []model.ScanError
	Coverage           model.Coverage
	LocalCoveragePaths *model.LocalCoveragePaths
	NPMReconciliation  *model.NPMReconciliationEvidence
}

// Scanner is the stable plugin boundary. Implementations must be deterministic
// and must never return private-key material as evidence.
type Scanner interface {
	Name() string
	Supports(Target) bool
	Scan(context.Context, Target) Result
}
