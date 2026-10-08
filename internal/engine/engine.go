// Package engine orchestrates deterministic scanner collection and report
// construction independently of CLI, persistence, and presentation adapters.
package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/certificate"
	"github.com/example/pqcscan/internal/scanner/manifest"
	"github.com/example/pqcscan/internal/scanner/repository"
	tlsscanner "github.com/example/pqcscan/internal/scanner/tls"
	"github.com/example/pqcscan/internal/suppression"
)

const ReportSchemaVersion = "1.5.0"

// SuppressionLoader is a construction-time authority dependency. The default
// engine never loads target-owned suppression files. A future governed
// snapshot source must be authenticated and independently reviewed.
type SuppressionLoader func(root string, now time.Time) ([]model.Suppression, error)

// Dependencies are the deterministic collection dependencies used by Engine.
// Callers should prefer NewDefault; this form supports tests and future workers.
type Dependencies struct {
	Now                func() time.Time
	RepositoryScanners []scanner.Scanner
	TLSScanner         scanner.Scanner
	LoadSuppressions   SuppressionLoader
	ClassicalPolicy    classical.Policy
}

// Engine is safe for concurrent use when its injected scanners are safe for
// concurrent use. It owns no persistence or report-output side effects.
type Engine struct {
	toolVersion        string
	now                func() time.Time
	repositoryScanners []scanner.Scanner
	tlsScanner         scanner.Scanner
	loadSuppressions   SuppressionLoader
	classicalPolicy    classical.Policy
}

type RepositoryRequest struct {
	Target                   string
	Asset                    model.Asset
	RequireNPMReconciliation bool
	CaptureCoveragePaths     bool
}

type TLSRequest struct {
	Target scanner.Target
	Asset  model.Asset
}

// NewDefault creates the production engine used by CLI and worker adapters.
func NewDefault(toolVersion string) (*Engine, error) {
	db, err := cryptodb.Load()
	if err != nil {
		return nil, err
	}
	return New(toolVersion, Dependencies{
		Now:                time.Now,
		RepositoryScanners: []scanner.Scanner{repository.Scanner{DB: db}, manifest.Scanner{}, certificate.Scanner{}},
		TLSScanner:         tlsscanner.Scanner{},
		LoadSuppressions:   suppression.NoTargetSuppressions,
	})
}

// New creates an engine with explicit dependencies.
func New(toolVersion string, dependencies Dependencies) (*Engine, error) {
	if strings.TrimSpace(toolVersion) == "" {
		return nil, errors.New("engine tool version is required")
	}
	if dependencies.Now == nil {
		return nil, errors.New("engine clock is required")
	}
	classicalPolicy := dependencies.ClassicalPolicy
	if classicalPolicy == nil {
		classicalPolicy = classical.NISTBaseline{}
	}
	return &Engine{
		toolVersion:        toolVersion,
		now:                dependencies.Now,
		repositoryScanners: append([]scanner.Scanner(nil), dependencies.RepositoryScanners...),
		tlsScanner:         dependencies.TLSScanner,
		loadSuppressions:   dependencies.LoadSuppressions,
		classicalPolicy:    classicalPolicy,
	}, nil
}

// ScanRepository inventories a repository and returns a normalized report.
func (engine *Engine) ScanRepository(ctx context.Context, request RepositoryRequest) (model.Report, error) {
	if err := validateRequest(request.Target, request.Asset, "repository"); err != nil {
		return model.Report{}, err
	}
	if len(engine.repositoryScanners) == 0 {
		return model.Report{}, errors.New("repository scanners are not configured")
	}
	if engine.loadSuppressions == nil {
		return model.Report{}, errors.New("repository suppression loader is not configured")
	}

	result, err := engine.collect(ctx, scanner.Target{Path: request.Target, RequireNPMReconciliation: request.RequireNPMReconciliation, CaptureCoveragePaths: request.CaptureCoveragePaths}, engine.repositoryScanners)
	if err != nil {
		return model.Report{}, err
	}
	if request.RequireNPMReconciliation && result.NPMReconciliation == nil {
		return model.Report{}, errors.New("repository npm root-pair reconciliation is unavailable")
	}
	if !request.RequireNPMReconciliation {
		result.NPMReconciliation = nil
	}
	generatedAt, err := engine.generatedAt()
	if err != nil {
		return model.Report{}, err
	}
	request.Asset = cloneAsset(request.Asset)
	request.Asset.LastScanned = generatedAt
	suppressions, err := engine.loadSuppressions(request.Target, generatedAt)
	if err != nil {
		return model.Report{}, err
	}
	result.Findings, suppressions = suppression.Apply(result.Findings, suppressions)

	return engine.report(request.Target, request.Asset, generatedAt, result, suppressions), nil
}

// ScanTLS inventories a single allowlisted endpoint and returns a normalized report.
func (engine *Engine) ScanTLS(ctx context.Context, request TLSRequest) (model.Report, error) {
	if err := validateRequest(request.Target.Endpoint, request.Asset, "tls-endpoint"); err != nil {
		return model.Report{}, err
	}
	if engine.tlsScanner == nil {
		return model.Report{}, errors.New("TLS scanner is not configured")
	}
	if err := ctx.Err(); err != nil {
		return model.Report{}, err
	}
	result := engine.tlsScanner.Scan(ctx, request.Target)
	if err := ctx.Err(); err != nil {
		return model.Report{}, err
	}
	generatedAt, err := engine.generatedAt()
	if err != nil {
		return model.Report{}, err
	}
	request.Asset = cloneAsset(request.Asset)
	request.Asset.LastScanned = generatedAt
	return engine.report(request.Target.Endpoint, request.Asset, generatedAt, result, nil), nil
}

func (engine *Engine) collect(ctx context.Context, target scanner.Target, scanners []scanner.Scanner) (scanner.Result, error) {
	var combined scanner.Result
	for _, candidate := range scanners {
		if err := ctx.Err(); err != nil {
			return scanner.Result{}, err
		}
		if candidate == nil || !candidate.Supports(target) {
			continue
		}
		result := candidate.Scan(ctx, target)
		combined.Findings = append(combined.Findings, result.Findings...)
		combined.Components = append(combined.Components, result.Components...)
		combined.Errors = append(combined.Errors, result.Errors...)
		combined.Coverage = mergeCoverage(combined.Coverage, result.Coverage)
		if target.CaptureCoveragePaths && result.LocalCoveragePaths != nil {
			if combined.LocalCoveragePaths != nil {
				return scanner.Result{}, errors.New("repository scanners returned conflicting local coverage paths")
			}
			combined.LocalCoveragePaths = result.LocalCoveragePaths
		}
		if result.NPMReconciliation != nil {
			if combined.NPMReconciliation != nil {
				return scanner.Result{}, errors.New("repository scanners returned conflicting npm comparison evidence")
			}
			combined.NPMReconciliation = result.NPMReconciliation
		}
	}
	if err := ctx.Err(); err != nil {
		return scanner.Result{}, err
	}
	return combined, nil
}

func (engine *Engine) generatedAt() (time.Time, error) {
	generatedAt := engine.now().UTC()
	if generatedAt.IsZero() {
		return time.Time{}, errors.New("engine clock returned a zero timestamp")
	}
	return generatedAt, nil
}

func (engine *Engine) report(target string, asset model.Asset, generatedAt time.Time, result scanner.Result, suppressions []model.Suppression) model.Report {
	var classicalResult classical.Result
	if contextual, ok := engine.classicalPolicy.(classical.ContextualPolicy); ok {
		classicalResult = contextual.EvaluateAt(result.Findings, result.Coverage, len(result.Errors), classical.EvaluationContext{At: generatedAt})
	} else {
		classicalResult = engine.classicalPolicy.Evaluate(result.Findings, result.Coverage, len(result.Errors))
	}
	classicalResult.Findings = policy.Annotate(classicalResult.Findings)
	status := policy.Evaluate(classicalResult.Findings, result.Coverage, len(result.Errors))
	assessment := policy.Overall(classicalResult.Findings, result.Coverage, len(result.Errors))
	version := ReportSchemaVersion
	if result.NPMReconciliation != nil {
		version = "1.6.0"
	}
	return model.Report{
		Assessment:         &assessment,
		NPMReconciliation:  result.NPMReconciliation,
		SchemaVersion:      version,
		ToolVersion:        engine.toolVersion,
		GeneratedAt:        generatedAt,
		Target:             target,
		Asset:              asset,
		Status:             status,
		Classical:          &classicalResult.Classical,
		Standards:          &classicalResult.Standards,
		Conclusion:         conclusion(asset.Type, result.Findings, result.Errors),
		Summary:            summarize(classicalResult.Findings),
		Findings:           classicalResult.Findings,
		CBOM:               result.Components,
		Coverage:           result.Coverage,
		LocalCoveragePaths: result.LocalCoveragePaths,
		Suppressions:       suppressions,
		Errors:             result.Errors,
	}
}

func validateRequest(target string, asset model.Asset, expectedType string) error {
	if strings.TrimSpace(target) == "" {
		return errors.New("scan target is required")
	}
	if strings.TrimSpace(asset.ID) == "" || strings.TrimSpace(asset.Name) == "" {
		return errors.New("asset ID and name are required")
	}
	if asset.Type != expectedType {
		return fmt.Errorf("asset type must be %q", expectedType)
	}
	return nil
}

func cloneAsset(asset model.Asset) model.Asset {
	if asset.Owner != nil {
		owner := *asset.Owner
		asset.Owner = &owner
	}
	return asset
}

func summarize(findings []model.Finding) map[model.Status]int {
	summary := map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	for _, finding := range findings {
		if !finding.Suppressed {
			summary[finding.Status]++
		}
	}
	return summary
}

func conclusion(assetType string, findings []model.Finding, scanErrors []model.ScanError) string {
	if len(scanErrors) > 0 {
		return "Scan incomplete. Collection errors prevent a readiness conclusion."
	}
	if assetType != "tls-endpoint" {
		return "Readiness is determined from the recognized cryptographic inventory and measured coverage."
	}
	hasCertificateRisk, hasKeyExchangeRisk, hasHybrid := false, false, false
	for _, finding := range findings {
		switch {
		case finding.RuleID == "tls-peer-certificate" && finding.QuantumRisk:
			hasCertificateRisk = true
		case finding.RuleID == "tls-key-exchange" && finding.QuantumRisk:
			hasKeyExchangeRisk = true
		case finding.RuleID == "tls-key-exchange" && finding.Category == "post-quantum":
			hasHybrid = true
		}
	}
	if hasHybrid && hasCertificateRisk {
		return "Hybrid post-quantum key establishment was negotiated, but the certificate chain still uses quantum-vulnerable public-key algorithms. The known vulnerability remains RED."
	}
	if hasHybrid {
		return "Hybrid post-quantum key establishment was negotiated and no quantum-vulnerable certificate finding was observed."
	}
	if hasKeyExchangeRisk || hasCertificateRisk {
		return "The TLS connection relies on quantum-vulnerable key establishment or certificate public-key algorithms."
	}
	return "The TLS handshake completed, but no recognized key-establishment posture was identified."
}

func mergeCoverage(total, next model.Coverage) model.Coverage {
	total.FilesDiscovered += next.FilesDiscovered
	total.FilesScanned += next.FilesScanned
	total.FilesSkipped += next.FilesSkipped
	total.FilesIgnored += next.FilesIgnored
	total.ManifestsDiscovered += next.ManifestsDiscovered
	total.ManifestsAnalyzed += next.ManifestsAnalyzed
	total.ManifestsFailed += next.ManifestsFailed
	total.CertificatesDiscovered += next.CertificatesDiscovered
	total.CertificatesAnalyzed += next.CertificatesAnalyzed
	total.CertificatesIgnored += next.CertificatesIgnored
	total.CertificatesFailed += next.CertificatesFailed
	total.FilesUnsupported += next.FilesUnsupported
	total.FilesFailed += next.FilesFailed
	seen := map[string]bool{}
	for _, extension := range total.UnsupportedExtensions {
		seen[extension] = true
	}
	for _, extension := range next.UnsupportedExtensions {
		if !seen[extension] {
			total.UnsupportedExtensions = append(total.UnsupportedExtensions, extension)
			seen[extension] = true
		}
	}
	return total
}
