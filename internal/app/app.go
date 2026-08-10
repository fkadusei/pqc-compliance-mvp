package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/comparison"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/certificate"
	"github.com/example/pqcscan/internal/scanner/manifest"
	"github.com/example/pqcscan/internal/scanner/repository"
	tlsscanner "github.com/example/pqcscan/internal/scanner/tls"
	storage "github.com/example/pqcscan/internal/storage/sqlite"
	"github.com/example/pqcscan/internal/suppression"
)

const Version = "0.17.0"

func Run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		usage(out)
		return nil
	}
	if args[0] == "version" {
		fmt.Fprintln(out, Version)
		return nil
	}
	if args[0] == "tls" {
		return runTLS(ctx, args[1:], out, errOut)
	}
	if args[0] == "history" {
		return runHistory(ctx, args[1:], out, errOut)
	}
	if args[0] != "scan" {
		usage(errOut)
		return fmt.Errorf("unknown command %q", args[0])
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	output := fs.String("output", "pqcscan-output", "report directory")
	assetID := fs.String("asset-id", "", "stable asset identifier")
	assetName := fs.String("asset-name", "", "human-readable asset name")
	platform := fs.String("platform", "", "asset platform or runtime")
	ownerName := fs.String("owner-name", "", "asset owner name")
	ownerEmail := fs.String("owner-email", "", "asset owner email")
	ownerTeam := fs.String("owner-team", "", "asset owner team")
	database := fs.String("database", "", "optional SQLite scan-history database")
	overwrite := fs.Bool("overwrite", false, "atomically replace existing report files")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: pqcscan scan [--output DIR] <path>")
	}
	*assetID, *assetName, *platform = strings.TrimSpace(*assetID), strings.TrimSpace(*assetName), strings.TrimSpace(*platform)
	*ownerName, *ownerEmail, *ownerTeam = strings.TrimSpace(*ownerName), strings.TrimSpace(*ownerEmail), strings.TrimSpace(*ownerTeam)
	target, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	if _, err = os.Stat(target); err != nil {
		return fmt.Errorf("target: %w", err)
	}
	if err := validateOwner(*ownerName, *ownerEmail, *database != ""); err != nil {
		return err
	}
	if *database != "" && *platform == "" {
		return errors.New("platform is required when persisting repository assets; use --platform")
	}
	if *assetID == "" {
		*assetID = filepath.Base(target)
	}
	if *assetName == "" {
		*assetName = filepath.Base(target)
	}
	asset := model.Asset{ID: *assetID, Name: *assetName, Type: "repository", Platform: *platform}
	if *ownerName != "" || *ownerEmail != "" || *ownerTeam != "" {
		asset.Owner = &model.Owner{Name: *ownerName, Email: *ownerEmail, Team: *ownerTeam}
	}
	jp, hp, err := prepareReportOutput(*output, *overwrite)
	if err != nil {
		return err
	}
	historyStore, err := openHistoryStore(ctx, *database, asset.ID)
	if err != nil {
		return err
	}
	if historyStore != nil {
		defer historyStore.Close()
	}
	db, err := cryptodb.Load()
	if err != nil {
		return err
	}
	scanners := []scanner.Scanner{repository.Scanner{DB: db}, manifest.Scanner{}, certificate.Scanner{}}
	var findings []model.Finding
	var components []model.Component
	var scanErrors []model.ScanError
	var coverage model.Coverage
	for _, s := range scanners {
		t := scanner.Target{Path: target}
		if !s.Supports(t) {
			continue
		}
		r := s.Scan(ctx, t)
		findings = append(findings, r.Findings...)
		components = append(components, r.Components...)
		scanErrors = append(scanErrors, r.Errors...)
		coverage = mergeCoverage(coverage, r.Coverage)
	}
	generatedAt := time.Now().UTC()
	asset.LastScanned = generatedAt
	suppressions, err := suppression.Load(target, generatedAt)
	if err != nil {
		return err
	}
	findings, suppressions = suppression.Apply(findings, suppressions)
	status := policy.Evaluate(findings, coverage, len(scanErrors))
	summary := map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		summary[f.Status]++
	}
	r := model.Report{SchemaVersion: "1.4.0", ToolVersion: Version, GeneratedAt: generatedAt, Target: target, Asset: asset, Status: status, Conclusion: conclusion("repository", findings, scanErrors), Summary: summary, Findings: findings, CBOM: components, Coverage: coverage, Suppressions: suppressions, Errors: scanErrors}
	if err := report.JSON(jp, r); err != nil {
		return err
	}
	if err := report.HTML(hp, r); err != nil {
		return err
	}
	fmt.Fprintf(out, "PQC readiness: %s\nFindings: %d\nJSON: %s\nHTML: %s\n", status, len(findings), jp, hp)
	if err := persistReport(ctx, historyStore, r, out); err != nil {
		return err
	}
	return nil
}

type stringList []string

func (values *stringList) String() string { return fmt.Sprint([]string(*values)) }
func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func runTLS(ctx context.Context, args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(errOut)
	output := fs.String("output", "pqcscan-output", "report directory")
	endpoint := fs.String("endpoint", "", "explicit TLS endpoint as host:port")
	serverName := fs.String("server-name", "", "TLS SNI and certificate verification name")
	timeout := fs.Duration("timeout", 5*time.Second, "network timeout, maximum 30s")
	assetID := fs.String("asset-id", "", "stable asset identifier")
	assetName := fs.String("asset-name", "", "human-readable asset name")
	platform := fs.String("platform", "", "asset platform or runtime")
	ownerName := fs.String("owner-name", "", "asset owner name")
	ownerEmail := fs.String("owner-email", "", "asset owner email")
	ownerTeam := fs.String("owner-team", "", "asset owner team")
	database := fs.String("database", "", "optional SQLite scan-history database")
	overwrite := fs.Bool("overwrite", false, "atomically replace existing report files")
	var allowHosts stringList
	fs.Var(&allowHosts, "allow-host", "exact permitted hostname; repeat for multiple hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *endpoint == "" {
		return errors.New("usage: pqcscan tls --endpoint host:port --allow-host host [options]")
	}
	*assetID, *assetName, *platform = strings.TrimSpace(*assetID), strings.TrimSpace(*assetName), strings.TrimSpace(*platform)
	*ownerName, *ownerEmail, *ownerTeam = strings.TrimSpace(*ownerName), strings.TrimSpace(*ownerEmail), strings.TrimSpace(*ownerTeam)
	if err := validateOwner(*ownerName, *ownerEmail, true); err != nil {
		return err
	}
	if *platform == "" {
		return errors.New("platform is required for TLS assets; use --platform")
	}
	if *assetID == "" {
		*assetID = *endpoint
	}
	if *assetName == "" {
		*assetName = *endpoint
	}
	asset := model.Asset{ID: *assetID, Name: *assetName, Type: "tls-endpoint", Platform: *platform}
	if *ownerName != "" || *ownerEmail != "" || *ownerTeam != "" {
		asset.Owner = &model.Owner{Name: *ownerName, Email: *ownerEmail, Team: *ownerTeam}
	}
	jsonPath, htmlPath, err := prepareReportOutput(*output, *overwrite)
	if err != nil {
		return err
	}
	historyStore, err := openHistoryStore(ctx, *database, asset.ID)
	if err != nil {
		return err
	}
	if historyStore != nil {
		defer historyStore.Close()
	}
	target := scanner.Target{Endpoint: *endpoint, ServerName: *serverName, AllowHosts: allowHosts, Timeout: *timeout}
	result := (tlsscanner.Scanner{}).Scan(ctx, target)
	status := policy.Evaluate(result.Findings, result.Coverage, len(result.Errors))
	summary := map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	for _, finding := range result.Findings {
		summary[finding.Status]++
	}
	generatedAt := time.Now().UTC()
	asset.LastScanned = generatedAt
	reportValue := model.Report{SchemaVersion: "1.4.0", ToolVersion: Version, GeneratedAt: generatedAt, Target: *endpoint, Asset: asset, Status: status, Conclusion: conclusion("tls-endpoint", result.Findings, result.Errors), Summary: summary, Findings: result.Findings, CBOM: result.Components, Coverage: result.Coverage, Errors: result.Errors}
	if err := report.JSON(jsonPath, reportValue); err != nil {
		return err
	}
	if err := report.HTML(htmlPath, reportValue); err != nil {
		return err
	}
	fmt.Fprintf(out, "PQC readiness: %s\nFindings: %d\nJSON: %s\nHTML: %s\n", status, len(result.Findings), jsonPath, htmlPath)
	if err := persistReport(ctx, historyStore, reportValue, out); err != nil {
		return err
	}
	return nil
}

func persistReport(ctx context.Context, store *storage.Store, reportValue model.Report, out io.Writer) error {
	if store == nil {
		return nil
	}
	scanID, err := store.SaveReport(ctx, reportValue)
	if err != nil {
		return fmt.Errorf("save scan history: %w", err)
	}
	fmt.Fprintf(out, "History scan ID: %s\nDatabase: %s\n", scanID, store.Path())
	return nil
}

func prepareReportOutput(output string, overwrite bool) (string, string, error) {
	if err := report.EnsureDir(output); err != nil {
		return "", "", err
	}
	jsonPath, htmlPath := filepath.Join(output, "report.json"), filepath.Join(output, "report.html")
	if !overwrite {
		if err := report.RefuseExisting(jsonPath, htmlPath); err != nil {
			return "", "", err
		}
	}
	return jsonPath, htmlPath, nil
}

func openHistoryStore(ctx context.Context, database, assetID string) (*storage.Store, error) {
	if database == "" {
		return nil, nil
	}
	store, err := storage.Open(database)
	if err != nil {
		return nil, err
	}
	if err := store.ValidateAssetIdentity(ctx, assetID); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

func runHistory(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pqcscan history <list|show|prune> --database FILE")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("history list", flag.ContinueOnError)
		fs.SetOutput(errOut)
		database := fs.String("database", "", "SQLite scan-history database")
		assetID := fs.String("asset-id", "", "filter by asset identifier")
		limit := fs.Int("limit", 20, "maximum scans to return (1-1000)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *database == "" {
			return errors.New("usage: pqcscan history list --database FILE [--asset-id ID] [--limit N]")
		}
		store, err := storage.OpenExisting(*database)
		if err != nil {
			return err
		}
		defer store.Close()
		scans, err := store.ListScans(ctx, *assetID, *limit)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(scans)
	case "show":
		fs := flag.NewFlagSet("history show", flag.ContinueOnError)
		fs.SetOutput(errOut)
		database := fs.String("database", "", "SQLite scan-history database")
		scanID := fs.String("scan-id", "", "stored scan identifier")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *database == "" || *scanID == "" {
			return errors.New("usage: pqcscan history show --database FILE --scan-id ID")
		}
		store, err := storage.OpenExisting(*database)
		if err != nil {
			return err
		}
		defer store.Close()
		reportValue, err := store.GetReport(ctx, *scanID)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(reportValue)
	case "prune":
		fs := flag.NewFlagSet("history prune", flag.ContinueOnError)
		fs.SetOutput(errOut)
		database := fs.String("database", "", "SQLite scan-history database")
		keep := fs.Int("keep", 0, "retain newest N scans per asset; 0 disables")
		olderThan := fs.Duration("older-than", 0, "delete scans older than this duration; 0 disables")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *database == "" {
			return errors.New("usage: pqcscan history prune --database FILE [--keep N] [--older-than DURATION]")
		}
		if *keep < 0 || *olderThan < 0 {
			return errors.New("retention values must not be negative")
		}
		if *keep == 0 && *olderThan == 0 {
			return errors.New("provide --keep, --older-than, or both")
		}
		retention := storage.Retention{MaxScansPerAsset: *keep}
		if *olderThan > 0 {
			retention.OlderThan = time.Now().UTC().Add(-*olderThan)
		}
		store, err := storage.OpenExisting(*database)
		if err != nil {
			return err
		}
		defer store.Close()
		deleted, err := store.Prune(ctx, retention)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Deleted scans: %d\n", deleted)
		return nil
	case "compare":
		fs := flag.NewFlagSet("history compare", flag.ContinueOnError)
		fs.SetOutput(errOut)
		database := fs.String("database", "", "SQLite scan-history database")
		baselineID := fs.String("baseline", "", "baseline scan identifier")
		currentID := fs.String("current", "", "current scan identifier")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *database == "" || *baselineID == "" || *currentID == "" {
			return errors.New("usage: pqcscan history compare --database FILE --baseline SCAN_ID --current SCAN_ID")
		}
		if *baselineID == *currentID {
			return errors.New("baseline and current scan IDs must differ")
		}
		store, err := storage.OpenExisting(*database)
		if err != nil {
			return err
		}
		defer store.Close()
		baseline, err := store.GetReport(ctx, *baselineID)
		if err != nil {
			return fmt.Errorf("baseline: %w", err)
		}
		current, err := store.GetReport(ctx, *currentID)
		if err != nil {
			return fmt.Errorf("current: %w", err)
		}
		result, err := comparison.Reports(*baselineID, baseline, *currentID, current)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	default:
		return fmt.Errorf("unknown history command %q", args[0])
	}
}

func validateOwner(name, email string, required bool) error {
	name, email = strings.TrimSpace(name), strings.TrimSpace(email)
	if required && (name == "" || email == "") {
		return errors.New("asset owner is required; provide both --owner-name and --owner-email")
	}
	if (name == "") != (email == "") {
		return errors.New("asset owner must include both --owner-name and --owner-email")
	}
	if email != "" {
		address, err := mail.ParseAddress(email)
		if err != nil {
			return fmt.Errorf("owner-email: %w", err)
		}
		if address.Address != email || address.Name != "" {
			return errors.New("owner-email must be a plain email address without a display name")
		}
	}
	return nil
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
		return "Hybrid post-quantum key establishment was negotiated, but the certificate chain still uses quantum-vulnerable public-key algorithms. This is a transitional posture."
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

func usage(w io.Writer) {
	fmt.Fprintln(w, "pqcscan - deterministic post-quantum readiness inventory\n\nUsage:\n  pqcscan scan [--output DIR] [--overwrite] [--database FILE] [asset options] <path>\n  pqcscan tls --endpoint host:port --allow-host host --platform PLATFORM --owner-name NAME --owner-email EMAIL [--database FILE] [--overwrite] [options]\n  pqcscan history list --database FILE [--asset-id ID] [--limit N]\n  pqcscan history show --database FILE --scan-id ID\n  pqcscan history compare --database FILE --baseline SCAN_ID --current SCAN_ID\n  pqcscan history prune --database FILE [--keep N] [--older-than DURATION]\n  pqcscan version")
}
