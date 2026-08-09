package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"time"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/certificate"
	"github.com/example/pqcscan/internal/scanner/repository"
	tlsscanner "github.com/example/pqcscan/internal/scanner/tls"
	"github.com/example/pqcscan/internal/suppression"
)

const Version = "0.14.1"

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
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: pqcscan scan [--output DIR] <path>")
	}
	target, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	if _, err = os.Stat(target); err != nil {
		return fmt.Errorf("target: %w", err)
	}
	if err := validateOwner(*ownerName, *ownerEmail, false); err != nil {
		return err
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
	db, err := cryptodb.Load()
	if err != nil {
		return err
	}
	scanners := []scanner.Scanner{repository.Scanner{DB: db}, certificate.Scanner{}}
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
	if err := report.EnsureDir(*output); err != nil {
		return err
	}
	jp, hp := filepath.Join(*output, "report.json"), filepath.Join(*output, "report.html")
	if err := report.JSON(jp, r); err != nil {
		return err
	}
	if err := report.HTML(hp, r); err != nil {
		return err
	}
	fmt.Fprintf(out, "PQC readiness: %s\nFindings: %d\nJSON: %s\nHTML: %s\n", status, len(findings), jp, hp)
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
	var allowHosts stringList
	fs.Var(&allowHosts, "allow-host", "exact permitted hostname; repeat for multiple hosts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *endpoint == "" {
		return errors.New("usage: pqcscan tls --endpoint host:port --allow-host host [options]")
	}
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
	if err := report.EnsureDir(*output); err != nil {
		return err
	}
	jsonPath, htmlPath := filepath.Join(*output, "report.json"), filepath.Join(*output, "report.html")
	if err := report.JSON(jsonPath, reportValue); err != nil {
		return err
	}
	if err := report.HTML(htmlPath, reportValue); err != nil {
		return err
	}
	fmt.Fprintf(out, "PQC readiness: %s\nFindings: %d\nJSON: %s\nHTML: %s\n", status, len(result.Findings), jsonPath, htmlPath)
	return nil
}

func validateOwner(name, email string, required bool) error {
	if required && (name == "" || email == "") {
		return errors.New("asset owner is required; provide both --owner-name and --owner-email")
	}
	if (name == "") != (email == "") {
		return errors.New("asset owner must include both --owner-name and --owner-email")
	}
	if email != "" {
		if _, err := mail.ParseAddress(email); err != nil {
			return fmt.Errorf("owner-email: %w", err)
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
	fmt.Fprintln(w, "pqcscan - deterministic post-quantum readiness inventory\n\nUsage:\n  pqcscan scan [--output DIR] [--asset-id ID] [--asset-name NAME] [--platform PLATFORM] [--owner-name NAME --owner-email EMAIL] [--owner-team TEAM] <path>\n  pqcscan tls --endpoint host:port --allow-host host --platform PLATFORM --owner-name NAME --owner-email EMAIL [--server-name name] [--timeout 5s] [--output DIR]\n  pqcscan version")
}
