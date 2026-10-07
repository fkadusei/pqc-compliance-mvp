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
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/sourcecontext"
	storage "github.com/example/pqcscan/internal/storage/sqlite"
	"github.com/example/pqcscan/internal/supportmatrix"
)

const Version = "0.100.0"

func Run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		usage(out)
		return nil
	}
	if args[0] == "version" {
		fmt.Fprintln(out, Version)
		return nil
	}
	if args[0] == "capabilities" {
		flags := flag.NewFlagSet("capabilities", flag.ContinueOnError)
		flags.SetOutput(errOut)
		format := flags.String("format", "markdown", "markdown or json")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("usage: pqcscan capabilities [--format markdown|json]")
		}
		return supportmatrix.Write(out, *format)
	}
	if args[0] == "tls" {
		return runTLS(ctx, args[1:], out, errOut)
	}
	if args[0] == "policy-evaluate" {
		return runPolicyEvaluate(ctx, args[1:], out, errOut)
	}
	if args[0] == "policy-digest" {
		return runPolicyDigest(args[1:], out, errOut)
	}
	if args[0] == "quantum-evidence" {
		return runQuantumEvidence(ctx, args[1:], out, errOut)
	}
	if args[0] == "npm-reconcile" {
		return runNPMReconcile(ctx, args[1:], out, errOut)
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
	coveragePaths := fs.Bool("coverage-paths", false, "write local opt-in skipped/ignored file identities (may disclose target names)")
	sourceRoles := fs.Bool("source-roles", false, "write local opt-in Go test-source role preview (does not change posture)")
	profilePath := fs.String("policy-profile", "", "explicit local policy profile")
	profileDigest := fs.String("policy-digest", "", "expected canonical policy SHA3-384 digest")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: pqcscan scan [--output DIR] <path>")
	}
	var selection *policyeval.Selection
	if *profilePath != "" || *profileDigest != "" {
		if *profilePath == "" || *profileDigest == "" {
			return errors.New("--policy-profile and --policy-digest must be supplied together")
		}
		if *overwrite || *database != "" {
			return errors.New("selected-policy scans require a new output directory and do not yet support --overwrite or --database")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		body, err := readPolicyInput(*profilePath, policyprofile.MaxProfileBytes)
		if err != nil {
			return err
		}
		selection, err = policyeval.Select(body, *profileDigest, Version, time.Now().UTC())
		if err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(*output, "policy-evaluation.json")); err == nil || !os.IsNotExist(err) {
			return errors.New("policy result already exists or output cannot be inspected")
		}
	}
	*assetID, *assetName, *platform = strings.TrimSpace(*assetID), strings.TrimSpace(*assetName), strings.TrimSpace(*platform)
	*ownerName, *ownerEmail, *ownerTeam = strings.TrimSpace(*ownerName), strings.TrimSpace(*ownerEmail), strings.TrimSpace(*ownerTeam)
	target, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	targetInfo, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}
	if (*coveragePaths || *sourceRoles) && !targetInfo.IsDir() {
		return errors.New("local coverage/source-role options require a repository directory")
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
	coveragePath := filepath.Join(*output, "coverage-paths.json")
	if *coveragePaths && !*overwrite {
		if err := report.RefuseExisting(coveragePath); err != nil {
			return err
		}
	} else if !*coveragePaths {
		if _, err := os.Lstat(coveragePath); err == nil {
			return errors.New("local coverage path detail already exists; choose a new output directory or use --coverage-paths")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	sourceRolePath := filepath.Join(*output, "source-roles.json")
	if *sourceRoles && !*overwrite {
		if err := report.RefuseExisting(sourceRolePath); err != nil {
			return err
		}
	} else if !*sourceRoles {
		if _, err := os.Lstat(sourceRolePath); err == nil {
			return errors.New("local source-role preview already exists; choose a new output directory or use --source-roles")
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	historyStore, err := openHistoryStore(ctx, *database, asset.ID)
	if err != nil {
		return err
	}
	if historyStore != nil {
		defer historyStore.Close()
	}
	scanEngine, err := engine.NewDefault(Version)
	if err != nil {
		return err
	}
	var r model.Report
	var selectedResult policyeval.Result
	if selection != nil {
		r, selectedResult, err = selection.ScanRepository(ctx, engine.RepositoryRequest{Target: target, Asset: asset, CaptureCoveragePaths: *coveragePaths})
	} else {
		r, err = scanEngine.ScanRepository(ctx, engine.RepositoryRequest{Target: target, Asset: asset, CaptureCoveragePaths: *coveragePaths})
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var localRoles *model.LocalSourceRoles
	if *sourceRoles {
		localRoles, err = sourcecontext.AnnotateLocal(&r)
		if err != nil {
			return err
		}
	}
	if err := report.JSON(jp, r); err != nil {
		return err
	}
	if *coveragePaths {
		if r.LocalCoveragePaths == nil || r.LocalCoveragePaths.TotalSkipped != r.Coverage.FilesSkipped ||
			r.LocalCoveragePaths.TotalIgnored != r.Coverage.FilesIgnored {
			return errors.New("local coverage path detail is unavailable or inconsistent")
		}
		if err := report.LocalCoveragePaths(coveragePath, r.LocalCoveragePaths); err != nil {
			return err
		}
	}
	if *sourceRoles {
		if err := report.LocalSourceRoles(sourceRolePath, localRoles); err != nil {
			return err
		}
	}
	if selection != nil {
		err = report.HTMLWithPolicy(hp, r, selectedResult)
	} else {
		err = report.HTML(hp, r)
	}
	if err != nil {
		return err
	}
	if selection != nil {
		if err := policyeval.WriteResult(*output, selectedResult); err != nil {
			return err
		}
		fmt.Fprintf(out, "Selected local policy: %s@%s — %s\nPolicy result: %s\n", selectedResult.ProfileID, selectedResult.ProfileVersion, selectedResult.Outcome, filepath.Join(*output, "policy-evaluation.json"))
	}
	if selection != nil {
		printReportSummaryWithLabel(out, r, jp, hp, "Built-in assessment")
	} else {
		printReportSummary(out, r, jp, hp)
	}
	if *coveragePaths {
		fmt.Fprintf(out, "Local coverage paths (not part of signed report): %s\n", coveragePath)
	}
	if *sourceRoles {
		fmt.Fprintf(out, "Local source roles (not part of signed report or posture): %s\n", sourceRolePath)
	}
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
	scanEngine, err := engine.NewDefault(Version)
	if err != nil {
		return err
	}
	reportValue, err := scanEngine.ScanTLS(ctx, engine.TLSRequest{Target: target, Asset: asset})
	if err != nil {
		return err
	}
	if err := report.JSON(jsonPath, reportValue); err != nil {
		return err
	}
	if err := report.HTML(htmlPath, reportValue); err != nil {
		return err
	}
	printReportSummary(out, reportValue, jsonPath, htmlPath)
	if err := persistReport(ctx, historyStore, reportValue, out); err != nil {
		return err
	}
	return nil
}

func printReportSummary(out io.Writer, reportValue model.Report, jsonPath, htmlPath string) {
	printReportSummaryWithLabel(out, reportValue, jsonPath, htmlPath, "Overall assessment")
}

func printReportSummaryWithLabel(out io.Writer, reportValue model.Report, jsonPath, htmlPath, label string) {
	if reportValue.Assessment != nil {
		fmt.Fprintf(out, "%s: %s — %s\n", label, reportValue.Assessment.Status, reportValue.Assessment.Reason)
	}
	fmt.Fprintf(out, "PQC readiness: %s\n", reportValue.Status)
	if reportValue.Classical != nil {
		fmt.Fprintf(out, "Classical security: %s\n", reportValue.Classical.Status)
	}
	if reportValue.Standards != nil {
		fmt.Fprintf(out, "Standards compliance: %s (%s %s)\n", reportValue.Standards.Status, reportValue.Standards.Profile, reportValue.Standards.Version)
	}
	fmt.Fprintf(out, "Findings: %d\nJSON: %s\nHTML: %s\n", len(reportValue.Findings), jsonPath, htmlPath)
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

func usage(w io.Writer) {
	fmt.Fprintln(w, "Pinned repository policy: pqcscan scan --policy-profile FILE --policy-digest DIGEST --output NEW_DIR <path>")
	fmt.Fprintln(w, "Inspect a policy digest (not approval): pqcscan policy-digest --profile FILE")
	fmt.Fprintln(w, "Local policy preview: pqcscan policy-evaluate --profile FILE --report FILE [--at RFC3339]")
	fmt.Fprintln(w, "Local quantum-evidence review (not readiness approval): pqcscan quantum-evidence --report FILE")
	fmt.Fprintln(w, "Local exact npm request/lock comparison (not installed-state proof): pqcscan npm-reconcile --manifest FILE --lock FILE")
	fmt.Fprintln(w, "Capability reference: pqcscan capabilities [--format markdown|json]")
	fmt.Fprintln(w, "pqcscan - deterministic post-quantum readiness inventory\n\nUsage:\n  pqcscan scan [--output DIR] [--coverage-paths] [--source-roles] [--overwrite] [--database FILE] [asset options] <path>\n  pqcscan tls --endpoint host:port --allow-host host --platform PLATFORM --owner-name NAME --owner-email EMAIL [--database FILE] [--overwrite] [options]\n  pqcscan quantum-evidence --report FILE\n  pqcscan npm-reconcile --manifest FILE --lock FILE\n  pqcscan history list --database FILE [--asset-id ID] [--limit N]\n  pqcscan history show --database FILE --scan-id ID\n  pqcscan history compare --database FILE --baseline SCAN_ID --current SCAN_ID\n  pqcscan history prune --database FILE [--keep N] [--older-than DURATION]\n  pqcscan version")
}
