package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

type fakeScanner struct {
	name     string
	supports bool
	scan     func(context.Context, scanner.Target) scanner.Result
}

type contextualPolicyRecorder struct {
	legacyCalls     int
	contextualCalls int
	at              time.Time
}

func (recorder *contextualPolicyRecorder) Evaluate(findings []model.Finding, _ model.Coverage, _ int) classical.Result {
	recorder.legacyCalls++
	return classical.Result{Findings: findings}
}

func (recorder *contextualPolicyRecorder) EvaluateAt(findings []model.Finding, _ model.Coverage, _ int, context classical.EvaluationContext) classical.Result {
	recorder.contextualCalls++
	recorder.at = context.At
	return classical.Result{Findings: findings}
}

func (fake fakeScanner) Name() string                 { return fake.name }
func (fake fakeScanner) Supports(scanner.Target) bool { return fake.supports }
func (fake fakeScanner) Scan(ctx context.Context, target scanner.Target) scanner.Result {
	return fake.scan(ctx, target)
}

func TestEngineCallsContextualClassicalPolicyOnceWithReportTime(t *testing.T) {
	generatedAt := time.Date(2026, 8, 14, 12, 30, 0, 0, time.UTC)
	recorder := &contextualPolicyRecorder{}
	collector := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
		return scanner.Result{Coverage: model.Coverage{FilesScanned: 1}}
	}}
	instance, err := New("test", Dependencies{
		Now:                func() time.Time { return generatedAt },
		RepositoryScanners: []scanner.Scanner{collector},
		LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil },
		ClassicalPolicy:    recorder,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := instance.ScanRepository(context.Background(), RepositoryRequest{Target: "/work/repository", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}}); err != nil {
		t.Fatal(err)
	}
	if recorder.legacyCalls != 0 || recorder.contextualCalls != 1 || !recorder.at.Equal(generatedAt) {
		t.Fatalf("policy calls legacy=%d contextual=%d at=%s", recorder.legacyCalls, recorder.contextualCalls, recorder.at)
	}
}

func TestRepositoryReportContract(t *testing.T) {
	generatedAt := time.Date(2026, 8, 10, 12, 30, 0, 0, time.FixedZone("EDT", -4*60*60))
	owner := &model.Owner{Name: "Felix Adusei", Email: "felix@example.com", Team: "Security"}
	risk := model.Finding{ID: "risk", RuleID: "rsa", RuleVersion: "1", Scanner: "source", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Location: model.Location{File: "main.go", Line: 7}}
	safe := model.Finding{ID: "safe", RuleID: "aes-gcm", RuleVersion: "1", Scanner: "source", Category: "symmetric", Algorithm: "AES-GCM", Status: model.Green, Location: model.Location{File: "crypto.go", Line: 4}}
	first := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
		return scanner.Result{
			Findings:   []model.Finding{risk},
			Components: []model.Component{{Name: "crypto", Type: "library", Path: "go.mod"}},
			Coverage:   model.Coverage{FilesDiscovered: 1, FilesScanned: 1, UnsupportedExtensions: []string{".bin"}},
		}
	}}
	second := fakeScanner{name: "manifest", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
		return scanner.Result{
			Findings:   []model.Finding{safe},
			Components: []model.Component{{Name: "openssl", Type: "dependency", Path: "go.mod"}},
			Coverage:   model.Coverage{FilesDiscovered: 1, FilesScanned: 1, UnsupportedExtensions: []string{".bin", ".dat"}},
		}
	}}
	skippedCalled := false
	skipped := fakeScanner{name: "skipped", supports: false, scan: func(context.Context, scanner.Target) scanner.Result {
		skippedCalled = true
		return scanner.Result{}
	}}
	loadCalled := false
	instance, err := New("test-version", Dependencies{
		Now:                func() time.Time { return generatedAt },
		RepositoryScanners: []scanner.Scanner{first, skipped, second},
		LoadSuppressions: func(root string, now time.Time) ([]model.Suppression, error) {
			loadCalled = true
			if root != "/work/repository" || !now.Equal(generatedAt.UTC()) {
				t.Fatalf("unexpected suppression inputs: %q %s", root, now)
			}
			return []model.Suppression{{ID: "accepted-risk", RuleID: "rsa", Path: "main.go", Line: 7, Owner: "Security", Justification: "fixture", Expires: "2027-01-01"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	asset := model.Asset{ID: "identity", Name: "Identity Service", Type: "repository", Platform: "Go", Owner: owner}
	report, err := instance.ScanRepository(context.Background(), RepositoryRequest{Target: "/work/repository", Asset: asset})
	if err != nil {
		t.Fatal(err)
	}
	if skippedCalled || !loadCalled {
		t.Fatalf("scanner/loader routing mismatch: skipped=%v loaded=%v", skippedCalled, loadCalled)
	}
	if !asset.LastScanned.IsZero() {
		t.Fatal("engine mutated the caller's asset")
	}
	if report.Asset.Owner == owner {
		t.Fatal("report retained the caller's mutable owner pointer")
	}
	risk.Suppressed = true
	risk.SuppressionID = "accepted-risk"
	risk.Classical = &model.ClassicalAssessment{Status: model.Gray, Reason: "The available evidence does not establish all classical-security parameters.", Operation: model.OperationUnknown, OperationConfidence: "LOW"}
	risk.Standards = []model.StandardAssessment{{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.5.0", Status: model.ComplianceReviewRequired, Reference: "NIST SP 800-131A Rev. 2", Reason: risk.Classical.Reason}}
	risk.Parameters = &model.CryptographicParameters{Operation: model.OperationUnknown, OperationConfidence: "LOW"}
	safe.Classical = &model.ClassicalAssessment{Status: model.Gray, Reason: "AES-GCM was recognized, but key strength, nonce uniqueness and tag verification are not fully established by this observation.", Operation: model.OperationEncryption, OperationConfidence: "MEDIUM"}
	safe.Standards = []model.StandardAssessment{{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.5.0", Status: model.ComplianceReviewRequired, Reference: "NIST SP 800-38D", Reason: safe.Classical.Reason}}
	safe.Parameters = &model.CryptographicParameters{CipherMode: "GCM", Operation: model.OperationEncryption, OperationConfidence: "MEDIUM"}
	expectedSuppressions := []model.Suppression{{ID: "accepted-risk", RuleID: "rsa", Path: "main.go", Line: 7, Owner: "Security", Justification: "fixture", Expires: "2027-01-01", Used: true}}
	classicalPosture := &model.ClassicalPosture{Status: model.Gray, Conclusion: "Classical posture is incomplete because parameters, coverage, or collection results are insufficient.", Summary: map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 1}}
	standardsPosture := &model.StandardsPosture{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.5.0", Status: model.Gray, Conclusion: "Standards compliance requires additional parameters or complete collection coverage.", Summary: map[model.ComplianceStatus]int{model.ComplianceDisallowed: 0, model.ComplianceDeprecated: 0, model.ComplianceLegacyUse: 0, model.ComplianceAcceptable: 0, model.ComplianceReviewRequired: 1, model.ComplianceNotApplicable: 0}}
	expected := model.Report{
		SchemaVersion: ReportSchemaVersion,
		ToolVersion:   "test-version",
		GeneratedAt:   generatedAt.UTC(),
		Target:        "/work/repository",
		Asset:         model.Asset{ID: "identity", Name: "Identity Service", Type: "repository", Platform: "Go", LastScanned: generatedAt.UTC(), Owner: owner},
		Status:        model.Gray,
		Classical:     classicalPosture,
		Standards:     standardsPosture,
		Conclusion:    "Readiness is determined from the recognized cryptographic inventory and measured coverage.",
		Summary:       map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 1},
		Findings:      []model.Finding{risk, safe},
		CBOM:          []model.Component{{Name: "crypto", Type: "library", Path: "go.mod"}, {Name: "openssl", Type: "dependency", Path: "go.mod"}},
		Coverage:      model.Coverage{FilesDiscovered: 2, FilesScanned: 2, UnsupportedExtensions: []string{".bin", ".dat"}},
		Suppressions:  expectedSuppressions,
	}
	safe.Status = model.Gray
	expected.Findings[1].Status = model.Gray
	expected.Findings[0].Assessment = &model.Assessment{Version: "evidence-assessment-v2", Status: model.Red, Reason: "The observed public-key construction is vulnerable to quantum attack; migration is required."}
	expected.Findings[1].Assessment = &model.Assessment{Version: "evidence-assessment-v2", Status: model.Gray, Reason: safe.Classical.Reason}
	expected.Assessment = &model.Assessment{Version: "evidence-assessment-v2", Status: model.Gray, Reason: "Readiness is not established. Required quantum-security evidence is not available; review observations and coverage."}
	if !reflect.DeepEqual(report, expected) {
		t.Fatalf("report contract changed\ngot:  %#v\nwant: %#v", report, expected)
	}
}

func TestTLSReportExplainsHybridTransition(t *testing.T) {
	generatedAt := time.Date(2026, 8, 10, 16, 0, 0, 0, time.UTC)
	tlsScanner := fakeScanner{name: "tls", supports: true, scan: func(_ context.Context, target scanner.Target) scanner.Result {
		if target.Endpoint != "example.com:443" || target.ServerName != "example.com" {
			t.Fatalf("unexpected TLS target: %+v", target)
		}
		return scanner.Result{
			Findings: []model.Finding{
				{ID: "hybrid", RuleID: "tls-key-exchange", Category: "post-quantum", Status: model.Green},
				{ID: "certificate", RuleID: "tls-peer-certificate", Category: "asymmetric", QuantumRisk: true, Status: model.Red},
			},
			Coverage: model.Coverage{FilesScanned: 1},
		}
	}}
	instance, err := New("test-version", Dependencies{Now: func() time.Time { return generatedAt }, TLSScanner: tlsScanner})
	if err != nil {
		t.Fatal(err)
	}
	report, err := instance.ScanTLS(context.Background(), TLSRequest{
		Target: scanner.Target{Endpoint: "example.com:443", ServerName: "example.com"},
		Asset:  model.Asset{ID: "example", Name: "Example", Type: "tls-endpoint"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != model.Red || report.Summary[model.Gray] != 1 || report.Summary[model.Red] != 1 {
		t.Fatalf("unexpected TLS policy result: %+v", report)
	}
	if !strings.Contains(report.Conclusion, "Hybrid post-quantum") || !strings.Contains(report.Conclusion, "known vulnerability remains RED") {
		t.Fatalf("unexpected TLS conclusion: %q", report.Conclusion)
	}
}

func TestCollectionErrorsProduceIncompleteReport(t *testing.T) {
	collector := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
		return scanner.Result{Errors: []model.ScanError{{Scanner: "source", Target: "broken.go", Message: "permission denied"}}, Coverage: model.Coverage{FilesDiscovered: 1, FilesFailed: 1}}
	}}
	instance, err := New("test-version", Dependencies{
		Now:                func() time.Time { return time.Date(2026, 8, 10, 0, 0, 0, 0, time.UTC) },
		RepositoryScanners: []scanner.Scanner{collector},
		LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := instance.ScanRepository(context.Background(), RepositoryRequest{Target: "/work/repository", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != model.Gray || len(report.Errors) != 1 || !strings.Contains(report.Conclusion, "Scan incomplete") {
		t.Fatalf("collection error was not preserved: %+v", report)
	}
}

func TestCancellationIsTerminal(t *testing.T) {
	t.Run("before collection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		called := false
		collector := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
			called = true
			return scanner.Result{}
		}}
		instance, err := New("test-version", Dependencies{
			Now:                time.Now,
			RepositoryScanners: []scanner.Scanner{collector},
			LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = instance.ScanRepository(ctx, RepositoryRequest{Target: "/work/repository", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}})
		if !errors.Is(err, context.Canceled) || called {
			t.Fatalf("expected cancellation before collection, got err=%v called=%v", err, called)
		}
	})

	t.Run("during collection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		collector := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
			cancel()
			return scanner.Result{Findings: []model.Finding{{ID: "partial", Status: model.Red}}}
		}}
		instance, err := New("test-version", Dependencies{
			Now:                time.Now,
			RepositoryScanners: []scanner.Scanner{collector},
			LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		report, err := instance.ScanRepository(ctx, RepositoryRequest{Target: "/work/repository", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}})
		if !errors.Is(err, context.Canceled) || report.SchemaVersion != "" {
			t.Fatalf("cancelled partial result must not become a report, got err=%v report=%+v", err, report)
		}
	})
}

func TestSuppressionFailureIsReturned(t *testing.T) {
	instance, err := New("test-version", Dependencies{
		Now:                time.Now,
		RepositoryScanners: []scanner.Scanner{fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result { return scanner.Result{} }}},
		LoadSuppressions: func(string, time.Time) ([]model.Suppression, error) {
			return nil, errors.New("invalid suppression document")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = instance.ScanRepository(context.Background(), RepositoryRequest{Target: "/work/repository", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}})
	if err == nil || !strings.Contains(err.Error(), "invalid suppression") {
		t.Fatalf("expected suppression failure, got %v", err)
	}
}

func TestEngineRejectsInvalidConfigurationAndRequests(t *testing.T) {
	if _, err := New("", Dependencies{Now: time.Now}); err == nil {
		t.Fatal("expected missing version error")
	}
	if _, err := New("test", Dependencies{}); err == nil {
		t.Fatal("expected missing clock error")
	}
	instance, err := New("test", Dependencies{Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := instance.ScanRepository(context.Background(), RepositoryRequest{Target: "/work", Asset: model.Asset{ID: "asset", Name: "Asset", Type: "tls-endpoint"}}); err == nil {
		t.Fatal("expected asset type error")
	}
	if _, err := instance.ScanTLS(context.Background(), TLSRequest{Target: scanner.Target{Endpoint: "example.com:443"}, Asset: model.Asset{ID: "asset", Name: "Asset", Type: "tls-endpoint"}}); err == nil {
		t.Fatal("expected missing TLS scanner error")
	}
}
