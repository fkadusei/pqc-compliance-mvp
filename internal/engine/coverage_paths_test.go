package engine

import (
	"context"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

func TestLocalCoveragePathsRequireExplicitEngineCapture(t *testing.T) {
	detail := &model.LocalCoveragePaths{SchemaVersion: model.LocalCoveragePathsSchemaVersion, Scope: model.LocalCoveragePathsScope,
		TotalSkipped: 1, TotalIgnored: 1, Entries: []model.LocalCoveragePath{{Path: "README.md", Kind: model.LocalCoverageIgnored}}}
	collector := fakeScanner{name: "source", supports: true, scan: func(context.Context, scanner.Target) scanner.Result {
		return scanner.Result{Coverage: model.Coverage{FilesDiscovered: 2, FilesScanned: 1, FilesSkipped: 1, FilesIgnored: 1}, LocalCoveragePaths: detail}
	}}
	e, err := New("test", Dependencies{Now: func() time.Time { return time.Now().UTC() },
		RepositoryScanners: []scanner.Scanner{collector},
		LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	req := RepositoryRequest{Target: "fixture", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}}
	r, err := e.ScanRepository(context.Background(), req)
	if err != nil || r.LocalCoveragePaths != nil {
		t.Fatal("normal engine report retained opt-in local paths")
	}
	req.CaptureCoveragePaths = true
	r, err = e.ScanRepository(context.Background(), req)
	if err != nil || r.LocalCoveragePaths != detail {
		t.Fatal("opt-in engine report lost local coverage path detail")
	}

	conflict, err := New("test", Dependencies{Now: func() time.Time { return time.Now().UTC() },
		RepositoryScanners: []scanner.Scanner{collector, collector},
		LoadSuppressions:   func(string, time.Time) ([]model.Suppression, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conflict.ScanRepository(context.Background(), req); err == nil {
		t.Fatal("multiple scanner path-detail sources were combined ambiguously")
	}
}
