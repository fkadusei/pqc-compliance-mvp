package suppression

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func TestLoadAndApply(t *testing.T) {
	root := t.TempDir()
	doc := `{"version":1,"suppressions":[{"id":"metadata-rsa","rule_id":"rsa","path":"package.json","owner":"Security","justification":"Description only","expires":"2030-01-01"}]}`
	if err := os.WriteFile(filepath.Join(root, Filename), []byte(doc), 0644); err != nil {
		t.Fatal(err)
	}
	suppressions, err := Load(root, time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	findings, suppressions := Apply([]model.Finding{{RuleID: "rsa", Location: model.Location{File: "package.json", Line: 2}}}, suppressions)
	if !findings[0].Suppressed || findings[0].SuppressionID != "metadata-rsa" || !suppressions[0].Used {
		t.Fatalf("suppression not applied: findings=%+v suppressions=%+v", findings, suppressions)
	}
}

func TestExpiredSuppressionRejected(t *testing.T) {
	root := t.TempDir()
	doc := `{"version":1,"suppressions":[{"id":"old","rule_id":"rsa","path":"a.go","owner":"Security","justification":"Temporary","expires":"2020-01-01"}]}`
	if err := os.WriteFile(filepath.Join(root, Filename), []byte(doc), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, time.Date(2026, 8, 9, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expected expired suppression to be rejected")
	}
}

func TestPrivateKeyFindingCannotBeSuppressed(t *testing.T) {
	finding := model.Finding{RuleID: "rsa-private-key-marker", Category: "sensitive-key-material", Location: model.Location{File: "secret.pem", Line: 1}}
	s := model.Suppression{ID: "unsafe", RuleID: finding.RuleID, Path: finding.Location.File}
	findings, suppressions := Apply([]model.Finding{finding}, []model.Suppression{s})
	if findings[0].Suppressed || suppressions[0].Used {
		t.Fatal("private-key finding was suppressed")
	}
}
