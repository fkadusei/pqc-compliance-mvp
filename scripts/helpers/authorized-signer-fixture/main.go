package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/dispatch"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/storage/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const fixtureDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "authorized signer fixture failed")
		os.Exit(1)
	}
	fmt.Println("authorized_signer_fixture_ready")
}

func run() error {
	organizationID := flag.String("organization", "", "governed organization")
	collectorID := flag.String("collector", "", "authenticated collector")
	fixtureID := flag.String("fixture-id", "", "unique governed fixture identity")
	outputPath := flag.String("output", "", "private authority output path")
	flag.Parse()
	if flag.NArg() != 0 || *organizationID == "" || *collectorID == "" || *fixtureID == "" || !filepath.IsAbs(*outputPath) {
		return errors.New("invalid fixture arguments")
	}
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_APP_DSN"))
	if dsn == "" {
		return errors.New("fixture database unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return errors.New("fixture database unavailable")
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("fixture database unavailable")
	}
	store, err := postgres.New(db)
	if err != nil {
		return errors.New("fixture store unavailable")
	}

	configuredAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	expiresAt := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	profile := policyprofile.Profile{
		SchemaVersion: policyprofile.SchemaVersion,
		ID:            *organizationID + ".signer-recovery-baseline",
		Version:       "2026.1",
		Name:          "Signer recovery fixture baseline",
		Description:   "Deterministic local authority for the no-provider signer recovery drill.",
		Issuer: policyprofile.Issuer{ID: *organizationID, Name: "Signer Recovery Fixture",
			Type: policyprofile.AuthorityOrganization},
		Mode:        policyprofile.ModeEnforced,
		EffectiveAt: configuredAt,
		ExpiresAt:   &expiresAt,
		Source: policyprofile.Source{Title: "Signer Recovery Fixture", URI: "urn:pqcscan:local:signer-recovery",
			PublishedAt: configuredAt},
		Compatibility: policyprofile.Compatibility{EngineVersions: []string{"0.39.0"},
			JobSchemaVersions: []string{execution.JobSchemaVersion}, ReportSchemaVersions: []string{"1.4.0"},
			RulesetDigests: []string{fixtureDigest}},
		Rules: []policyprofile.Rule{{ID: "rsa-minimum", Title: "RSA minimum strength", Reference: "LOCAL-SIGNER-1",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072},
			Violation:   model.ComplianceDisallowed}},
	}
	actorID := "signer-recovery-admin"
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: *organizationID, Name: "Service Traffic Qualification"}); err != nil {
		return errors.New("fixture organization unavailable")
	}
	if _, err := store.RegisterPolicyProfile(ctx, *organizationID, actorID, profile); err != nil {
		return errors.New("fixture policy unavailable")
	}
	asset := execution.AssetContext{ID: *fixtureID, Name: "Signer Recovery Repository",
		Type: "repository", Platform: "Local Evaluation", Owner: execution.OwnerSnapshot{DirectoryID: "owner-signer-recovery",
			Name: "Local Security Owner", Email: "security-owner@example.invalid", Team: "Platform Security"}}
	if err := store.UpsertAsset(ctx, *organizationID, actorID, asset); err != nil {
		return errors.New("fixture asset unavailable")
	}
	config := dispatch.Config{SchemaVersion: dispatch.ConfigSchemaVersion, AssetID: asset.ID, Version: 1, Enabled: true,
		Repository: dispatch.RepositoryAuthority{IntegrationID: "github-local", RepositoryID: "example/" + *fixtureID, Ref: "refs/heads/main"},
		Policy:     dispatch.PolicySelection{ProfileID: profile.ID, ProfileVersion: profile.Version},
		Ruleset:    execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: fixtureDigest},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: "0.39.0", ReportSchemaVersion: "1.4.0", DeadlineSeconds: 900}
	if _, err := store.RegisterDiscoveryDispatchConfig(ctx, *organizationID, actorID, config); err != nil {
		return errors.New("fixture dispatch unavailable")
	}
	lifecycle := discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: asset.ID, Version: 1,
		SourceKind: discovery.SourceRepositoryCollector, IntegrationID: "github-local", ScopeID: *fixtureID + "-main",
		CadenceSeconds: 60, StaleAfterSeconds: 120, MissingAfterSeconds: 360}
	if _, err := store.RegisterDiscoveryLifecycleConfig(ctx, *organizationID, actorID, lifecycle); err != nil {
		return errors.New("fixture lifecycle unavailable")
	}
	authority, err := store.LeaseNextCollectorRun(ctx, *organizationID, *collectorID, time.Now().UTC())
	if err != nil {
		return errors.New("fixture run authority unavailable")
	}
	encoded, err := json.Marshal(authority)
	if err != nil {
		return errors.New("fixture authority unavailable")
	}
	return writePrivateFile(*outputPath, encoded)
}

func writePrivateFile(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errors.New("fixture output already exists")
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("fixture output directory unsafe")
	}
	temporary, err := os.CreateTemp(parent, ".authority-*")
	if err != nil {
		return errors.New("fixture output unavailable")
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return errors.New("fixture output unavailable")
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return errors.New("fixture output unavailable")
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return errors.New("fixture output unavailable")
	}
	if err := temporary.Close(); err != nil {
		return errors.New("fixture output unavailable")
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return errors.New("fixture output unavailable")
	}
	return nil
}
