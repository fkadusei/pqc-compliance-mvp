package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryruntime"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type probeStatus struct {
	Running  bool `json:"running"`
	Ready    bool `json:"ready"`
	Failures int  `json:"consecutive_failures"`
}

func main() {
	var statusPath, handoffRoot, organizationID string
	flag.StringVar(&statusPath, "status", "", "private status file")
	flag.StringVar(&handoffRoot, "handoff", "", "private handoff root")
	flag.StringVar(&organizationID, "organization", "", "qualification organization")
	flag.Parse()
	dsn := os.Getenv("PQC_RECOVERY_APP_DSN")
	if dsn == "" || organizationID == "" || !filepath.IsAbs(statusPath) || !filepath.IsAbs(handoffRoot) {
		fmt.Fprintln(os.Stderr, "recovery supervisor probe: invalid configuration")
		os.Exit(2)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "recovery supervisor probe: database unavailable")
		os.Exit(1)
	}
	defer db.Close()
	store, _ := postgres.New(db)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := store.UpsertOrganization(ctx, postgres.Organization{ID: organizationID, Name: "Recovery outage qualification"}); err != nil {
		fmt.Fprintln(os.Stderr, "recovery supervisor probe: provisioning unavailable")
		os.Exit(1)
	}
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "outage-qualification", Version: "v1",
		ContentDigest: digest, EntryCount: 1}, entries)
	service, _ := localmanaged.NewService(blocklist, 1)
	provider, _ := localmanaged.NewProvider(store, service)
	handoff, err := capabilityhandoff.New(handoffRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "recovery supervisor probe: handoff unavailable")
		os.Exit(1)
	}
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
	composition, err := recoveryruntime.New(recoveryruntime.Config{OrganizationID: organizationID,
		PublicOrigin: "https://127.0.0.1:8443", Binding: binding, FormTTL: time.Minute, MaximumPendingForms: 10,
		MaximumConcurrent: 1, SessionPolicy: webaccess.SessionPolicy{IdleTTL: time.Minute, AbsoluteTTL: 5 * time.Minute},
		PollInterval: 200 * time.Millisecond, InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: 500 * time.Millisecond,
		ShutdownGrace: 200 * time.Millisecond, ShutdownAbortWait: 200 * time.Millisecond, ReadinessFailureThreshold: 2},
		recoveryruntime.Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		fmt.Fprintln(os.Stderr, "recovery supervisor probe: composition unavailable")
		os.Exit(1)
	}
	done := make(chan error, 1)
	go func() { done <- composition.Supervisor.Serve(ctx) }()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			status := composition.Supervisor.Status()
			_ = writeStatus(statusPath, probeStatus{Running: status.Running, Ready: status.Ready, Failures: status.ConsecutiveFailures})
		case err := <-done:
			if err != nil {
				fmt.Fprintln(os.Stderr, "recovery supervisor probe: supervisor stopped")
				os.Exit(1)
			}
			_ = writeStatus(statusPath, probeStatus{})
			return
		}
	}
}

func writeStatus(path string, value probeStatus) error {
	body, _ := json.Marshal(value)
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, body, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(temporary, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
