//go:build postgres_integration && github_collector_integration

package controlplane_test

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/example/pqcscan/internal/storage/postgres"
)

func creationLiveStore(t *testing.T, ctx context.Context, app *sql.DB) *postgres.Store {
	t.Helper()
	iDSN, rDSN := os.Getenv("PQC_POSTGRES_JOB_ISSUER_TEST_DSN"), os.Getenv("PQC_POSTGRES_RESULT_RECEIVER_TEST_DSN")
	if iDSN == "" || rDSN == "" {
		t.Skip("live tests require separately provisioned creation identities")
	}
	i, err := postgres.OpenJobIssuerDatabase(iDSN)
	if err != nil {
		t.Fatal("open live issuer")
	}
	t.Cleanup(func() { i.Close() })
	r, err := postgres.OpenResultReceiverDatabase(rDSN)
	if err != nil {
		t.Fatal("open live receiver")
	}
	t.Cleanup(func() { r.Close() })
	s, err := postgres.NewWithCreationDatabases(ctx, app, i, r)
	if err != nil {
		t.Fatal("creation sources unavailable")
	}
	return s
}
