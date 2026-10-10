//go:build postgres_integration

package controlplane

import (
	"context"
	"database/sql"
	"testing"

	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/testsupport/creationfixture"
)

func creationAPIStore(t *testing.T, ctx context.Context, admin, app *sql.DB, appDSN string) *postgres.Store {
	t.Helper()
	iDSN, rDSN := creationfixture.DSNs(t, admin, appDSN)
	i, err := postgres.OpenJobIssuerDatabase(iDSN)
	if err != nil {
		t.Fatal("open fixture issuer")
	}
	t.Cleanup(func() { i.Close() })
	r, err := postgres.OpenResultReceiverDatabase(rDSN)
	if err != nil {
		t.Fatal("open fixture receiver")
	}
	t.Cleanup(func() { r.Close() })
	s, err := postgres.NewWithCreationDatabases(ctx, app, i, r)
	if err != nil {
		t.Fatal("bind fixture creation authority", err)
	}
	return s
}
