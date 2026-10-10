//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/example/pqcscan/internal/testsupport/creationfixture"
)

func creationIntegrationStore(t *testing.T, ctx context.Context, admin, app *sql.DB, appDSN string) *Store {
	t.Helper()
	iDSN, rDSN := creationfixture.DSNs(t, admin, appDSN)
	i, err := OpenJobIssuerDatabase(iDSN)
	if err != nil {
		t.Fatal("open fixture issuer")
	}
	t.Cleanup(func() { i.Close() })
	r, err := OpenResultReceiverDatabase(rDSN)
	if err != nil {
		t.Fatal("open fixture receiver")
	}
	t.Cleanup(func() { r.Close() })
	s, err := NewWithCreationDatabases(ctx, app, i, r)
	if err != nil {
		t.Fatal("bind fixture creation authority", err)
	}
	return s
}
