package postgres

import (
	"context"
	"database/sql"
	"testing"
)

func TestCreationAuthorityHasNoLegacyFallback(t *testing.T) {
	s, err := New(&sql.DB{})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{jobIssuerRole, resultReceiverRole, "pqcscan_app", "unknown"} {
		called := false
		err := s.withCreationTenantTx(t.Context(), "org-001", role, func(*sql.Tx) error { called = true; return nil })
		if err != ErrCreationAuthorityUnavailable || called {
			t.Fatalf("role %s fell back", role)
		}
	}
	if _, err := NewWithCreationDatabases(nil, &sql.DB{}, &sql.DB{}, &sql.DB{}); err != ErrCreationAuthorityUnavailable {
		t.Fatal("nil context accepted")
	}
	if _, err := NewWithCreationDatabases(context.Background(), nil, nil, nil); err != ErrCreationAuthorityUnavailable {
		t.Fatal("missing pools accepted")
	}
}

func TestCreationDatabaseErrorsDoNotReflectDSN(t *testing.T) {
	for _, open := range []func(string) (*sql.DB, error){OpenJobIssuerDatabase, OpenResultReceiverDatabase} {
		for _, dsn := range []string{"", "PRIVATE KEY CANARY not-a-dsn"} {
			if db, err := open(dsn); db != nil || err != ErrCreationAuthorityUnavailable {
				t.Fatal("malformed source was not generically denied")
			}
		}
	}
}
