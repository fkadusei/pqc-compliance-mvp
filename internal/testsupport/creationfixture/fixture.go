//go:build postgres_integration

// Package creationfixture provisions disposable LOGIN identities for local
// integration tests only. It is never imported by product code. Credentials
// are generated/consumed in-process, never printed, saved or sent to agents.
package creationfixture

import (
	"context"
	"database/sql"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func DSNs(t *testing.T, admin *sql.DB, appDSN string) (issuer, receiver string) {
	t.Helper()
	base, err := pgx.ParseConfig(appDSN)
	if err != nil {
		t.Fatal("parse local fixture connection")
	}
	address, err := netip.ParseAddr(base.Host)
	if err != nil || !address.IsLoopback() || base.TLSConfig != nil {
		t.Fatal("disposable identity fixture requires the explicit loopback development database")
	}
	values := make([]string, 0, 2)
	var database string
	if err := admin.QueryRowContext(t.Context(), `SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal("resolve disposable database")
	}
	for _, role := range []string{"pqcscan_job_issuer", "pqcscan_result_receiver"} {
		var suffix, password string
		if err := admin.QueryRowContext(t.Context(), `SELECT replace(gen_random_uuid()::text,'-',''),gen_random_uuid()::text||gen_random_uuid()::text`).Scan(&suffix, &password); err != nil {
			t.Fatal("generate disposable identity")
		}
		name := "pqcscan_test_" + suffix
		var until time.Time
		if err := admin.QueryRowContext(t.Context(), `SELECT clock_timestamp()+interval '5 minutes'`).Scan(&until); err != nil {
			t.Fatal("bound disposable identity expiry")
		}
		quoted := pgx.Identifier{name}.Sanitize()
		// Password consists only of server-generated UUID hex/hyphen characters.
		if strings.ContainsAny(password, "'\\") {
			t.Fatal("invalid generated fixture material")
		}
		if _, err := admin.ExecContext(t.Context(), "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+password+"' VALID UNTIL '"+until.UTC().Format(time.RFC3339)+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"); err != nil {
			t.Fatal("provision disposable identity")
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(ctx, "REVOKE CONNECT ON DATABASE "+pgx.Identifier{database}.Sanitize()+" FROM "+quoted); err != nil {
				t.Error("revoke disposable connect failed")
				return
			}
			if _, err := admin.ExecContext(ctx, "DROP ROLE "+quoted); err != nil {
				t.Error("remove disposable identity failed")
			}
		})
		for _, option := range []string{"SET TRUE", "INHERIT FALSE", "ADMIN FALSE"} {
			if _, err := admin.ExecContext(t.Context(), "GRANT "+role+" TO "+quoted+" WITH "+option); err != nil {
				t.Fatal("bind disposable identity")
			}
		}
		if _, err := admin.ExecContext(t.Context(), "GRANT CONNECT ON DATABASE "+pgx.Identifier{database}.Sanitize()+" TO "+quoted); err != nil {
			t.Fatal("grant fixture connect")
		}
		config := base.Copy()
		config.User, config.Password = name, password
		// The local-only URL contains the replaced in-process credentials.
		values = append(values, dsnFor(config))
	}
	return values[0], values[1]
}

func dsnFor(config *pgx.ConnConfig) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(config.User, config.Password), Host: net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))), Path: "/" + config.Database, RawQuery: "sslmode=disable"}
	return u.String()
}
