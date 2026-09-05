// Package postgres contains the hosted control-plane persistence boundary.
package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

const migrationLockID int64 = 7281133307517363473

type migration struct {
	version  string
	body     string
	checksum string
}

// ApplyMigrations serializes migration work with a PostgreSQL advisory lock
// and rejects edits to migrations already recorded by this database.
func ApplyMigrations(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("apply postgres migrations: database is required")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("apply postgres migrations: acquire connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("apply postgres migrations: acquire advisory lock: %w", err)
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, migrationLockID)

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY,
		checksum text NOT NULL CHECK (checksum ~ '^sha256:[0-9a-f]{64}$'),
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("apply postgres migrations: create migration table: %w", err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	for _, candidate := range migrations {
		var recorded string
		err := conn.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version=$1`, candidate.version).Scan(&recorded)
		switch {
		case err == nil:
			if !migrationChecksumMatches(candidate, recorded) {
				return fmt.Errorf("apply postgres migrations: checksum mismatch for %s", candidate.version)
			}
			continue
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("apply postgres migrations: inspect %s: %w", candidate.version, err)
		}
		tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return fmt.Errorf("apply postgres migrations: begin %s: %w", candidate.version, err)
		}
		if _, err = tx.ExecContext(ctx, candidate.body); err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,checksum) VALUES($1,$2)`, candidate.version, candidate.checksum)
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("apply postgres migrations: execute %s: %w", candidate.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("apply postgres migrations: commit %s: %w", candidate.version, err)
		}
	}
	return nil
}

// migrationChecksumMatches permits only the reviewed migration-065 amendment
// in ADR 0172. The original successfully-applied migration enforced the same
// final constraint, so its rows cannot need this pre-constraint backfill.
// Keep the original recorded checksum: never rewrite history or execute a
// changed migration over an already-applied schema.
func migrationChecksumMatches(candidate migration, recorded string) bool {
	if recorded == candidate.checksum {
		return true
	}
	return candidate.version == "065_external_provider_transition.sql" &&
		candidate.checksum == "sha256:5ec53a9700bb28d10d22f88d9d8d1bb2ebfd7111bc75d13fa871ecc1f7d10181" &&
		recorded == "sha256:99198b6ba294836fae3d6569b35bb0ebd5e85e4b9997b70158dc0209f2cdc066"
}

func loadMigrations() ([]migration, error) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("load postgres migrations: %w", err)
	}
	result := make([]migration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		body, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("load postgres migration %s: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(body)
		result = append(result, migration{version: entry.Name(), body: string(body), checksum: "sha256:" + hex.EncodeToString(sum[:])})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].version < result[j].version })
	if len(result) == 0 {
		return nil, errors.New("load postgres migrations: no migrations embedded")
	}
	return result, nil
}
