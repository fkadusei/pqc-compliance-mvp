package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/storage/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(parent context.Context, args []string) error {
	if len(args) != 1 || args[0] != "migrate" {
		return errors.New("usage: pqcscan-db migrate")
	}
	dsn := strings.TrimSpace(os.Getenv("PQC_POSTGRES_ADMIN_DSN"))
	if dsn == "" {
		return errors.New("PQC_POSTGRES_ADMIN_DSN is required")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open PostgreSQL migration connection: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect to PostgreSQL for migration: %w", err)
	}
	if err := postgres.ApplyMigrations(ctx, db); err != nil {
		return err
	}
	fmt.Println("PostgreSQL migrations are current")
	return nil
}
