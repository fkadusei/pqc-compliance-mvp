package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/storage/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(parent context.Context, args []string, output io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: pqcscan-db migrate | provision-organization --id ID --name NAME")
	}
	command := args[0]
	var organization postgres.Organization
	switch command {
	case "migrate":
		if len(args) != 1 {
			return errors.New("usage: pqcscan-db migrate")
		}
	case "provision-organization":
		flags := flag.NewFlagSet("provision-organization", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&organization.ID, "id", "", "organization identifier")
		flags.StringVar(&organization.Name, "name", "", "organization display name")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || organization.ID == "" || organization.Name == "" {
			return errors.New("usage: pqcscan-db provision-organization --id ID --name NAME")
		}
	default:
		return errors.New("usage: pqcscan-db migrate | provision-organization --id ID --name NAME")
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
	switch command {
	case "migrate":
		if err := postgres.ApplyMigrations(ctx, db); err != nil {
			return err
		}
		fmt.Fprintln(output, "PostgreSQL migrations are current")
		return nil
	case "provision-organization":
		store, err := postgres.New(db)
		if err != nil {
			return err
		}
		if err := store.UpsertOrganization(ctx, organization); err != nil {
			return err
		}
		fmt.Fprintf(output, "Organization %s is provisioned\n", organization.ID)
		return nil
	}
	return errors.New("unreachable database command")
}
