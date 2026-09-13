package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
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
		return databaseUsage()
	}
	command := args[0]
	var organization postgres.Organization
	var localAdmin localAdminOptions
	var localLifecycle localLifecycleOptions
	var retention providerRetentionOptions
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
	case "provision-local-admin", "provision-local-platform-operator":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&localAdmin.OrganizationID, "organization-id", "", "organization identifier")
		flags.StringVar(&localAdmin.AccountID, "account-id", "", "immutable local account identifier")
		flags.StringVar(&localAdmin.Username, "username", "", "local evaluation username")
		flags.StringVar(&localAdmin.ApplicationSubject, "subject", "", "governed application subject")
		flags.StringVar(&localAdmin.ActivationOutput, "activation-output", "", "new private absolute activation file")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || localAdmin.OrganizationID == "" || localAdmin.AccountID == "" ||
			localAdmin.Username == "" || localAdmin.ApplicationSubject == "" || localAdmin.ActivationOutput == "" {
			return localIdentityProvisionUsage(command)
		}
	case "local-admin-status", "local-identity-status":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&localLifecycle.OrganizationID, "organization-id", "", "organization identifier")
		flags.StringVar(&localLifecycle.AccountID, "account-id", "", "immutable local account identifier")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || localLifecycle.OrganizationID == "" || localLifecycle.AccountID == "" {
			return localIdentityStatusUsage(command)
		}
	case "retain-provider-history":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&retention.OrganizationID, "organization-id", "", "organization identifier")
		flags.StringVar(&retention.RequestID, "request-id", "", "unique idempotency identifier")
		flags.UintVar(&retention.OperationalRetentionDays, "operational-retention-days", 30, "expired confirmation/test retention in days")
		flags.UintVar(&retention.ProposalRetentionDays, "proposal-retention-days", 400, "expired policy proposal retention in days")
		flags.UintVar(&retention.BatchLimit, "batch-limit", 1000, "maximum rows removed from each record class")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || retention.OrganizationID == "" || retention.RequestID == "" ||
			retention.OperationalRetentionDays > 65535 || retention.ProposalRetentionDays > 65535 || retention.BatchLimit > 65535 {
			return providerRetentionUsage()
		}
	case "begin-local-admin-recovery", "disable-local-admin", "remove-local-admin":
		flags := flag.NewFlagSet(command, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		flags.StringVar(&localLifecycle.OrganizationID, "organization-id", "", "organization identifier")
		flags.StringVar(&localLifecycle.AccountID, "account-id", "", "immutable local account identifier")
		flags.Uint64Var(&localLifecycle.ExpectedLifecycleVersion, "expected-version", 0, "expected local account lifecycle version")
		if command == "begin-local-admin-recovery" {
			flags.StringVar(&localLifecycle.RecoveryOutput, "recovery-output", "", "new private absolute recovery file")
		}
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || localLifecycle.OrganizationID == "" ||
			localLifecycle.AccountID == "" || localLifecycle.ExpectedLifecycleVersion == 0 ||
			(command == "begin-local-admin-recovery" && localLifecycle.RecoveryOutput == "") {
			return localLifecycleUsage(command)
		}
	default:
		return databaseUsage()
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
	case "provision-local-admin", "provision-local-platform-operator":
		store, err := postgres.New(db)
		if err != nil {
			return err
		}
		provider, err := localpassword.New(webaccess.ModeEvaluation, store)
		if err != nil {
			return err
		}
		role := webaccess.RoleOrganizationAdministrator
		label := "administrator"
		if command == "provision-local-platform-operator" {
			role = webaccess.RolePlatformOperator
			label = "platform operator"
		}
		activation, digest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
		if err != nil {
			return fmt.Errorf("provision local %s: activation generation failed", label)
		}
		if err := writePrivateLocalCredentialFile("provision local "+label, localAdmin.ActivationOutput, activation.Reveal()); err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		request := localpassword.ProvisionRequest{SchemaVersion: localpassword.SchemaVersion, OrganizationID: localAdmin.OrganizationID,
			AccountID: localAdmin.AccountID, Username: strings.ToLower(localAdmin.Username), ApplicationSubject: localAdmin.ApplicationSubject,
			Roles: []webaccess.Role{role}, ActivationDigest: digest, RequestedAt: now,
			ActivationExpiresAt: now.Add(localpassword.ActivationTTL)}
		if _, err := provider.Provision(ctx, request); err != nil {
			_ = os.Remove(localAdmin.ActivationOutput)
			return err
		}
		if role == webaccess.RoleOrganizationAdministrator {
			fmt.Fprintln(output, "Local evaluation administrator activation is provisioned; protect and consume the activation file before expiry")
		} else {
			fmt.Fprintln(output, "Local evaluation platform operator activation is provisioned; protect and consume the activation file before expiry")
		}
		return nil
	case "local-identity-status":
		store, err := postgres.New(db)
		if err != nil {
			return err
		}
		status, err := store.GetLocalIdentityStatus(ctx, localLifecycle.OrganizationID, localLifecycle.AccountID)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(status)
	case "local-admin-status", "begin-local-admin-recovery", "disable-local-admin", "remove-local-admin":
		store, err := postgres.New(db)
		if err != nil {
			return err
		}
		provider, err := localpassword.New(webaccess.ModeEvaluation, store)
		if err != nil {
			return err
		}
		if command == "local-admin-status" {
			status, err := provider.AccountStatus(ctx, localLifecycle.OrganizationID, localLifecycle.AccountID)
			if err != nil {
				return err
			}
			return json.NewEncoder(output).Encode(status)
		}
		if command == "begin-local-admin-recovery" {
			recovery, digest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
			if err != nil {
				return errors.New("begin local administrator recovery: credential generation failed")
			}
			if err := writeRecoveryFile(localLifecycle.RecoveryOutput, recovery.Reveal()); err != nil {
				return err
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			_, err = provider.BeginRecovery(ctx, localpassword.RecoveryProvisionRequest{SchemaVersion: localpassword.SchemaVersion,
				OrganizationID: localLifecycle.OrganizationID, AccountID: localLifecycle.AccountID,
				ExpectedLifecycleVersion: localLifecycle.ExpectedLifecycleVersion, RecoveryDigest: digest,
				RequestedAt: now, RecoveryExpiresAt: now.Add(localpassword.ActivationTTL)})
			if err != nil {
				_ = os.Remove(localLifecycle.RecoveryOutput)
				return err
			}
			fmt.Fprintln(output, "Local evaluation administrator recovery is provisioned; protect and consume the recovery file before expiry")
			return nil
		}
		action := localpassword.LifecycleDisable
		if command == "remove-local-admin" {
			action = localpassword.LifecycleRemove
		}
		_, err = provider.ApplyLifecycle(ctx, localpassword.LifecycleRequest{SchemaVersion: localpassword.SchemaVersion,
			OrganizationID: localLifecycle.OrganizationID, AccountID: localLifecycle.AccountID,
			ExpectedLifecycleVersion: localLifecycle.ExpectedLifecycleVersion, Action: action,
			ActorID: "pqcscan-db", RequestedAt: time.Now().UTC().Truncate(time.Microsecond)})
		if err != nil {
			return err
		}
		fmt.Fprintln(output, "Local evaluation administrator lifecycle update completed")
		return nil
	case "retain-provider-history":
		request := providermanagement.RetentionRequest{SchemaVersion: providermanagement.SchemaVersion,
			RequestID: retention.RequestID, OrganizationID: retention.OrganizationID,
			OperationalRetentionDays: uint16(retention.OperationalRetentionDays),
			ProposalRetentionDays:    uint16(retention.ProposalRetentionDays), BatchLimit: uint16(retention.BatchLimit)}
		if providermanagement.ValidateRetentionRequest(request) != nil {
			return providerRetentionUsage()
		}
		result, err := postgres.RetainProviderHistory(ctx, db, request)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	return errors.New("unreachable database command")
}

type localAdminOptions struct {
	OrganizationID     string
	AccountID          string
	Username           string
	ApplicationSubject string
	ActivationOutput   string
}

type localLifecycleOptions struct {
	OrganizationID           string
	AccountID                string
	ExpectedLifecycleVersion uint64
	RecoveryOutput           string
}

type providerRetentionOptions struct {
	OrganizationID           string
	RequestID                string
	OperationalRetentionDays uint
	ProposalRetentionDays    uint
	BatchLimit               uint
}

func databaseUsage() error {
	return errors.New("usage: pqcscan-db migrate | provision-organization ... | provision-local-admin ... | provision-local-platform-operator ... | local-identity-status ... | local-admin-status ... | begin-local-admin-recovery ... | disable-local-admin ... | remove-local-admin ... | retain-provider-history ...")
}

func providerRetentionUsage() error {
	return errors.New("usage: pqcscan-db retain-provider-history --organization-id ID --request-id ID [--operational-retention-days 30] [--proposal-retention-days 400] [--batch-limit 1000]")
}

func localIdentityStatusUsage(command string) error {
	return fmt.Errorf("usage: pqcscan-db %s --organization-id ID --account-id ID", command)
}

func localLifecycleUsage(command string) error {
	if command == "local-admin-status" {
		return localIdentityStatusUsage(command)
	}
	if command == "begin-local-admin-recovery" {
		return errors.New("usage: pqcscan-db begin-local-admin-recovery --organization-id ID --account-id ID --expected-version VERSION --recovery-output ABSOLUTE_FILE")
	}
	return fmt.Errorf("usage: pqcscan-db %s --organization-id ID --account-id ID --expected-version VERSION", command)
}

func localIdentityProvisionUsage(command string) error {
	return fmt.Errorf("usage: pqcscan-db %s --organization-id ID --account-id ID --username USER --subject SUBJECT --activation-output ABSOLUTE_FILE", command)
}

func writeActivationFile(path, value string) error {
	return writePrivateLocalCredentialFile("provision local administrator", path, value)
}

func writeRecoveryFile(path, value string) error {
	return writePrivateLocalCredentialFile("begin local administrator recovery", path, value)
}

func writePrivateLocalCredentialFile(action, path, value string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s: credential output must be a clean absolute new file", action)
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return fmt.Errorf("%s: credential directory must be private, existing and non-symlink", action)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%s: create credential file", action)
	}
	written := false
	defer func() {
		_ = file.Close()
		if !written {
			_ = os.Remove(path)
		}
	}()
	if _, err := io.WriteString(file, value+"\n"); err != nil || file.Sync() != nil || file.Close() != nil {
		return fmt.Errorf("%s: write credential file", action)
	}
	written = true
	return nil
}
