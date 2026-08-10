package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/model"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS
var governedAssetID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Store struct {
	db   *sql.DB
	path string
}

type ScanSummary struct {
	ID              string       `json:"scan_id"`
	AssetID         string       `json:"asset_id"`
	AssetName       string       `json:"asset_name"`
	AssetType       string       `json:"asset_type"`
	Platform        string       `json:"platform"`
	OwnerName       string       `json:"owner_name"`
	OwnerEmail      string       `json:"owner_email"`
	OwnerTeam       string       `json:"owner_team"`
	ReadinessStatus model.Status `json:"readiness_status"`
	GeneratedAt     time.Time    `json:"generated_at"`
	FindingCount    int          `json:"finding_count"`
	ErrorCount      int          `json:"error_count"`
	Conclusion      string       `json:"conclusion"`
}

type Retention struct {
	MaxScansPerAsset int
	OlderThan        time.Time
}

func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is required")
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("database path: %w", err)
	}
	if info, statErr := os.Lstat(absolute); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("database path must not be a symbolic link")
		}
		if info.IsDir() {
			return nil, errors.New("database path is a directory")
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("database path: %w", statErr)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("database directory: %w", err)
	}
	db, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db, path: absolute}
	if err := db.PingContext(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize sqlite: %w", err)
	}
	if err := os.Chmod(absolute, 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("secure database permissions: %w", err)
	}
	if err := store.configureAndMigrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := secureSQLiteFiles(absolute); err != nil {
		db.Close()
		return nil, fmt.Errorf("secure database permissions: %w", err)
	}
	return store, nil
}

func secureSQLiteFiles(path string) error {
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(candidate, 0o600); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("secure SQLite file %s: %w", candidate, err)
		}
	}
	return nil
}

func OpenExisting(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is required")
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("database path: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("history database does not exist: %s", absolute)
		}
		return nil, fmt.Errorf("database path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("database path must not be a symbolic link")
	}
	if info.IsDir() {
		return nil, errors.New("database path is a directory")
	}
	return Open(absolute)
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Path() string { return s.path }

func (s *Store) configureAndMigrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;"); err != nil {
		return fmt.Errorf("configure sqlite: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create migration table: %w", err)
	}
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		var applied int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, entry.Name()).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %s: %w", entry.Name(), err)
		}
		if applied > 0 {
			continue
		}
		body, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", entry.Name(), err)
		}
		if _, err = tx.ExecContext(ctx, string(body)); err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, entry.Name(), time.Now().UTC().Format(time.RFC3339Nano))
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", entry.Name(), err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func (s *Store) SaveReport(ctx context.Context, report model.Report) (string, error) {
	if report.Asset.ID == "" || report.Asset.Name == "" || report.Asset.Type == "" {
		return "", errors.New("report asset id, name, and type are required")
	}
	if err := s.ValidateAssetIdentity(ctx, report.Asset.ID); err != nil {
		return "", err
	}
	body, err := json.Marshal(report)
	if err != nil {
		return "", fmt.Errorf("marshal report: %w", err)
	}
	sum := sha256.Sum256(append([]byte(report.Asset.ID+":"+report.GeneratedAt.UTC().Format(time.RFC3339Nano)+":"), body...))
	scanID := fmt.Sprintf("%x", sum[:12])
	owner := model.Owner{}
	if report.Asset.Owner != nil {
		owner = *report.Asset.Owner
	}
	lastScanned := report.Asset.LastScanned
	if lastScanned.IsZero() {
		lastScanned = report.GeneratedAt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin save: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO assets(id,name,type,platform,owner_name,owner_email,owner_team,last_scanned,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,type=excluded.type,platform=excluded.platform,
		owner_name=excluded.owner_name,owner_email=excluded.owner_email,owner_team=excluded.owner_team,last_scanned=excluded.last_scanned,updated_at=excluded.updated_at`,
		report.Asset.ID, report.Asset.Name, report.Asset.Type, report.Asset.Platform, owner.Name, owner.Email, owner.Team,
		lastScanned.UTC().Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return "", fmt.Errorf("upsert asset: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO scans(id,asset_id,asset_name,asset_type,platform,owner_name,owner_email,owner_team,target,readiness_status,conclusion,schema_version,tool_version,generated_at,finding_count,error_count,report_json)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scanID, report.Asset.ID, report.Asset.Name, report.Asset.Type, report.Asset.Platform, owner.Name, owner.Email, owner.Team,
		report.Target, report.Status, report.Conclusion, report.SchemaVersion, report.ToolVersion,
		report.GeneratedAt.UTC().Format(time.RFC3339Nano), len(report.Findings), len(report.Errors), body)
	if err != nil {
		return "", fmt.Errorf("insert scan: %w", err)
	}
	for index, finding := range report.Findings {
		findingJSON, err := json.Marshal(finding)
		if err != nil {
			return "", fmt.Errorf("marshal finding: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO findings(scan_id,ordinal,finding_id,rule_id,status,algorithm,finding_json) VALUES(?,?,?,?,?,?,?)`, scanID, index, finding.ID, finding.RuleID, finding.Status, finding.Algorithm, findingJSON); err != nil {
			return "", fmt.Errorf("insert finding: %w", err)
		}
	}
	for index, component := range report.CBOM {
		componentJSON, err := json.Marshal(component)
		if err != nil {
			return "", fmt.Errorf("marshal component: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO components(scan_id,ordinal,name,type,path,version,ecosystem,dependency_type,component_json) VALUES(?,?,?,?,?,?,?,?,?)`, scanID, index, component.Name, component.Type, component.Path, component.Version, component.Ecosystem, component.DependencyType, componentJSON); err != nil {
			return "", fmt.Errorf("insert component: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit scan: %w", err)
	}
	return scanID, nil
}

func (s *Store) ValidateAssetIdentity(ctx context.Context, assetID string) error {
	if !governedAssetID.MatchString(assetID) {
		return errors.New("asset id must be 1-128 letters, numbers, dots, underscores, or hyphens")
	}
	var existingID string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM assets WHERE id=? COLLATE NOCASE`, assetID).Scan(&existingID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check asset identity: %w", err)
	}
	if existingID != "" && existingID != assetID {
		return fmt.Errorf("asset id conflicts by case with existing asset %q; use the existing canonical ID", existingID)
	}
	return nil
}

func (s *Store) ListScans(ctx context.Context, assetID string, limit int) ([]ScanSummary, error) {
	if limit <= 0 || limit > 1000 {
		limit = 20
	}
	query := `SELECT s.id,s.asset_id,s.asset_name,s.asset_type,s.platform,s.owner_name,s.owner_email,s.owner_team,s.readiness_status,s.generated_at,s.finding_count,s.error_count,s.conclusion
		FROM scans s`
	args := []any{}
	if assetID != "" {
		query += ` WHERE s.asset_id=?`
		args = append(args, assetID)
	}
	query += ` ORDER BY s.generated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	summaries := make([]ScanSummary, 0)
	for rows.Next() {
		var summary ScanSummary
		var generatedAt string
		if err := rows.Scan(&summary.ID, &summary.AssetID, &summary.AssetName, &summary.AssetType, &summary.Platform, &summary.OwnerName, &summary.OwnerEmail, &summary.OwnerTeam, &summary.ReadinessStatus, &generatedAt, &summary.FindingCount, &summary.ErrorCount, &summary.Conclusion); err != nil {
			return nil, fmt.Errorf("read scan summary: %w", err)
		}
		summary.GeneratedAt, err = time.Parse(time.RFC3339Nano, generatedAt)
		if err != nil {
			return nil, fmt.Errorf("parse scan timestamp: %w", err)
		}
		summaries = append(summaries, summary)
	}
	return summaries, rows.Err()
}

func (s *Store) GetReport(ctx context.Context, scanID string) (model.Report, error) {
	var body []byte
	if err := s.db.QueryRowContext(ctx, `SELECT report_json FROM scans WHERE id=?`, scanID).Scan(&body); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.Report{}, fmt.Errorf("scan %q not found", scanID)
		}
		return model.Report{}, fmt.Errorf("get scan: %w", err)
	}
	var report model.Report
	if err := json.Unmarshal(body, &report); err != nil {
		return model.Report{}, fmt.Errorf("decode stored report: %w", err)
	}
	return report, nil
}

func (s *Store) Prune(ctx context.Context, retention Retention) (int64, error) {
	if retention.MaxScansPerAsset < 0 {
		return 0, errors.New("max scans per asset must not be negative")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin retention: %w", err)
	}
	defer tx.Rollback()
	var deleted int64
	if !retention.OlderThan.IsZero() {
		result, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE generated_at < ?`, retention.OlderThan.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return 0, fmt.Errorf("prune old scans: %w", err)
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if retention.MaxScansPerAsset > 0 {
		result, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE id IN (
			SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY asset_id ORDER BY generated_at DESC) AS position FROM scans) WHERE position > ?
		)`, retention.MaxScansPerAsset)
		if err != nil {
			return 0, fmt.Errorf("prune excess scans: %w", err)
		}
		count, _ := result.RowsAffected()
		deleted += count
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit retention: %w", err)
	}
	return deleted, nil
}
