package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyprofile"
)

var (
	ErrNoJobAvailable = errors.New("postgres control plane: no compatible job available")
	ErrNotFound       = errors.New("postgres control plane: record not found")
	ErrConflict       = errors.New("postgres control plane: record conflicts with existing state")
	ErrRunnerNotReady = errors.New("postgres control plane: runner does not have the requested active hybrid verification-key pair")
	ErrInvalidInput   = errors.New("postgres control plane: invalid input")

	organizationIDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assetIDPattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	runnerIDPattern             = organizationIDPattern
	actorIDPattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	policyProfileIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	relationshipIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	policyProfileVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
)

// Store persists hosted control-plane state. The supplied database handle must
// use the restricted pqcscan_app role for runtime operations; migrations use a
// separate administrative handle.
type Store struct {
	db *sql.DB
}

const maxTransactionAttempts = 4

type Organization struct {
	ID   string
	Name string
}

type LeasedJob struct {
	Job        execution.ScanJob
	Lease      execution.ResultLease
	JobVersion int64
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("postgres control plane: database is required")
	}
	return &Store{db: db}, nil
}

// UpsertOrganization is an explicit provisioning operation. Its caller must
// enforce organization-administrator authorization before invoking it.
func (s *Store) UpsertOrganization(ctx context.Context, organization Organization) error {
	if err := validateOrganizationID(organization.ID); err != nil {
		return invalidInput(err)
	}
	organization.Name = strings.TrimSpace(organization.Name)
	if len(organization.Name) == 0 || len(organization.Name) > 256 {
		return invalidInput(errors.New("postgres control plane: organization name must be 1-256 characters"))
	}
	return s.withTenantTx(ctx, organization.ID, sql.LevelSerializable, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO organizations(id,name)
			VALUES($1,$2)
			ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,updated_at=now()`, organization.ID, organization.Name)
		if err != nil {
			return fmt.Errorf("upsert organization: %w", err)
		}
		return insertAudit(ctx, tx, organization.ID, "system", "pqcscan-db", "organization.provisioned", "organization", organization.ID,
			map[string]any{"name": organization.Name})
	})
}

// UpsertAsset records governed metadata. Jobs retain their own immutable owner
// snapshot; this row represents the current directory-backed asset record.
func (s *Store) UpsertAsset(ctx context.Context, organizationID, actorID string, asset execution.AssetContext) error {
	if err := validateOrganizationID(organizationID); err != nil {
		return invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := validateAsset(asset); err != nil {
		return invalidInput(err)
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var canonicalID string
		err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE organization_id=$1 AND lower(id)=lower($2)`, organizationID, asset.ID).Scan(&canonicalID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("upsert asset: inspect identity: %w", err)
		}
		if canonicalID != "" && canonicalID != asset.ID {
			return fmt.Errorf("postgres control plane: asset id conflicts by case with existing asset %q", canonicalID)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO assets(
			organization_id,id,name,type,platform,owner_directory_id,owner_name,owner_email,owner_team
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT(organization_id,id) DO UPDATE SET
			name=EXCLUDED.name,type=EXCLUDED.type,platform=EXCLUDED.platform,
			owner_directory_id=EXCLUDED.owner_directory_id,owner_name=EXCLUDED.owner_name,
			owner_email=EXCLUDED.owner_email,owner_team=EXCLUDED.owner_team,updated_at=now()`,
			organizationID, asset.ID, asset.Name, asset.Type, asset.Platform, asset.Owner.DirectoryID,
			asset.Owner.Name, asset.Owner.Email, asset.Owner.Team)
		if err != nil {
			return fmt.Errorf("upsert asset: %w", err)
		}
		return insertAudit(ctx, tx, organizationID, "user", actorID, "asset.upserted", "asset", asset.ID,
			map[string]any{"asset_type": asset.Type, "platform": asset.Platform, "owner_directory_id": asset.Owner.DirectoryID})
	})
}

// GetAsset returns the current governed asset metadata for a tenant. API job
// creation uses this value to build the immutable asset/owner snapshot instead
// of trusting a caller-supplied snapshot.
func (s *Store) GetAsset(ctx context.Context, organizationID, assetID string) (execution.AssetContext, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return execution.AssetContext{}, invalidInput(err)
	}
	if !assetIDPattern.MatchString(assetID) {
		return execution.AssetContext{}, invalidInput(errors.New("postgres control plane: invalid asset id"))
	}
	var asset execution.AssetContext
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id,name,type,platform,owner_directory_id,owner_name,owner_email,owner_team
			FROM assets WHERE organization_id=$1 AND id=$2`, organizationID, assetID).Scan(
			&asset.ID, &asset.Name, &asset.Type, &asset.Platform, &asset.Owner.DirectoryID,
			&asset.Owner.Name, &asset.Owner.Email, &asset.Owner.Team)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get asset %q: %w", assetID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("get asset %q: %w", assetID, err)
		}
		return nil
	})
	if err != nil {
		return execution.AssetContext{}, err
	}
	return asset, nil
}

func requireAsset(ctx context.Context, tx *sql.Tx, organizationID, assetID string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM assets WHERE organization_id=$1 AND id=$2
	)`, organizationID, assetID).Scan(&exists); err != nil {
		return fmt.Errorf("verify governed asset %q: %w", assetID, err)
	}
	if !exists {
		return fmt.Errorf("governed asset %q: %w", assetID, ErrNotFound)
	}
	return nil
}

// RegisterAssetAttributeSet records one immutable, versioned extension
// snapshot for a governed asset. These attributes are control-plane context and
// are not copied into scan jobs or interpreted as scanner findings.
func (s *Store) RegisterAssetAttributeSet(ctx context.Context, organizationID, actorID string, set assetgraph.AttributeSet) (assetgraph.AttributeSetRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return assetgraph.AttributeSetRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return assetgraph.AttributeSetRecord{}, invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := assetgraph.ValidateAttributeSet(set); err != nil {
		return assetgraph.AttributeSetRecord{}, invalidInput(err)
	}
	if set.Provenance.Kind == "manual" && set.Provenance.SourceID != actorID {
		return assetgraph.AttributeSetRecord{}, invalidInput(errors.New("postgres control plane: manual attribute provenance must identify the authenticated actor"))
	}
	digest, err := assetgraph.DigestAttributeSet(set)
	if err != nil {
		return assetgraph.AttributeSetRecord{}, invalidInput(err)
	}
	body, err := json.Marshal(set)
	if err != nil {
		return assetgraph.AttributeSetRecord{}, fmt.Errorf("register asset attribute set: encode: %w", err)
	}
	record := assetgraph.AttributeSetRecord{AttributeSet: set, Digest: digest, State: assetgraph.StateRegistered, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, set.AssetID); err != nil {
			return fmt.Errorf("register asset attribute set: %w", err)
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO asset_attribute_sets(
			organization_id,asset_id,version,schema_version,valid_from,valid_until,
			provenance_kind,provenance_source_id,digest,state,attribute_set_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT(organization_id,asset_id,version) DO NOTHING RETURNING created_at`,
			organizationID, set.AssetID, set.Version, set.SchemaVersion, set.ValidFrom, nullableTimePointer(set.ValidUntil),
			set.Provenance.Kind, set.Provenance.SourceID, digest, assetgraph.StateRegistered, body, actorID).Scan(&record.CreatedAt)
		if err == nil {
			return insertAudit(ctx, tx, organizationID, "user", actorID, "asset_attribute_set.registered", "asset_attribute_set", fmt.Sprintf("%s:%d", set.AssetID, set.Version),
				map[string]any{"asset_id": set.AssetID, "version": set.Version, "digest": digest, "provenance_kind": set.Provenance.Kind,
					"valid_from": set.ValidFrom, "valid_until": set.ValidUntil, "state": assetgraph.StateRegistered})
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register asset attribute set: %w", err)
		}
		var existingDigest, existingCreatedBy string
		var existingCreatedAt time.Time
		err = tx.QueryRowContext(ctx, `SELECT digest,created_by,created_at FROM asset_attribute_sets
			WHERE organization_id=$1 AND asset_id=$2 AND version=$3`, organizationID, set.AssetID, set.Version).
			Scan(&existingDigest, &existingCreatedBy, &existingCreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register asset attribute set: state changed concurrently: %w", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("register asset attribute set: load immutable record: %w", err)
		}
		if err := assetgraph.VerifyAttributeSetDigest(set, existingDigest); err != nil {
			return fmt.Errorf("register asset attribute set: immutable version contains different content: %w", ErrConflict)
		}
		record.Digest, record.CreatedBy, record.CreatedAt = existingDigest, existingCreatedBy, existingCreatedAt
		return nil
	})
	if err != nil {
		return assetgraph.AttributeSetRecord{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

func (s *Store) GetAssetAttributeSet(ctx context.Context, organizationID, assetID string, version int64) (assetgraph.AttributeSetRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return assetgraph.AttributeSetRecord{}, invalidInput(err)
	}
	if !assetIDPattern.MatchString(assetID) || version < 1 || version > 2147483647 {
		return assetgraph.AttributeSetRecord{}, invalidInput(errors.New("postgres control plane: invalid asset attribute identity"))
	}
	var body []byte
	var record assetgraph.AttributeSetRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT attribute_set_json,digest,state,created_at,created_by
			FROM asset_attribute_sets WHERE organization_id=$1 AND asset_id=$2 AND version=$3`, organizationID, assetID, version).
			Scan(&body, &record.Digest, &record.State, &record.CreatedAt, &record.CreatedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get asset attribute set: %w", ErrNotFound)
		}
		return err
	})
	if err != nil {
		return assetgraph.AttributeSetRecord{}, err
	}
	set, err := assetgraph.ParseAttributeSet(body)
	if err != nil || set.AssetID != assetID || set.Version != version || record.State != assetgraph.StateRegistered || assetgraph.VerifyAttributeSetDigest(set, record.Digest) != nil {
		return assetgraph.AttributeSetRecord{}, errors.New("get asset attribute set: persisted record failed validation or digest verification")
	}
	record.AttributeSet, record.CreatedAt = set, record.CreatedAt.UTC()
	return record, nil
}

// RegisterAssetRelationship stores one immutable directed edge between two
// governed assets in the same tenant. The relationship type must exist in the
// embedded reviewed catalog.
func (s *Store) RegisterAssetRelationship(ctx context.Context, organizationID, actorID string, relationship assetgraph.Relationship) (assetgraph.RelationshipRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return assetgraph.RelationshipRecord{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return assetgraph.RelationshipRecord{}, invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := assetgraph.ValidateRelationship(relationship); err != nil {
		return assetgraph.RelationshipRecord{}, invalidInput(err)
	}
	if relationship.Provenance.Kind == "manual" && relationship.Provenance.SourceID != actorID {
		return assetgraph.RelationshipRecord{}, invalidInput(errors.New("postgres control plane: manual relationship provenance must identify the authenticated actor"))
	}
	digest, err := assetgraph.DigestRelationship(relationship)
	if err != nil {
		return assetgraph.RelationshipRecord{}, invalidInput(err)
	}
	body, err := json.Marshal(relationship)
	if err != nil {
		return assetgraph.RelationshipRecord{}, fmt.Errorf("register asset relationship: encode: %w", err)
	}
	record := assetgraph.RelationshipRecord{Relationship: relationship, Digest: digest, State: assetgraph.StateRegistered, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, relationship.SourceAssetID); err != nil {
			return fmt.Errorf("register asset relationship source: %w", err)
		}
		if err := requireAsset(ctx, tx, organizationID, relationship.TargetAssetID); err != nil {
			return fmt.Errorf("register asset relationship target: %w", err)
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO asset_relationships(
			organization_id,id,version,schema_version,source_asset_id,target_asset_id,type_id,
			valid_from,valid_until,provenance_kind,provenance_source_id,digest,state,relationship_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT(organization_id,id,version) DO NOTHING RETURNING created_at`,
			organizationID, relationship.ID, relationship.Version, relationship.SchemaVersion, relationship.SourceAssetID,
			relationship.TargetAssetID, relationship.TypeID, relationship.ValidFrom, nullableTimePointer(relationship.ValidUntil),
			relationship.Provenance.Kind, relationship.Provenance.SourceID, digest, assetgraph.StateRegistered, body, actorID).Scan(&record.CreatedAt)
		if err == nil {
			return insertAudit(ctx, tx, organizationID, "user", actorID, "asset_relationship.registered", "asset_relationship", fmt.Sprintf("%s:%d", relationship.ID, relationship.Version),
				map[string]any{"source_asset_id": relationship.SourceAssetID, "target_asset_id": relationship.TargetAssetID,
					"type_id": relationship.TypeID, "version": relationship.Version, "digest": digest,
					"provenance_kind": relationship.Provenance.Kind, "valid_from": relationship.ValidFrom,
					"valid_until": relationship.ValidUntil, "state": assetgraph.StateRegistered})
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register asset relationship: %w", err)
		}
		var existingDigest, existingCreatedBy string
		var existingCreatedAt time.Time
		err = tx.QueryRowContext(ctx, `SELECT digest,created_by,created_at FROM asset_relationships
			WHERE organization_id=$1 AND id=$2 AND version=$3`, organizationID, relationship.ID, relationship.Version).
			Scan(&existingDigest, &existingCreatedBy, &existingCreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register asset relationship: state changed concurrently: %w", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("register asset relationship: load immutable record: %w", err)
		}
		if err := assetgraph.VerifyRelationshipDigest(relationship, existingDigest); err != nil {
			return fmt.Errorf("register asset relationship: immutable version contains different content: %w", ErrConflict)
		}
		record.Digest, record.CreatedBy, record.CreatedAt = existingDigest, existingCreatedBy, existingCreatedAt
		return nil
	})
	if err != nil {
		return assetgraph.RelationshipRecord{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

func (s *Store) GetAssetRelationship(ctx context.Context, organizationID, relationshipID string, version int64) (assetgraph.RelationshipRecord, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return assetgraph.RelationshipRecord{}, invalidInput(err)
	}
	if !relationshipIDPattern.MatchString(relationshipID) || version < 1 || version > 2147483647 {
		return assetgraph.RelationshipRecord{}, invalidInput(errors.New("postgres control plane: invalid asset relationship identity"))
	}
	var body []byte
	var record assetgraph.RelationshipRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT relationship_json,digest,state,created_at,created_by
			FROM asset_relationships WHERE organization_id=$1 AND id=$2 AND version=$3`, organizationID, relationshipID, version).
			Scan(&body, &record.Digest, &record.State, &record.CreatedAt, &record.CreatedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get asset relationship: %w", ErrNotFound)
		}
		return err
	})
	if err != nil {
		return assetgraph.RelationshipRecord{}, err
	}
	relationship, err := assetgraph.ParseRelationship(body)
	if err != nil || relationship.ID != relationshipID || relationship.Version != version || record.State != assetgraph.StateRegistered || assetgraph.VerifyRelationshipDigest(relationship, record.Digest) != nil {
		return assetgraph.RelationshipRecord{}, errors.New("get asset relationship: persisted record failed validation or digest verification")
	}
	record.Relationship, record.CreatedAt = relationship, record.CreatedAt.UTC()
	return record, nil
}

// RegisterPolicyProfile records one immutable, non-executable policy profile.
// Registration does not activate the profile for jobs or alter scanner output.
// An exact retry is idempotent; reusing an id/version for different content is
// rejected and the original audit record remains authoritative.
func (s *Store) RegisterPolicyProfile(ctx context.Context, organizationID, actorID string, profile policyprofile.Profile) (policyprofile.Record, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return policyprofile.Record{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return policyprofile.Record{}, invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := policyprofile.Validate(profile); err != nil {
		return policyprofile.Record{}, invalidInput(err)
	}
	if profile.Issuer.Type != policyprofile.AuthorityOrganization || profile.Issuer.ID != organizationID {
		return policyprofile.Record{}, invalidInput(errors.New("postgres control plane: tenant registration accepts only an organization profile whose issuer matches the authenticated organization"))
	}
	digest, err := policyprofile.Digest(profile)
	if err != nil {
		return policyprofile.Record{}, invalidInput(err)
	}
	body, err := json.Marshal(profile)
	if err != nil {
		return policyprofile.Record{}, fmt.Errorf("register policy profile: encode profile: %w", err)
	}
	if len(body) > policyprofile.MaxProfileBytes {
		return policyprofile.Record{}, invalidInput(errors.New("postgres control plane: policy profile exceeds 1 MiB"))
	}
	record := policyprofile.Record{Profile: profile, Digest: digest, State: policyprofile.StateRegistered, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `INSERT INTO policy_profiles(
			organization_id,id,version,schema_version,name,issuer_id,issuer_type,enforcement_mode,
			effective_at,expires_at,digest,state,profile_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT(organization_id,id,version) DO NOTHING
		RETURNING created_at`, organizationID, profile.ID, profile.Version, profile.SchemaVersion, profile.Name,
			profile.Issuer.ID, profile.Issuer.Type, profile.Mode, profile.EffectiveAt, nullableTimePointer(profile.ExpiresAt),
			digest, policyprofile.StateRegistered, body, actorID).Scan(&record.CreatedAt)
		if err == nil {
			return insertAudit(ctx, tx, organizationID, "user", actorID, "policy_profile.registered", "policy_profile", profile.ID+":"+profile.Version,
				map[string]any{"digest": digest, "issuer_id": profile.Issuer.ID, "issuer_type": profile.Issuer.Type,
					"mode": profile.Mode, "effective_at": profile.EffectiveAt, "expires_at": profile.ExpiresAt,
					"state": policyprofile.StateRegistered})
		}
		if !errors.Is(err, sql.ErrNoRows) {
			if hasSQLState(err, "23505") {
				return fmt.Errorf("register policy profile: immutable profile conflicts with existing content: %w", ErrConflict)
			}
			return fmt.Errorf("register policy profile: %w", err)
		}
		var existingDigest, existingCreatedBy string
		var existingCreatedAt time.Time
		err = tx.QueryRowContext(ctx, `SELECT digest,created_by,created_at FROM policy_profiles
			WHERE organization_id=$1 AND id=$2 AND version=$3`, organizationID, profile.ID, profile.Version).
			Scan(&existingDigest, &existingCreatedBy, &existingCreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register policy profile: profile state changed concurrently: %w", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("register policy profile: load immutable profile: %w", err)
		}
		if err := policyprofile.VerifyDigest(profile, existingDigest); err != nil {
			return fmt.Errorf("register policy profile: immutable id and version already contain different content: %w", ErrConflict)
		}
		record.Digest, record.CreatedBy, record.CreatedAt = existingDigest, existingCreatedBy, existingCreatedAt
		return nil
	})
	if err != nil {
		return policyprofile.Record{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

func (s *Store) GetPolicyProfile(ctx context.Context, organizationID, profileID, version string) (policyprofile.Record, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return policyprofile.Record{}, invalidInput(err)
	}
	if !policyProfileIDPattern.MatchString(profileID) || !policyProfileVersionPattern.MatchString(version) {
		return policyprofile.Record{}, invalidInput(errors.New("postgres control plane: invalid policy profile id or version"))
	}
	var body []byte
	var record policyprofile.Record
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT profile_json,digest,state,created_at,created_by
			FROM policy_profiles WHERE organization_id=$1 AND id=$2 AND version=$3`, organizationID, profileID, version).
			Scan(&body, &record.Digest, &record.State, &record.CreatedAt, &record.CreatedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get policy profile %q version %q: %w", profileID, version, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("get policy profile: %w", err)
		}
		return nil
	})
	if err != nil {
		return policyprofile.Record{}, err
	}
	profile, err := policyprofile.Parse(body)
	if err != nil {
		return policyprofile.Record{}, fmt.Errorf("get policy profile: persisted profile failed validation: %w", err)
	}
	if err := policyprofile.VerifyDigest(profile, record.Digest); err != nil {
		return policyprofile.Record{}, errors.New("get policy profile: persisted profile digest does not match content")
	}
	record.Profile = profile
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

// RegisterEvidenceImport persists only the validated normalized projection.
// The source payload is intentionally absent from the database contract. An
// exact retry is idempotent; reuse of an import ID for different normalized
// content is rejected.
func (s *Store) RegisterEvidenceImport(ctx context.Context, organizationID, actorID string, batch evidence.Batch) (evidence.Record, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return evidence.Record{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return evidence.Record{}, invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	if err := evidence.ValidateBatch(batch); err != nil {
		return evidence.Record{}, invalidInput(err)
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return evidence.Record{}, fmt.Errorf("register evidence import: encode normalized record: %w", err)
	}
	if len(body) > evidence.MaxEnvelopeBytes {
		return evidence.Record{}, invalidInput(errors.New("postgres control plane: normalized evidence exceeds 2 MiB"))
	}
	record := evidence.Record{Batch: batch, State: evidence.StateRegistered, CreatedBy: actorID}
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, batch.AssetID); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `INSERT INTO evidence_imports(
			organization_id,import_id,asset_id,schema_version,acquisition_type,format,
			source_name,source_version,integration_id,collected_at,trust,visibility,
			readiness_status,classical_status,standards_status,payload_digest,
			normalization_digest,state,normalized_json,created_by
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		ON CONFLICT(organization_id,import_id) DO NOTHING
		RETURNING created_at`, organizationID, batch.ImportID, batch.AssetID, batch.SchemaVersion,
			batch.AcquisitionType, batch.Format, batch.Source.Name, batch.Source.Version, batch.Source.IntegrationID,
			batch.CollectedAt, batch.Trust, batch.Visibility, batch.ReadinessStatus,
			batch.ClassicalPosture.Status, batch.StandardsPosture.Status, batch.PayloadDigest,
			batch.NormalizationDigest, evidence.StateRegistered, body, actorID).Scan(&record.CreatedAt)
		if err == nil {
			return insertAudit(ctx, tx, organizationID, "user", actorID, "evidence_import.registered", "evidence_import", batch.ImportID,
				map[string]any{"asset_id": batch.AssetID, "acquisition_type": batch.AcquisitionType, "format": batch.Format,
					"source_name": batch.Source.Name, "integration_id": batch.Source.IntegrationID,
					"trust": batch.Trust, "visibility": batch.Visibility, "readiness_status": batch.ReadinessStatus,
					"payload_digest": batch.PayloadDigest, "normalization_digest": batch.NormalizationDigest})
		}
		if !errors.Is(err, sql.ErrNoRows) {
			if hasSQLState(err, "23505") {
				return fmt.Errorf("register evidence import: immutable import conflicts with existing content: %w", ErrConflict)
			}
			return fmt.Errorf("register evidence import: %w", err)
		}
		var existingDigest, existingCreatedBy string
		var existingCreatedAt time.Time
		err = tx.QueryRowContext(ctx, `SELECT normalization_digest,created_by,created_at FROM evidence_imports
			WHERE organization_id=$1 AND import_id=$2`, organizationID, batch.ImportID).
			Scan(&existingDigest, &existingCreatedBy, &existingCreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("register evidence import: state changed concurrently: %w", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("register evidence import: load immutable record: %w", err)
		}
		if existingDigest != batch.NormalizationDigest {
			return fmt.Errorf("register evidence import: immutable import id already contains different content: %w", ErrConflict)
		}
		record.CreatedBy, record.CreatedAt = existingCreatedBy, existingCreatedAt
		return nil
	})
	if err != nil {
		return evidence.Record{}, err
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

func (s *Store) GetEvidenceImport(ctx context.Context, organizationID, importID string) (evidence.Record, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return evidence.Record{}, invalidInput(err)
	}
	if !organizationIDPattern.MatchString(importID) {
		return evidence.Record{}, invalidInput(errors.New("postgres control plane: invalid evidence import id"))
	}
	var body []byte
	var record evidence.Record
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT normalized_json,state,created_at,created_by
			FROM evidence_imports WHERE organization_id=$1 AND import_id=$2`, organizationID, importID).
			Scan(&body, &record.State, &record.CreatedAt, &record.CreatedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get evidence import %q: %w", importID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("get evidence import: %w", err)
		}
		return nil
	})
	if err != nil {
		return evidence.Record{}, err
	}
	if err := json.Unmarshal(body, &record.Batch); err != nil || record.Batch.ImportID != importID || record.State != evidence.StateRegistered || evidence.ValidateBatch(record.Batch) != nil {
		return evidence.Record{}, errors.New("get evidence import: persisted record failed validation or digest verification")
	}
	record.CreatedAt = record.CreatedAt.UTC()
	return record, nil
}

// CreateJob persists a validated immutable job only when its asset snapshot
// matches the current governed asset record.
func (s *Store) CreateJob(ctx context.Context, job execution.ScanJob) error {
	if err := execution.ValidateJob(job); err != nil {
		return invalidInput(err)
	}
	body, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("create scan job: encode job: %w", err)
	}
	return s.withTenantTx(ctx, job.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var current execution.AssetContext
		err := tx.QueryRowContext(ctx, `SELECT id,name,type,platform,owner_directory_id,owner_name,owner_email,owner_team
			FROM assets WHERE organization_id=$1 AND id=$2`, job.OrganizationID, job.Asset.ID).Scan(
			&current.ID, &current.Name, &current.Type, &current.Platform, &current.Owner.DirectoryID,
			&current.Owner.Name, &current.Owner.Email, &current.Owner.Team)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("create scan job: asset %q: %w", job.Asset.ID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("create scan job: load asset: %w", err)
		}
		if current != job.Asset {
			return errors.New("create scan job: asset or owner snapshot does not match governed asset record")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_jobs(
			organization_id,id,asset_id,state,execution_mode,requested_at,deadline,requested_by,job_schema_version,job_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			job.OrganizationID, job.JobID, job.Asset.ID, execution.JobQueued, job.ExecutionMode,
			job.RequestedAt, job.Deadline, job.RequestedBy, job.SchemaVersion, body)
		if err != nil {
			return fmt.Errorf("create scan job: %w", err)
		}
		return insertAudit(ctx, tx, job.OrganizationID, "user", job.RequestedBy, "scan_job.created", "scan_job", job.JobID,
			map[string]any{"asset_id": job.Asset.ID, "execution_mode": job.ExecutionMode, "deadline": job.Deadline})
	})
}

// RegisterRunnerKey stores only a public verification key. Private runner keys
// must remain in the runner's platform keystore or KMS.
func (s *Store) RegisterRunnerKey(ctx context.Context, actorID string, key execution.RunnerVerificationKey) error {
	if err := validateRunnerKey(key); err != nil {
		return invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) {
		return invalidInput(errors.New("postgres control plane: invalid actor id"))
	}
	return s.withTenantTx(ctx, key.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO runner_keys(
			organization_id,runner_id,key_id,algorithm,public_key,valid_from,valid_until,revoked_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, key.OrganizationID, key.RunnerID, key.KeyID,
			key.Algorithm, []byte(key.PublicKey), key.ValidFrom, key.ValidUntil, nullableTime(key.RevokedAt))
		if err != nil {
			if hasSQLState(err, "23505") {
				return fmt.Errorf("register runner key: immutable key id already exists: %w", ErrConflict)
			}
			return fmt.Errorf("register runner key: %w", err)
		}
		return insertAudit(ctx, tx, key.OrganizationID, "user", actorID, "runner_key.registered", "runner_key", key.RunnerID+":"+key.KeyID,
			map[string]any{"runner_id": key.RunnerID, "key_id": key.KeyID, "algorithm": key.Algorithm,
				"valid_from": key.ValidFrom, "valid_until": key.ValidUntil})
	})
}

// RevokeRunnerKey marks a public verification key unusable without deleting
// the audit and receipt relationships that refer to it. Repeating the request
// returns the original revocation time and does not create another audit event.
func (s *Store) RevokeRunnerKey(ctx context.Context, organizationID, actorID, runnerID, keyID string, revokedAt time.Time) (time.Time, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return time.Time{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || !runnerIDPattern.MatchString(runnerID) || !runnerIDPattern.MatchString(keyID) {
		return time.Time{}, invalidInput(errors.New("postgres control plane: invalid actor, runner, or key id"))
	}
	if revokedAt.IsZero() || !isUTC(revokedAt) {
		return time.Time{}, invalidInput(errors.New("postgres control plane: revocation time must be a non-zero UTC timestamp"))
	}
	var result time.Time
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `UPDATE runner_keys SET revoked_at=$4
			WHERE organization_id=$1 AND runner_id=$2 AND key_id=$3 AND revoked_at IS NULL
			RETURNING revoked_at`, organizationID, runnerID, keyID, revokedAt).Scan(&result)
		if err == nil {
			if err := insertAudit(ctx, tx, organizationID, "user", actorID, "runner_key.revoked", "runner_key", runnerID+":"+keyID,
				map[string]any{"runner_id": runnerID, "key_id": keyID, "revoked_at": revokedAt}); err != nil {
				return err
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("revoke runner key: %w", err)
		}
		var existing sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT revoked_at FROM runner_keys
			WHERE organization_id=$1 AND runner_id=$2 AND key_id=$3`, organizationID, runnerID, keyID).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("revoke runner key: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("revoke runner key: load existing state: %w", err)
		}
		if !existing.Valid {
			return errors.New("revoke runner key: key state changed concurrently")
		}
		result = existing.Time
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return result.UTC(), nil
}

// LeaseNextJob expires stale work and atomically acquires the oldest compatible
// queued job. SKIP LOCKED allows several workers to lease without duplication.
func (s *Store) LeaseNextJob(ctx context.Context, organizationID, runnerID, runnerVersion string, mode execution.ExecutionMode, signatureProfile string, requestedSigners []execution.SignatureKeyRef, now time.Time, ttl time.Duration, compatibility execution.CompatibilityPolicy) (LeasedJob, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return LeasedJob{}, invalidInput(err)
	}
	if !runnerIDPattern.MatchString(runnerID) {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: invalid runner id"))
	}
	if mode != execution.ExecutionManaged && mode != execution.ExecutionConnector && mode != execution.ExecutionCI {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: invalid execution mode"))
	}
	if strings.TrimSpace(runnerVersion) == "" || !versionAllowed(compatibility.RunnerVersions, runnerVersion) {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: runner version is not compatible"))
	}
	if now.IsZero() || !isUTC(now) {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: lease time must be a non-zero UTC timestamp"))
	}
	if ttl < 30*time.Second || ttl > time.Hour {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: lease duration must be between 30 seconds and 1 hour"))
	}
	if err := execution.ValidateHybridSignatureKeyRefs(signatureProfile, requestedSigners); err != nil {
		return LeasedJob{}, invalidInput(err)
	}
	signers := [2]execution.SignatureKeyRef{requestedSigners[0], requestedSigners[1]}
	if !runnerIDPattern.MatchString(signers[0].KeyID) || !runnerIDPattern.MatchString(signers[1].KeyID) {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: invalid lease signer key id"))
	}
	var leased LeasedJob
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		for _, signer := range signers {
			var signerReady bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM runner_keys WHERE organization_id=$1 AND runner_id=$2
				AND key_id=$3 AND algorithm=$4 AND valid_from <= $5 AND valid_until >= $5
				AND (revoked_at IS NULL OR revoked_at > $5)
			)`, organizationID, runnerID, signer.KeyID, signer.Algorithm, now).Scan(&signerReady); err != nil {
				return fmt.Errorf("lease scan job: verify hybrid runner registration: %w", err)
			}
			if !signerReady {
				return ErrRunnerNotReady
			}
		}
		if _, err := tx.ExecContext(ctx, `WITH expired AS (
			UPDATE scan_leases SET active=false,version=version+1
			WHERE organization_id=$1 AND active AND expires_at < $2
			RETURNING job_id
		) UPDATE scan_jobs AS jobs SET
			state=CASE WHEN jobs.deadline > $2 THEN 'QUEUED' ELSE 'FAILED' END,
			version=jobs.version+1,updated_at=$2
		FROM expired WHERE jobs.organization_id=$1 AND jobs.id=expired.job_id AND jobs.state='RUNNING'`, organizationID, now); err != nil {
			return fmt.Errorf("lease scan job: expire stale leases: %w", err)
		}

		var jobJSON []byte
		var jobID string
		err := tx.QueryRowContext(ctx, `SELECT id,job_json,version FROM scan_jobs
			WHERE organization_id=$1 AND state='QUEUED' AND execution_mode=$2 AND deadline>$3
			ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1`, organizationID, mode, now).Scan(&jobID, &jobJSON, &leased.JobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoJobAvailable
		}
		if err != nil {
			return fmt.Errorf("lease scan job: select candidate: %w", err)
		}
		job, err := execution.ParseJob(jobJSON)
		if err != nil {
			return fmt.Errorf("lease scan job: invalid stored job %q: %w", jobID, err)
		}
		var attempt uint64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(attempt),0)+1 FROM scan_leases WHERE organization_id=$1 AND job_id=$2`, organizationID, jobID).Scan(&attempt); err != nil {
			return fmt.Errorf("lease scan job: determine attempt: %w", err)
		}
		leaseID, err := randomID("lease-")
		if err != nil {
			return err
		}
		expiresAt := now.Add(ttl)
		if expiresAt.After(job.Deadline) {
			expiresAt = job.Deadline
		}
		if !expiresAt.After(now) {
			return ErrNoJobAvailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_leases(
			organization_id,id,job_id,runner_id,attempt,acquired_at,expires_at,
			signature_profile,ml_dsa_key_id,ed25519_key_id
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, organizationID, leaseID, jobID, runnerID, attempt, now, expiresAt,
			signatureProfile, signers[0].KeyID, signers[1].KeyID)
		if err != nil {
			return fmt.Errorf("lease scan job: create lease: %w", err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state='RUNNING',version=version+1,updated_at=$1
			WHERE organization_id=$2 AND id=$3 AND state='QUEUED' AND version=$4`, now, organizationID, jobID, leased.JobVersion)
		if err != nil {
			return fmt.Errorf("lease scan job: transition job: %w", err)
		}
		if err := requireOneRow(result, "lease scan job: concurrent job transition"); err != nil {
			return err
		}
		leased.Job = job
		leased.JobVersion++
		leased.Lease = execution.ResultLease{ID: leaseID, Attempt: attempt, JobID: jobID,
			OrganizationID: organizationID, RunnerID: runnerID, SignatureProfile: signatureProfile, Signers: signers,
			AcquiredAt: now, ExpiresAt: expiresAt, Active: true}
		return insertAudit(ctx, tx, organizationID, "runner", runnerID, "scan_job.leased", "scan_job", jobID,
			map[string]any{"lease_id": leaseID, "attempt": attempt, "expires_at": expiresAt,
				"signature_profile": signatureProfile, "signers": signers})
	})
	if err != nil {
		return LeasedJob{}, err
	}
	return leased, nil
}

// AcceptResult verifies and commits a signed submission while holding the job
// row lock. The result, receipt, inactive lease, and terminal state are one
// transaction, so an API response can never outrun durable acceptance.
func (s *Store) AcceptResult(ctx context.Context, organizationID string, submission execution.ResultSubmission, receivedAt time.Time, compatibility execution.CompatibilityPolicy) (execution.AcceptanceDecision, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return execution.AcceptanceDecision{}, invalidInput(err)
	}
	if submission.Envelope.OrganizationID != organizationID {
		return execution.AcceptanceDecision{}, invalidInput(errors.New("accept result: authenticated organization does not match submission"))
	}
	if receivedAt.IsZero() || !isUTC(receivedAt) {
		return execution.AcceptanceDecision{}, invalidInput(errors.New("accept result: received time must be a non-zero UTC timestamp"))
	}
	var decision execution.AcceptanceDecision
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state execution.JobState
		var jobJSON []byte
		var jobVersion int64
		err := tx.QueryRowContext(ctx, `SELECT state,job_json,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, submission.Envelope.JobID).Scan(&state, &jobJSON, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept result: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("accept result: load job: %w", err)
		}
		job, err := execution.ParseJob(jobJSON)
		if err != nil {
			return fmt.Errorf("accept result: invalid stored job: %w", err)
		}
		lease, leaseVersion, err := loadLease(ctx, tx, organizationID, submission.LeaseID)
		if err != nil {
			return err
		}
		key, err := loadRunnerKey(ctx, tx, organizationID, submission.Envelope.Runner.ID, submission.KeyID)
		if err != nil {
			return err
		}
		receipt, err := loadReceipt(ctx, tx, organizationID, submission.Envelope.JobID, submission.IdempotencyKey)
		if err != nil {
			return err
		}
		decision, err = execution.AcceptResultSubmission(execution.AcceptanceInput{
			ReceivedAt: receivedAt, JobState: state, Job: job, Lease: lease, Key: key,
			Compatibility: compatibility, ExistingReceipt: receipt,
		}, submission)
		if err != nil {
			return invalidInput(err)
		}
		if decision.Status == execution.AcceptanceDuplicate {
			return nil
		}
		submissionJSON, err := json.Marshal(submission)
		if err != nil {
			return fmt.Errorf("accept result: encode submission: %w", err)
		}
		envelopeJSON, err := json.Marshal(submission.Envelope)
		if err != nil {
			return fmt.Errorf("accept result: encode envelope: %w", err)
		}
		reportJSON, err := json.Marshal(submission.Envelope.Report)
		if err != nil {
			return fmt.Errorf("accept result: encode report: %w", err)
		}
		receiptValue := decision.Receipt
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_results(
			organization_id,job_id,outcome,result_schema_version,report_schema_version,runner_id,signature_profile,key_id,
			envelope_digest,submission_json,envelope_json,report_json,accepted_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, organizationID, receiptValue.JobID,
			receiptValue.Outcome, submission.Envelope.SchemaVersion, submission.Envelope.Report.SchemaVersion,
			receiptValue.RunnerID, receiptValue.SignatureProfile, receiptValue.KeyID, receiptValue.EnvelopeDigest, submissionJSON, envelopeJSON,
			reportJSON, receiptValue.AcceptedAt)
		if err != nil {
			return fmt.Errorf("accept result: persist result: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO result_receipts(
			organization_id,job_id,idempotency_key,runner_id,lease_id,lease_attempt,signature_profile,key_id,
			submission_digest,envelope_digest,outcome,accepted_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, organizationID, receiptValue.JobID,
			receiptValue.IdempotencyKey, receiptValue.RunnerID, receiptValue.LeaseID, receiptValue.LeaseAttempt,
			receiptValue.SignatureProfile, receiptValue.KeyID, receiptValue.SubmissionDigest, receiptValue.EnvelopeDigest, receiptValue.Outcome,
			receiptValue.AcceptedAt)
		if err != nil {
			return fmt.Errorf("accept result: persist receipt: %w", err)
		}
		leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET active=false,version=version+1
			WHERE organization_id=$1 AND id=$2 AND active AND version=$3`, organizationID, lease.ID, leaseVersion)
		if err != nil {
			return fmt.Errorf("accept result: close lease: %w", err)
		}
		if err := requireOneRow(leaseResult, "accept result: concurrent lease transition"); err != nil {
			return err
		}
		jobResult, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state=$1,version=version+1,updated_at=$2
			WHERE organization_id=$3 AND id=$4 AND state='RUNNING' AND version=$5`, receiptValue.Outcome,
			receiptValue.AcceptedAt, organizationID, receiptValue.JobID, jobVersion)
		if err != nil {
			return fmt.Errorf("accept result: transition job: %w", err)
		}
		if err := requireOneRow(jobResult, "accept result: concurrent job transition"); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "runner", receiptValue.RunnerID, "scan_result.accepted", "scan_job", receiptValue.JobID,
			map[string]any{"lease_id": receiptValue.LeaseID, "attempt": receiptValue.LeaseAttempt,
				"outcome": receiptValue.Outcome, "envelope_digest": receiptValue.EnvelopeDigest,
				"signature_profile": receiptValue.SignatureProfile})
	})
	if err != nil {
		return execution.AcceptanceDecision{}, err
	}
	return decision, nil
}

// AcceptHybridResult verifies both lease-bound signatures and atomically
// persists the full submission, receipt, closed lease, terminal job state, and
// audit event. No partial acceptance state can commit.
func (s *Store) AcceptHybridResult(ctx context.Context, organizationID string, submission execution.HybridResultSubmission, receivedAt time.Time, compatibility execution.CompatibilityPolicy) (execution.AcceptanceDecision, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return execution.AcceptanceDecision{}, invalidInput(err)
	}
	if submission.Envelope.OrganizationID != organizationID {
		return execution.AcceptanceDecision{}, invalidInput(errors.New("accept hybrid result: authenticated organization does not match submission"))
	}
	if receivedAt.IsZero() || !isUTC(receivedAt) {
		return execution.AcceptanceDecision{}, invalidInput(errors.New("accept hybrid result: received time must be a non-zero UTC timestamp"))
	}
	var decision execution.AcceptanceDecision
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state execution.JobState
		var jobJSON []byte
		var jobVersion int64
		err := tx.QueryRowContext(ctx, `SELECT state,job_json,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, submission.Envelope.JobID).Scan(&state, &jobJSON, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept hybrid result: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("accept hybrid result: load job: %w", err)
		}
		job, err := execution.ParseJob(jobJSON)
		if err != nil {
			return fmt.Errorf("accept hybrid result: invalid stored job: %w", err)
		}
		lease, leaseVersion, err := loadLease(ctx, tx, organizationID, submission.LeaseID)
		if err != nil {
			return err
		}
		if lease.SignatureProfile != execution.HybridSignatureProfile {
			return invalidInput(errors.New("accept hybrid result: lease does not require the hybrid signature profile"))
		}
		keys := [2]execution.RunnerVerificationKey{}
		for index, signer := range lease.Signers {
			keys[index], err = loadRunnerKey(ctx, tx, organizationID, submission.Envelope.Runner.ID, signer.KeyID)
			if err != nil {
				return err
			}
		}
		receipt, err := loadReceipt(ctx, tx, organizationID, submission.Envelope.JobID, submission.IdempotencyKey)
		if err != nil {
			return err
		}
		decision, err = execution.AcceptHybridResultSubmission(execution.HybridAcceptanceInput{
			ReceivedAt: receivedAt, JobState: state, Job: job, Lease: lease, Keys: keys,
			Compatibility: compatibility, ExistingReceipt: receipt,
		}, submission)
		if err != nil {
			return invalidInput(err)
		}
		if decision.Status == execution.AcceptanceDuplicate {
			return nil
		}
		submissionJSON, err := json.Marshal(submission)
		if err != nil {
			return fmt.Errorf("accept hybrid result: encode submission: %w", err)
		}
		envelopeJSON, err := json.Marshal(submission.Envelope)
		if err != nil {
			return fmt.Errorf("accept hybrid result: encode envelope: %w", err)
		}
		reportJSON, err := json.Marshal(submission.Envelope.Report)
		if err != nil {
			return fmt.Errorf("accept hybrid result: encode report: %w", err)
		}
		receiptValue := decision.Receipt
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_results(
			organization_id,job_id,outcome,result_schema_version,report_schema_version,runner_id,
			signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,envelope_digest,
			submission_json,envelope_json,report_json,accepted_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, organizationID, receiptValue.JobID,
			receiptValue.Outcome, submission.Envelope.SchemaVersion, submission.Envelope.Report.SchemaVersion,
			receiptValue.RunnerID, receiptValue.SignatureProfile, nil, receiptValue.Signers[0].KeyID,
			receiptValue.Signers[1].KeyID, receiptValue.EnvelopeDigest, submissionJSON, envelopeJSON, reportJSON,
			receiptValue.AcceptedAt)
		if err != nil {
			return fmt.Errorf("accept hybrid result: persist result: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO result_receipts(
			organization_id,job_id,idempotency_key,runner_id,lease_id,lease_attempt,
			signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,submission_digest,
			envelope_digest,outcome,accepted_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, organizationID, receiptValue.JobID,
			receiptValue.IdempotencyKey, receiptValue.RunnerID, receiptValue.LeaseID, receiptValue.LeaseAttempt,
			receiptValue.SignatureProfile, nil, receiptValue.Signers[0].KeyID, receiptValue.Signers[1].KeyID,
			receiptValue.SubmissionDigest, receiptValue.EnvelopeDigest, receiptValue.Outcome, receiptValue.AcceptedAt)
		if err != nil {
			return fmt.Errorf("accept hybrid result: persist receipt: %w", err)
		}
		leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET active=false,version=version+1
			WHERE organization_id=$1 AND id=$2 AND active AND version=$3`, organizationID, lease.ID, leaseVersion)
		if err != nil {
			return fmt.Errorf("accept hybrid result: close lease: %w", err)
		}
		if err := requireOneRow(leaseResult, "accept hybrid result: concurrent lease transition"); err != nil {
			return err
		}
		jobResult, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state=$1,version=version+1,updated_at=$2
			WHERE organization_id=$3 AND id=$4 AND state='RUNNING' AND version=$5`, receiptValue.Outcome,
			receiptValue.AcceptedAt, organizationID, receiptValue.JobID, jobVersion)
		if err != nil {
			return fmt.Errorf("accept hybrid result: transition job: %w", err)
		}
		if err := requireOneRow(jobResult, "accept hybrid result: concurrent job transition"); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "runner", receiptValue.RunnerID, "scan_result.accepted", "scan_job", receiptValue.JobID,
			map[string]any{"lease_id": receiptValue.LeaseID, "attempt": receiptValue.LeaseAttempt,
				"outcome": receiptValue.Outcome, "envelope_digest": receiptValue.EnvelopeDigest,
				"signature_profile": receiptValue.SignatureProfile, "signers": receiptValue.Signers})
	})
	if err != nil {
		return execution.AcceptanceDecision{}, err
	}
	return decision, nil
}

func (s *Store) withTenantTx(ctx context.Context, organizationID string, isolation sql.IsolationLevel, fn func(*sql.Tx) error) error {
	for attempt := 1; attempt <= maxTransactionAttempts; attempt++ {
		err := s.runTenantTx(ctx, organizationID, isolation, fn)
		if err == nil {
			return nil
		}
		if !isRetryableTransactionError(err) || attempt == maxTransactionAttempts {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return errors.New("postgres control plane: transaction retry limit exhausted")
}

func (s *Store) runTenantTx(ctx context.Context, organizationID string, isolation sql.IsolationLevel, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: isolation})
	if err != nil {
		return fmt.Errorf("postgres control plane: begin tenant transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
		return fmt.Errorf("postgres control plane: set tenant context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres control plane: commit tenant transaction: %w", err)
	}
	return nil
}

type sqlStateError interface {
	SQLState() string
}

func isRetryableTransactionError(err error) bool {
	var state sqlStateError
	if !errors.As(err, &state) {
		return false
	}
	switch state.SQLState() {
	case "40001", "40P01":
		return true
	default:
		return false
	}
}

func hasSQLState(err error, code string) bool {
	var state sqlStateError
	return errors.As(err, &state) && state.SQLState() == code
}

func loadLease(ctx context.Context, tx *sql.Tx, organizationID, leaseID string) (execution.ResultLease, int64, error) {
	var lease execution.ResultLease
	var attempt int64
	var version int64
	var mlKeyID, edKeyID sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT id,attempt,job_id,organization_id,runner_id,signature_profile,ml_dsa_key_id,ed25519_key_id,acquired_at,expires_at,active,version
		FROM scan_leases WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, leaseID).Scan(
		&lease.ID, &attempt, &lease.JobID, &lease.OrganizationID, &lease.RunnerID, &lease.SignatureProfile, &mlKeyID, &edKeyID, &lease.AcquiredAt,
		&lease.ExpiresAt, &lease.Active, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return execution.ResultLease{}, 0, fmt.Errorf("accept result: lease: %w", ErrNotFound)
	}
	if err != nil {
		return execution.ResultLease{}, 0, fmt.Errorf("accept result: load lease: %w", err)
	}
	if attempt <= 0 {
		return execution.ResultLease{}, 0, errors.New("accept result: stored lease attempt is invalid")
	}
	lease.Attempt = uint64(attempt)
	switch lease.SignatureProfile {
	case execution.LegacySignatureProfile:
		if mlKeyID.Valid || edKeyID.Valid {
			return execution.ResultLease{}, 0, errors.New("accept result: stored legacy lease has hybrid signers")
		}
	case execution.HybridSignatureProfile:
		if !mlKeyID.Valid || !edKeyID.Valid {
			return execution.ResultLease{}, 0, errors.New("accept result: stored hybrid lease is missing signers")
		}
		lease.Signers = execution.HybridSignatureKeyRefs(mlKeyID.String, edKeyID.String)
	default:
		return execution.ResultLease{}, 0, errors.New("accept result: stored lease has unsupported signature profile")
	}
	lease.AcquiredAt = lease.AcquiredAt.UTC()
	lease.ExpiresAt = lease.ExpiresAt.UTC()
	return lease, version, nil
}

func loadRunnerKey(ctx context.Context, tx *sql.Tx, organizationID, runnerID, keyID string) (execution.RunnerVerificationKey, error) {
	var key execution.RunnerVerificationKey
	var publicKey []byte
	var revokedAt sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT organization_id,runner_id,key_id,algorithm,public_key,valid_from,valid_until,revoked_at
		FROM runner_keys WHERE organization_id=$1 AND runner_id=$2 AND key_id=$3`, organizationID, runnerID, keyID).Scan(
		&key.OrganizationID, &key.RunnerID, &key.KeyID, &key.Algorithm, &publicKey, &key.ValidFrom, &key.ValidUntil, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return execution.RunnerVerificationKey{}, fmt.Errorf("accept result: runner key: %w", ErrNotFound)
	}
	if err != nil {
		return execution.RunnerVerificationKey{}, fmt.Errorf("accept result: load runner key: %w", err)
	}
	key.PublicKey = append([]byte(nil), publicKey...)
	key.ValidFrom = key.ValidFrom.UTC()
	key.ValidUntil = key.ValidUntil.UTC()
	if revokedAt.Valid {
		key.RevokedAt = revokedAt.Time.UTC()
	}
	return key, nil
}

func loadReceipt(ctx context.Context, tx *sql.Tx, organizationID, jobID, idempotencyKey string) (*execution.ResultReceipt, error) {
	var receipt execution.ResultReceipt
	var attempt int64
	var legacyKeyID, mlKeyID, edKeyID sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT job_id,organization_id,runner_id,lease_id,lease_attempt,idempotency_key,
		submission_digest,envelope_digest,outcome,signature_profile,key_id,ml_dsa_key_id,ed25519_key_id,accepted_at FROM result_receipts
		WHERE organization_id=$1 AND job_id=$2 AND idempotency_key=$3`, organizationID, jobID, idempotencyKey).Scan(
		&receipt.JobID, &receipt.OrganizationID, &receipt.RunnerID, &receipt.LeaseID, &attempt,
		&receipt.IdempotencyKey, &receipt.SubmissionDigest, &receipt.EnvelopeDigest, &receipt.Outcome,
		&receipt.SignatureProfile, &legacyKeyID, &mlKeyID, &edKeyID, &receipt.AcceptedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("accept result: load receipt: %w", err)
	}
	if attempt <= 0 {
		return nil, errors.New("accept result: stored receipt attempt is invalid")
	}
	switch receipt.SignatureProfile {
	case execution.LegacySignatureProfile:
		if !legacyKeyID.Valid || mlKeyID.Valid || edKeyID.Valid {
			return nil, errors.New("accept result: stored legacy receipt has invalid signer binding")
		}
		receipt.KeyID = legacyKeyID.String
	case execution.HybridSignatureProfile:
		if legacyKeyID.Valid || !mlKeyID.Valid || !edKeyID.Valid {
			return nil, errors.New("accept result: stored hybrid receipt has invalid signer binding")
		}
		receipt.Signers = execution.HybridSignatureKeyRefs(mlKeyID.String, edKeyID.String)
	default:
		return nil, errors.New("accept result: stored receipt has unsupported signature profile")
	}
	receipt.LeaseAttempt = uint64(attempt)
	receipt.AcceptedAt = receipt.AcceptedAt.UTC()
	return &receipt, nil
}

func insertAudit(ctx context.Context, tx *sql.Tx, organizationID, actorType, actorID, action, objectType, objectID string, details any) error {
	body, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("write audit event: encode details: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events(
		organization_id,actor_type,actor_id,action,object_type,object_id,details
	) VALUES($1,$2,$3,$4,$5,$6,$7)`, organizationID, actorType, actorID, action, objectType, objectID, body)
	if err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

func requireOneRow(result sql.Result, message string) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: inspect update: %w", message, err)
	}
	if rows != 1 {
		return fmt.Errorf("%s: expected one row, updated %d", message, rows)
	}
	return nil
}

func invalidInput(err error) error {
	return fmt.Errorf("%w: %v", ErrInvalidInput, err)
}

func validateOrganizationID(value string) error {
	if !organizationIDPattern.MatchString(value) {
		return errors.New("postgres control plane: invalid organization id")
	}
	return nil
}

func validateAsset(asset execution.AssetContext) error {
	if !assetIDPattern.MatchString(asset.ID) {
		return errors.New("postgres control plane: invalid asset id")
	}
	if len(strings.TrimSpace(asset.Name)) == 0 || len(asset.Name) > 256 || len(strings.TrimSpace(asset.Platform)) == 0 || len(asset.Platform) > 128 {
		return errors.New("postgres control plane: asset name and platform are required and bounded")
	}
	if asset.Type != "repository" && asset.Type != "tls-endpoint" {
		return errors.New("postgres control plane: unsupported asset type")
	}
	if strings.TrimSpace(asset.Owner.DirectoryID) == "" || strings.TrimSpace(asset.Owner.Name) == "" || len(asset.Owner.Name) > 256 || len(asset.Owner.Email) < 3 || len(asset.Owner.Email) > 320 || !strings.Contains(asset.Owner.Email, "@") {
		return errors.New("postgres control plane: governed owner directory id, name, and email are required")
	}
	return nil
}

func validateRunnerKey(key execution.RunnerVerificationKey) error {
	if err := validateOrganizationID(key.OrganizationID); err != nil {
		return err
	}
	if !runnerIDPattern.MatchString(key.RunnerID) || !runnerIDPattern.MatchString(key.KeyID) {
		return errors.New("postgres control plane: invalid runner or key id")
	}
	if err := execution.ValidateRunnerPublicKey(key.Algorithm, key.PublicKey); err != nil {
		return fmt.Errorf("postgres control plane: invalid runner public key: %w", err)
	}
	if key.ValidFrom.IsZero() || key.ValidUntil.IsZero() || !isUTC(key.ValidFrom) || !isUTC(key.ValidUntil) || !key.ValidUntil.After(key.ValidFrom) {
		return errors.New("postgres control plane: runner key validity must use ordered non-zero UTC timestamps")
	}
	if !key.RevokedAt.IsZero() && !isUTC(key.RevokedAt) {
		return errors.New("postgres control plane: runner key revocation time must be UTC")
	}
	return nil
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value
}

func nullableTimePointer(value *time.Time) any {
	if value == nil {
		return nil
	}
	return *value
}

func randomID(prefix string) (string, error) {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("postgres control plane: generate id: %w", err)
	}
	return prefix + hex.EncodeToString(buffer), nil
}

func isUTC(value time.Time) bool {
	_, offset := value.Zone()
	return offset == 0
}

func versionAllowed(allowed []string, version string) bool {
	for _, candidate := range allowed {
		if strings.TrimSpace(candidate) == version {
			return true
		}
	}
	return false
}
