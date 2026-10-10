package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/providermanagement"
)

var (
	ErrNoJobAvailable          = errors.New("postgres control plane: no compatible job available")
	ErrNotFound                = errors.New("postgres control plane: record not found")
	ErrConflict                = errors.New("postgres control plane: record conflicts with existing state")
	ErrRunnerNotReady          = errors.New("postgres control plane: runner does not have the requested active hybrid verification-key pair")
	ErrCredentialNotAuthorized = errors.New("postgres control plane: repository credential request is not authorized")
	ErrInvalidInput            = errors.New("postgres control plane: invalid input")

	organizationIDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	assetIDPattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	runnerIDPattern             = organizationIDPattern
	actorIDPattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	policyProfileIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	relationshipIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	policyProfileVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
)

// Store persists hosted control-plane state. The supplied database handle must
// use the restricted pqcscan_app role for shared reads/lifecycle operations.
// Creation requires separately bound issuer/receiver pools. Migrations use a
// separate administrative handle; it cannot be a runtime creation fallback.
type Store struct {
	db                          *sql.DB
	jobIssuer                   *sql.DB
	resultReceiver              *sql.DB
	issuerIdentity              creationIdentity
	receiverIdentity            creationIdentity
	providerRuntimeCapabilities providermanagement.RuntimeCapabilitySource
}

// retryableDiscoveryConflict converts the unique-constraint visibility race
// produced by a SERIALIZABLE transaction waiting on an advisory lock into the
// same closed retry path as SQLSTATE 40001. The retry then observes the durable
// row and decides exact replay versus changed-content conflict normally.
type retryableDiscoveryConflict struct {
	cause error
}

func (err retryableDiscoveryConflict) Error() string {
	return "accept asset observation: concurrent delivery commit"
}
func (err retryableDiscoveryConflict) Unwrap() error    { return err.cause }
func (err retryableDiscoveryConflict) SQLState() string { return "40001" }

const maxTransactionAttempts = 4

type Organization struct {
	ID   string
	Name string
}

type LeasedJob struct {
	Job              execution.ScanJob
	Lease            execution.ResultLease
	JobVersion       int64
	AcquisitionGrant string
}

type JobLifecycle struct {
	JobID             string             `json:"job_id"`
	State             execution.JobState `json:"state"`
	CancelRequestedAt *time.Time         `json:"cancel_requested_at,omitempty"`
	TerminalReason    string             `json:"terminal_reason_code,omitempty"`
	TerminalAt        *time.Time         `json:"terminal_at,omitempty"`
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("postgres control plane: database is required")
	}
	return &Store{db: db}, nil
}

// NewWithProviderRuntimeCapabilities explicitly installs deployment-owned
// provider runtime authority. New remains fail-closed for every external
// provider activation or external rollback target.
func NewWithProviderRuntimeCapabilities(db *sql.DB, capabilities providermanagement.RuntimeCapabilitySource) (*Store, error) {
	if db == nil || capabilities == nil {
		return nil, errors.New("postgres control plane: database and provider runtime capabilities are required")
	}
	return &Store{db: db, providerRuntimeCapabilities: capabilities}, nil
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
	baselines := make([]providermanagement.BrowserChangePolicy, 0, 2)
	for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneAdministration, identityprofile.PlaneUser} {
		policy, err := providermanagement.BaselineBrowserChangePolicy(organization.ID, plane)
		if err != nil {
			return invalidInput(errors.New("postgres control plane: invalid provider change policy baseline"))
		}
		baselines = append(baselines, policy)
	}
	return s.withTenantTx(ctx, organization.ID, sql.LevelSerializable, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO organizations(id,name)
			VALUES($1,$2)
			ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,updated_at=now()`, organization.ID, organization.Name)
		if err != nil {
			return fmt.Errorf("upsert organization: %w", err)
		}
		var policyCreatedAt time.Time
		if err := tx.QueryRowContext(ctx, `SELECT date_trunc('second',clock_timestamp())`).Scan(&policyCreatedAt); err != nil {
			return fmt.Errorf("upsert organization: policy timestamp: %w", err)
		}
		policyCreatedAt = policyCreatedAt.UTC()
		for _, policy := range baselines {
			result, err := tx.ExecContext(ctx, `INSERT INTO web_provider_change_policies(
				organization_id,access_plane,version,schema_version,minimum_strength,
				maximum_authentication_age_seconds,require_approval,policy_digest,actor_subject,created_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(organization_id,access_plane,version) DO NOTHING`,
				organization.ID, policy.Plane, policy.Version, policy.SchemaVersion, policy.MinimumStrength,
				policy.MaximumAuthenticationAgeSeconds, policy.RequireApproval, policy.Digest,
				providermanagement.ProviderChangePolicyProvisioningActorSubject, policyCreatedAt)
			if err != nil {
				return fmt.Errorf("upsert organization: initialize provider change policy: %w", err)
			}
			inserted, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("upsert organization: inspect provider change policy initialization: %w", err)
			}
			if inserted == 1 {
				if err := insertAudit(ctx, tx, organization.ID, "system",
					providermanagement.ProviderChangePolicyProvisioningActorSubject,
					"identity_provider.change_policy_initialized", "identity_provider_change_policy", string(policy.Plane),
					map[string]any{"version": policy.Version, "policy_digest": policy.Digest}); err != nil {
					return err
				}
			}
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

// AcceptAssetObservation persists a normalized, authenticated observation and
// its scan intent atomically. It does not resolve policy or create a scan job.
// Exact delivery replays return the original record and never duplicate an
// intent or audit event.
func (s *Store) AcceptAssetObservation(ctx context.Context, organizationID string, observation discovery.Observation, acceptedAt time.Time) (discovery.DurableAcceptance, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return discovery.DurableAcceptance{}, invalidInput(err)
	}
	if err := discovery.ValidateObservation(observation); err != nil {
		return discovery.DurableAcceptance{}, invalidInput(err)
	}
	if observation.OrganizationID != organizationID {
		return discovery.DurableAcceptance{}, invalidInput(errors.New("accept asset observation: authenticated organization does not match observation"))
	}
	if acceptedAt.IsZero() || !isUTC(acceptedAt) {
		return discovery.DurableAcceptance{}, invalidInput(errors.New("accept asset observation: accepted_at must be a non-zero UTC timestamp"))
	}
	incomingDigest, err := discovery.ObservationDigest(observation)
	if err != nil {
		return discovery.DurableAcceptance{}, fmt.Errorf("accept asset observation: digest observation: %w", err)
	}
	body, err := json.Marshal(observation)
	if err != nil {
		return discovery.DurableAcceptance{}, fmt.Errorf("accept asset observation: encode normalized observation: %w", err)
	}
	var result discovery.DurableAcceptance
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		result = discovery.DurableAcceptance{}
		// Newlines cannot occur in any validated identity, so this remains an
		// unambiguous PostgreSQL text key without using prohibited NUL bytes.
		deliveryLock := organizationID + "\n" + observation.Source.IntegrationID + "\n" + observation.Source.DeliveryID
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, deliveryLock); err != nil {
			return fmt.Errorf("accept asset observation: lock delivery: %w", err)
		}
		var governedAssetID string
		err := tx.QueryRowContext(ctx, `SELECT id FROM assets WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, observation.AssetID).Scan(&governedAssetID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept asset observation: governed asset %q: %w", observation.AssetID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("accept asset observation: lock governed asset: %w", err)
		}
		if observation.Source.Kind == discovery.SourceRepositoryCollector {
			if err := validateCollectorObservationAuthority(ctx, tx, organizationID, observation, acceptedAt); err != nil {
				return err
			}
		}

		existing, found, err := loadAssetObservation(ctx, tx, organizationID, observation.Source.IntegrationID, observation.Source.DeliveryID)
		if err != nil {
			return err
		}
		if found {
			if existing.ObservationDigest != incomingDigest {
				return discovery.ErrReplayConflict
			}
			result.Acceptance = discovery.Acceptance{Record: existing, Replay: true}
			return nil
		}
		retired, err := assetLifecycleRetired(ctx, tx, organizationID, observation.AssetID)
		if err != nil {
			return err
		}
		if retired {
			return discovery.ErrAssetRetired
		}

		previous, found, err := loadLatestAssetObservation(ctx, tx, organizationID, observation.AssetID)
		if err != nil {
			return err
		}
		var previousPointer *discovery.Record
		if found {
			previousPointer = &previous
		}
		record, err := discovery.Reconcile(previousPointer, observation, acceptedAt)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO asset_observations(
			organization_id,integration_id,delivery_id,observation_id,asset_id,schema_version,
			source_kind,target_kind,repository_id,repository_ref,commit_sha,observed_at,accepted_at,
			observation_digest,state_digest,lifecycle,normalized_json
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			organizationID, observation.Source.IntegrationID, observation.Source.DeliveryID,
			observation.ObservationID, observation.AssetID, observation.SchemaVersion,
			observation.Source.Kind, observation.Target.Kind, observation.Target.RepositoryID,
			observation.Target.Ref, observation.Target.CommitSHA, observation.ObservedAt, acceptedAt,
			record.ObservationDigest, record.StateDigest, record.Lifecycle, body)
		if err != nil {
			if hasSQLState(err, "23505") {
				return retryableDiscoveryConflict{cause: err}
			}
			return fmt.Errorf("accept asset observation: persist observation: %w", err)
		}
		result.Acceptance = discovery.Acceptance{Record: record}
		if record.Lifecycle == discovery.LifecycleNew || record.Lifecycle == discovery.LifecycleChanged {
			intent := discovery.ScanIntent{SchemaVersion: discovery.ScanIntentSchemaVersion,
				OrganizationID: organizationID, AssetID: observation.AssetID,
				ObservationDigest: record.ObservationDigest, StateDigest: record.StateDigest,
				Reason: record.Lifecycle, State: discovery.ScanIntentPending, CreatedAt: acceptedAt}
			_, err = tx.ExecContext(ctx, `INSERT INTO discovery_scan_intents(
				organization_id,observation_digest,asset_id,schema_version,state_digest,reason,state,created_at
			) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, organizationID, intent.ObservationDigest,
				intent.AssetID, intent.SchemaVersion, intent.StateDigest, intent.Reason, intent.State, intent.CreatedAt)
			if err != nil {
				return fmt.Errorf("accept asset observation: persist scan intent: %w", err)
			}
			result.Intent = &intent
		}
		if err := insertAudit(ctx, tx, organizationID, "system", "discovery-intake", "asset_observation.accepted", "asset_observation", record.ObservationDigest,
			map[string]any{"asset_id": observation.AssetID, "integration_id": observation.Source.IntegrationID,
				"lifecycle": record.Lifecycle, "state_digest": record.StateDigest}); err != nil {
			return err
		}
		if result.Intent != nil {
			return insertAudit(ctx, tx, organizationID, "system", "discovery-intake", "discovery_scan_intent.created", "discovery_scan_intent", record.ObservationDigest,
				map[string]any{"asset_id": observation.AssetID, "reason": record.Lifecycle, "state_digest": record.StateDigest})
		}
		return nil
	})
	if err != nil {
		return discovery.DurableAcceptance{}, err
	}
	return result, nil
}

func validateCollectorObservationAuthority(ctx context.Context, tx *sql.Tx, organizationID string,
	observation discovery.Observation, acceptedAt time.Time) error {
	var body []byte
	var completed bool
	err := tx.QueryRowContext(ctx, `SELECT authority.authority_json,
		EXISTS(SELECT 1 FROM discovery_collector_run_outcomes AS outcome
			WHERE outcome.organization_id=authority.organization_id AND outcome.run_id=authority.run_id)
		FROM discovery_collector_run_authorities AS authority
		WHERE authority.organization_id=$1 AND authority.run_id=$2`, organizationID, observation.Source.DeliveryID).
		Scan(&body, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("accept collector observation: authority: %w", ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("accept collector observation: load authority: %w", err)
	}
	var authority discovery.CollectorAuthority
	if json.Unmarshal(body, &authority) != nil || completed || !acceptedAt.Before(authority.ExpiresAt) ||
		authority.OrganizationID != organizationID || authority.RunID != observation.Source.DeliveryID ||
		authority.AssetID != observation.AssetID || authority.IntegrationID != observation.Source.IntegrationID ||
		authority.RepositoryID != observation.Target.RepositoryID || authority.Ref != observation.Target.Ref {
		return fmt.Errorf("accept collector observation: authority mismatch: %w", ErrCredentialNotAuthorized)
	}
	return nil
}

func loadAssetObservation(ctx context.Context, tx *sql.Tx, organizationID, integrationID, deliveryID string) (discovery.Record, bool, error) {
	return scanAssetObservation(tx.QueryRowContext(ctx, `SELECT normalized_json,organization_id,integration_id,delivery_id,
		observation_id,asset_id,schema_version,source_kind,target_kind,repository_id,repository_ref,commit_sha,observed_at,
		observation_digest,state_digest,lifecycle,accepted_at
		FROM asset_observations WHERE organization_id=$1 AND integration_id=$2 AND delivery_id=$3`, organizationID, integrationID, deliveryID),
		organizationID, "", integrationID, deliveryID)
}

func loadLatestAssetObservation(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (discovery.Record, bool, error) {
	return scanAssetObservation(tx.QueryRowContext(ctx, `SELECT normalized_json,organization_id,integration_id,delivery_id,
		observation_id,asset_id,schema_version,source_kind,target_kind,repository_id,repository_ref,commit_sha,observed_at,
		observation_digest,state_digest,lifecycle,accepted_at
		FROM asset_observations WHERE organization_id=$1 AND asset_id=$2
		ORDER BY observed_at DESC,accepted_at DESC,observation_digest DESC LIMIT 1`, organizationID, assetID),
		organizationID, assetID, "", "")
}

type rowScanner interface {
	Scan(...any) error
}

func scanAssetObservation(row rowScanner, expectedOrganizationID, expectedAssetID, expectedIntegrationID, expectedDeliveryID string) (discovery.Record, bool, error) {
	var body []byte
	var record discovery.Record
	var organizationID, integrationID, deliveryID, observationID, assetID, schemaVersion string
	var sourceKind, targetKind, repositoryID, repositoryRef, commitSHA string
	var observedAt time.Time
	if err := row.Scan(&body, &organizationID, &integrationID, &deliveryID, &observationID, &assetID, &schemaVersion,
		&sourceKind, &targetKind, &repositoryID, &repositoryRef, &commitSHA, &observedAt,
		&record.ObservationDigest, &record.StateDigest, &record.Lifecycle, &record.AcceptedAt); errors.Is(err, sql.ErrNoRows) {
		return discovery.Record{}, false, nil
	} else if err != nil {
		return discovery.Record{}, false, fmt.Errorf("load asset observation: %w", err)
	}
	if err := json.Unmarshal(body, &record.Observation); err != nil || discovery.ValidateObservation(record.Observation) != nil {
		return discovery.Record{}, false, errors.New("load asset observation: persisted normalized record failed validation")
	}
	if record.Observation.OrganizationID != organizationID || record.Observation.Source.IntegrationID != integrationID ||
		record.Observation.Source.DeliveryID != deliveryID || record.Observation.ObservationID != observationID ||
		record.Observation.AssetID != assetID || record.Observation.SchemaVersion != schemaVersion ||
		record.Observation.Source.Kind != sourceKind || record.Observation.Target.Kind != targetKind ||
		record.Observation.Target.RepositoryID != repositoryID || record.Observation.Target.Ref != repositoryRef ||
		record.Observation.Target.CommitSHA != commitSHA || !record.Observation.ObservedAt.Equal(observedAt) {
		return discovery.Record{}, false, errors.New("load asset observation: normalized record does not match relational identity")
	}
	if organizationID != expectedOrganizationID || (expectedAssetID != "" && assetID != expectedAssetID) ||
		(expectedIntegrationID != "" && integrationID != expectedIntegrationID) ||
		(expectedDeliveryID != "" && deliveryID != expectedDeliveryID) {
		return discovery.Record{}, false, errors.New("load asset observation: persisted record does not match requested identity")
	}
	observationDigest, err := discovery.ObservationDigest(record.Observation)
	if err != nil || observationDigest != record.ObservationDigest {
		return discovery.Record{}, false, errors.New("load asset observation: persisted observation digest mismatch")
	}
	stateDigest, err := discovery.StateDigest(record.Observation)
	if err != nil || stateDigest != record.StateDigest {
		return discovery.Record{}, false, errors.New("load asset observation: persisted state digest mismatch")
	}
	if record.Lifecycle != discovery.LifecycleNew && record.Lifecycle != discovery.LifecycleChanged && record.Lifecycle != discovery.LifecycleUnchanged {
		return discovery.Record{}, false, errors.New("load asset observation: persisted lifecycle is invalid")
	}
	record.AcceptedAt = record.AcceptedAt.UTC()
	return record, true, nil
}

// CreateJob persists a validated immutable job only when its asset snapshot
// matches the current governed asset record. It retains schema-1.0 support
// solely for historical/migration callers; the authenticated API and automatic
// dispatcher create only policy-bound schema-1.1 work.
func (s *Store) CreateJob(ctx context.Context, job execution.ScanJob) error {
	if err := execution.ValidateJob(job); err != nil {
		return invalidInput(err)
	}
	// An explicit allow-list prevents future parseable schemas from becoming
	// queueable merely because the generic job validator learns their shape.
	switch job.SchemaVersion {
	case execution.JobSchemaVersion, execution.PolicyJobSchemaVersion, execution.NPMJobSchemaVersion:
	case execution.SourceContextJobSchemaVersion:
		return invalidInput(errors.New("create scan job: report 1.7 issuance is disabled"))
	default:
		return invalidInput(errors.New("create scan job: unsupported job schema version"))
	}
	body, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("create scan job: encode job: %w", err)
	}
	return s.withCreationTenantTx(ctx, job.OrganizationID, jobIssuerRole, func(tx *sql.Tx) error {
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
		if job.SchemaVersion == execution.PolicyJobSchemaVersion || job.SchemaVersion == execution.NPMJobSchemaVersion {
			reportVersion := "1.5.0"
			if job.SchemaVersion == execution.NPMJobSchemaVersion {
				reportVersion = "1.6.0"
			}
			profile, _, err := loadSelectedPolicy(ctx, tx, job.OrganizationID, job.Policy)
			if err != nil || policyeval.ValidateExecutableProfile(profile) != nil || !policyprofile.ActiveAt(profile, job.RequestedAt) || !versionAllowed(profile.Compatibility.JobSchemaVersions, job.SchemaVersion) || !versionAllowed(profile.Compatibility.ReportSchemaVersions, reportVersion) || (len(profile.Compatibility.RulesetDigests) > 0 && !versionAllowed(profile.Compatibility.RulesetDigests, job.Ruleset.Digest)) {
				return invalidInput(errors.New("create scan job: selected policy is unavailable or inactive"))
			}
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
	return s.leaseNextJob(ctx, organizationID, runnerID, runnerVersion, mode, signatureProfile, requestedSigners, now, ttl, compatibility, false, false)
}

// LeaseNextPolicyJob admits a runner that explicitly supports the hosted
// policy-result contract. It may also drain historical legacy work.
func (s *Store) LeaseNextPolicyJob(ctx context.Context, organizationID, runnerID, runnerVersion string, mode execution.ExecutionMode, signatureProfile string, requestedSigners []execution.SignatureKeyRef, now time.Time, ttl time.Duration, compatibility execution.CompatibilityPolicy) (LeasedJob, error) {
	return s.leaseNextJob(ctx, organizationID, runnerID, runnerVersion, mode, signatureProfile, requestedSigners, now, ttl, compatibility, true, false)
}

// LeaseNextNPMJob is the exact policy-plus-report-1.6 capability path. Older
// runner requests cannot select queued schema-1.2 jobs.
func (s *Store) LeaseNextNPMJob(ctx context.Context, organizationID, runnerID, runnerVersion string, mode execution.ExecutionMode, signatureProfile string, requestedSigners []execution.SignatureKeyRef, now time.Time, ttl time.Duration, compatibility execution.CompatibilityPolicy) (LeasedJob, error) {
	return s.leaseNextJob(ctx, organizationID, runnerID, runnerVersion, mode, signatureProfile, requestedSigners, now, ttl, compatibility, true, true)
}

func (s *Store) leaseNextJob(ctx context.Context, organizationID, runnerID, runnerVersion string, mode execution.ExecutionMode, signatureProfile string, requestedSigners []execution.SignatureKeyRef, now time.Time, ttl time.Duration, compatibility execution.CompatibilityPolicy, policyReady, npmReady bool) (LeasedJob, error) {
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
	if policyReady && (!versionAllowed(compatibility.ResultSchemaVersions, execution.PolicyResultSchemaVersion) || !versionAllowed(compatibility.ReportSchemaVersions, "1.5.0")) {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: policy-bound result compatibility is unavailable"))
	}
	if npmReady && !versionAllowed(compatibility.ReportSchemaVersions, "1.6.0") {
		return LeasedJob{}, invalidInput(errors.New("postgres control plane: npm report compatibility is unavailable"))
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
	acquisitionGrant, acquisitionGrantDigest, err := newAcquisitionGrant()
	if err != nil {
		return LeasedJob{}, err
	}
	var leased LeasedJob
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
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
			state=CASE
				WHEN jobs.cancel_requested_at IS NOT NULL THEN 'CANCELLED'
				WHEN jobs.deadline > $2 THEN 'QUEUED'
				ELSE 'FAILED'
			END,
			terminal_reason_code=CASE
				WHEN jobs.cancel_requested_at IS NOT NULL THEN 'CANCELLED_BY_ADMIN'
				WHEN jobs.deadline <= $2 THEN 'JOB_DEADLINE_EXCEEDED'
				ELSE NULL
			END,
			terminal_at=CASE
				WHEN jobs.cancel_requested_at IS NOT NULL OR jobs.deadline <= $2 THEN $2
				ELSE NULL
			END,
			version=jobs.version+1,updated_at=$2
		FROM expired WHERE jobs.organization_id=$1 AND jobs.id=expired.job_id AND jobs.state='RUNNING'`, organizationID, now); err != nil {
			return fmt.Errorf("lease scan job: expire stale leases: %w", err)
		}

		var jobJSON []byte
		var jobID string
		var storedJobSchema string
		err := tx.QueryRowContext(ctx, `SELECT id,job_json,job_schema_version,version FROM scan_jobs
			WHERE organization_id=$1 AND state='QUEUED' AND execution_mode=$2 AND deadline>$3
			AND (job_schema_version='1.0.0' OR ($4 AND job_schema_version='1.1.0') OR ($5 AND job_schema_version='1.2.0'))
			ORDER BY requested_at,id FOR UPDATE SKIP LOCKED LIMIT 1`, organizationID, mode, now, policyReady, npmReady).Scan(&jobID, &jobJSON, &storedJobSchema, &leased.JobVersion)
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
		if job.SchemaVersion != storedJobSchema || job.JobID != jobID || job.OrganizationID != organizationID {
			return errors.New("lease scan job: stored job identity or schema is inconsistent")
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
		leaseCandidate := execution.ResultLease{ID: leaseID, Attempt: attempt, JobID: jobID,
			OrganizationID: organizationID, RunnerID: runnerID, SignatureProfile: signatureProfile,
			Signers: signers, AcquiredAt: now, ExpiresAt: expiresAt, Active: true}
		if err := execution.ValidateLeaseCapabilityForJob(job, leaseCandidate); err != nil {
			return errors.New("lease scan job: stored job/lease capability is unavailable or inconsistent")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_leases(
			organization_id,id,job_id,runner_id,attempt,acquired_at,expires_at,
			signature_profile,ml_dsa_key_id,ed25519_key_id,last_heartbeat_at,acquisition_grant_digest
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, organizationID, leaseID, jobID, runnerID, attempt, now, expiresAt,
			signatureProfile, signers[0].KeyID, signers[1].KeyID, now, acquisitionGrantDigest)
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
		leased.Lease = leaseCandidate
		leased.AcquisitionGrant = acquisitionGrant
		return insertAudit(ctx, tx, organizationID, "runner", runnerID, "scan_job.leased", "scan_job", jobID,
			map[string]any{"lease_id": leaseID, "attempt": attempt, "expires_at": expiresAt,
				"signature_profile": signatureProfile, "signers": signers})
	})
	if err != nil {
		return LeasedJob{}, err
	}
	return leased, nil
}

const maximumCredentialAuthorizationsPerLease = 32

// AuthorizeRepositoryCredential atomically redeems a lease capability against
// current authoritative job and lease state. The plaintext capability is
// never persisted; denial and success decisions are both tenant-scoped audit
// events. Repeated checks are bounded because a legitimate broker caches the
// resulting provider token and only reauthorizes near expiry.
func (s *Store) AuthorizeRepositoryCredential(ctx context.Context, organizationID, brokerID string, request providerauth.RepositoryCredentialRequest, now time.Time) (providerauth.RepositoryCredentialAuthorization, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(brokerID) || now.IsZero() || !isUTC(now) || providerauth.ValidateRequest(request) != nil || request.Authority.OrganizationID != organizationID {
		return providerauth.RepositoryCredentialAuthorization{}, invalidInput(errors.New("authorize repository credential: invalid broker, request, or timestamp"))
	}
	providedDigest := sha3.Sum384([]byte(request.Authority.AcquisitionGrant))
	var authorization providerauth.RepositoryCredentialAuthorization
	var decisionErr error
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		decisionErr = nil
		if err := lockRepositoryCredentialScope(ctx, tx, request); err != nil {
			return err
		}
		var runnerID string
		var attempt uint64
		var expiresAt time.Time
		var active bool
		var jobState execution.JobState
		var cancellation sql.NullTime
		var jobJSON []byte
		var storedDigest []byte
		var authorizationCount int
		err := tx.QueryRowContext(ctx, `SELECT leases.runner_id,leases.attempt,leases.expires_at,leases.active,
			jobs.state,jobs.cancel_requested_at,jobs.job_json,leases.acquisition_grant_digest,
			leases.credential_authorization_count
			FROM scan_leases AS leases JOIN scan_jobs AS jobs
			ON jobs.organization_id=leases.organization_id AND jobs.id=leases.job_id
			WHERE leases.organization_id=$1 AND leases.id=$2 AND leases.job_id=$3
			FOR UPDATE OF leases,jobs`, organizationID, request.Authority.LeaseID, request.Authority.JobID).
			Scan(&runnerID, &attempt, &expiresAt, &active, &jobState, &cancellation, &jobJSON, &storedDigest, &authorizationCount)
		if errors.Is(err, sql.ErrNoRows) {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.denied", "scan_job", request.Authority.JobID,
				credentialAuthorizationAudit(request, "AUTHORITY_NOT_FOUND", time.Time{}))
		}
		if err != nil {
			return fmt.Errorf("authorize repository credential: load authority: %w", err)
		}
		job, parseErr := execution.ParseJob(jobJSON)
		targetMatches := parseErr == nil && job.Target.Kind == "repository" && job.Target.Repository != nil &&
			job.OrganizationID == organizationID && job.JobID == request.Authority.JobID &&
			job.Target.Repository.IntegrationID == request.IntegrationID &&
			job.Target.Repository.RepositoryID == request.RepositoryID &&
			strings.EqualFold(job.Target.Repository.CommitSHA, request.Authority.CommitSHA)
		digestMatches := len(storedDigest) == len(providedDigest) && subtle.ConstantTimeCompare(storedDigest, providedDigest[:]) == 1
		authorized := targetMatches && digestMatches && runnerID == request.Authority.RunnerID && attempt == request.Authority.LeaseAttempt &&
			active && jobState == execution.JobRunning && !cancellation.Valid && now.Before(expiresAt) &&
			authorizationCount < maximumCredentialAuthorizationsPerLease
		if !authorized {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.denied", "scan_job", request.Authority.JobID,
				credentialAuthorizationAudit(request, "AUTHORITY_MISMATCH", time.Time{}))
		}
		if err := enforceRepositoryCredentialQuarantine(ctx, tx, request, now); errors.Is(err, ErrCredentialNotAuthorized) {
			decisionErr = ErrCredentialNotAuthorized
			return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.denied", "scan_job", request.Authority.JobID,
				credentialAuthorizationAudit(request, "REVOCATION_UNCERTAIN", time.Time{}))
		} else if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE scan_leases SET credential_authorization_count=credential_authorization_count+1
			WHERE organization_id=$1 AND id=$2 AND credential_authorization_count=$3`, organizationID, request.Authority.LeaseID, authorizationCount)
		if err != nil {
			return fmt.Errorf("authorize repository credential: increment bounded use: %w", err)
		}
		if err := requireOneRow(result, "authorize repository credential: concurrent bounded use"); err != nil {
			return err
		}
		authorization, err = insertRepositoryCredentialAuthorization(ctx, tx, organizationID, brokerID, request,
			authorizationCount+1, expiresAt.UTC(), now)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "credential_broker", brokerID, "repository_credential.authorized", "scan_job", request.Authority.JobID,
			credentialAuthorizationAudit(request, "AUTHORIZED", authorization.AuthorizedUntil))
	})
	if err != nil {
		return providerauth.RepositoryCredentialAuthorization{}, err
	}
	if decisionErr != nil {
		return providerauth.RepositoryCredentialAuthorization{}, decisionErr
	}
	return authorization, nil
}

func credentialAuthorizationAudit(request providerauth.RepositoryCredentialRequest, decision string, authorizedUntil time.Time) map[string]any {
	metadata := map[string]any{
		"decision": decision, "provider": request.Provider, "integration_id": request.IntegrationID,
		"repository_id": request.RepositoryID, "commit_sha": strings.ToLower(request.Authority.CommitSHA),
		"runner_id": request.Authority.RunnerID, "lease_id": request.Authority.LeaseID,
		"lease_attempt": request.Authority.LeaseAttempt,
	}
	if !authorizedUntil.IsZero() {
		metadata["authorized_until"] = authorizedUntil
	}
	return metadata
}

func newAcquisitionGrant() (string, []byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, errors.New("lease scan job: generate acquisition grant")
	}
	grant := base64.RawURLEncoding.EncodeToString(secret)
	for index := range secret {
		secret[index] = 0
	}
	digest := sha3.Sum384([]byte(grant))
	return grant, append([]byte(nil), digest[:]...), nil
}

// RequestJobCancellation records administrator intent without pretending a
// running process has already stopped. Queued work is cancelled immediately;
// a running lease is closed by its next authenticated heartbeat (or by stale
// lease reaping) before the terminal transition is recorded.
func (s *Store) RequestJobCancellation(ctx context.Context, organizationID, actorID, jobID string, requestedAt time.Time) (JobLifecycle, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return JobLifecycle{}, invalidInput(err)
	}
	if !actorIDPattern.MatchString(actorID) || !organizationIDPattern.MatchString(jobID) || requestedAt.IsZero() || !isUTC(requestedAt) {
		return JobLifecycle{}, invalidInput(errors.New("request job cancellation: invalid actor, job, or timestamp"))
	}
	var lifecycle JobLifecycle
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state execution.JobState
		var cancelAt sql.NullTime
		var cancelBy sql.NullString
		var terminalReason sql.NullString
		var terminalAt sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT state,cancel_requested_at,cancel_requested_by,terminal_reason_code,terminal_at
			FROM scan_jobs WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, jobID).
			Scan(&state, &cancelAt, &cancelBy, &terminalReason, &terminalAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("request job cancellation: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("request job cancellation: load job: %w", err)
		}
		mutated := false
		switch state {
		case execution.JobQueued:
			_, err = tx.ExecContext(ctx, `UPDATE scan_jobs SET state='CANCELLED',cancel_requested_at=$1,
				cancel_requested_by=$2,terminal_reason_code='CANCELLED_BY_ADMIN',terminal_at=$1,
				version=version+1,updated_at=$1 WHERE organization_id=$3 AND id=$4`, requestedAt, actorID, organizationID, jobID)
			state, cancelAt, cancelBy = execution.JobCancelled, sql.NullTime{Time: requestedAt, Valid: true}, sql.NullString{String: actorID, Valid: true}
			terminalReason, terminalAt, mutated = sql.NullString{String: "CANCELLED_BY_ADMIN", Valid: true}, sql.NullTime{Time: requestedAt, Valid: true}, true
		case execution.JobRunning:
			if !cancelAt.Valid {
				_, err = tx.ExecContext(ctx, `UPDATE scan_jobs SET cancel_requested_at=$1,cancel_requested_by=$2,
					version=version+1,updated_at=$1 WHERE organization_id=$3 AND id=$4`, requestedAt, actorID, organizationID, jobID)
				cancelAt, cancelBy, mutated = sql.NullTime{Time: requestedAt, Valid: true}, sql.NullString{String: actorID, Valid: true}, true
			}
		case execution.JobCancelled:
			// Exact semantic retry: return the already-cancelled state.
		default:
			return fmt.Errorf("request job cancellation: terminal job cannot be cancelled: %w", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("request job cancellation: update job: %w", err)
		}
		if mutated {
			if err := insertAudit(ctx, tx, organizationID, "user", actorID, "scan_job.cancellation_requested", "scan_job", jobID,
				map[string]any{"state": state, "requested_at": requestedAt}); err != nil {
				return err
			}
		}
		lifecycle = JobLifecycle{JobID: jobID, State: state, TerminalReason: terminalReason.String}
		if cancelAt.Valid {
			value := cancelAt.Time.UTC()
			lifecycle.CancelRequestedAt = &value
		}
		if terminalAt.Valid {
			value := terminalAt.Time.UTC()
			lifecycle.TerminalAt = &value
		}
		return nil
	})
	return lifecycle, err
}

// RenewLease is the runner heartbeat. It renews only the exact authenticated
// active lease and never extends beyond the immutable job deadline. A pending
// administrator cancellation atomically closes the lease and job.
func (s *Store) RenewLease(ctx context.Context, organizationID, runnerID, jobID, leaseID string, leaseAttempt uint64, now time.Time, ttl time.Duration) (execution.LeaseHeartbeat, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return execution.LeaseHeartbeat{}, invalidInput(err)
	}
	if !runnerIDPattern.MatchString(runnerID) || !organizationIDPattern.MatchString(jobID) || !organizationIDPattern.MatchString(leaseID) || leaseAttempt == 0 || now.IsZero() || !isUTC(now) || ttl < 30*time.Second || ttl > time.Hour {
		return execution.LeaseHeartbeat{}, invalidInput(errors.New("renew lease: invalid runner, lease identity, timestamp, or duration"))
	}
	var heartbeat execution.LeaseHeartbeat
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var state execution.JobState
		var deadline time.Time
		var cancelAt sql.NullTime
		var jobVersion int64
		err := tx.QueryRowContext(ctx, `SELECT state,deadline,cancel_requested_at,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, jobID).
			Scan(&state, &deadline, &cancelAt, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("renew lease: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("renew lease: load job: %w", err)
		}
		var storedRunner string
		var storedAttempt int64
		var expiresAt time.Time
		var active bool
		var leaseVersion int64
		err = tx.QueryRowContext(ctx, `SELECT runner_id,attempt,expires_at,active,version FROM scan_leases
			WHERE organization_id=$1 AND id=$2 AND job_id=$3 FOR UPDATE`, organizationID, leaseID, jobID).
			Scan(&storedRunner, &storedAttempt, &expiresAt, &active, &leaseVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("renew lease: lease: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("renew lease: load lease: %w", err)
		}
		if storedRunner != runnerID || storedAttempt <= 0 || uint64(storedAttempt) != leaseAttempt {
			return fmt.Errorf("renew lease: authenticated runner or attempt does not own lease: %w", ErrConflict)
		}
		heartbeat = execution.LeaseHeartbeat{JobID: jobID, LeaseID: leaseID, LeaseAttempt: leaseAttempt,
			ExpiresAt: expiresAt.UTC(), Active: active, CancelRequested: cancelAt.Valid, JobState: state}
		if state == execution.JobCancelled {
			heartbeat.Active, heartbeat.CancelRequested = false, true
			return nil
		}
		if state != execution.JobRunning || !active {
			return fmt.Errorf("renew lease: job or lease is not active: %w", ErrConflict)
		}
		if cancelAt.Valid {
			leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET active=false,version=version+1
				WHERE organization_id=$1 AND id=$2 AND active AND version=$3`, organizationID, leaseID, leaseVersion)
			if err != nil {
				return fmt.Errorf("renew lease: close cancelled lease: %w", err)
			}
			if err := requireOneRow(leaseResult, "renew lease: concurrent cancellation lease transition"); err != nil {
				return err
			}
			jobResult, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state='CANCELLED',terminal_reason_code='CANCELLED_BY_ADMIN',
				terminal_at=$1,version=version+1,updated_at=$1 WHERE organization_id=$2 AND id=$3 AND state='RUNNING' AND version=$4`,
				now, organizationID, jobID, jobVersion)
			if err != nil {
				return fmt.Errorf("renew lease: finalize cancellation: %w", err)
			}
			if err := requireOneRow(jobResult, "renew lease: concurrent cancellation job transition"); err != nil {
				return err
			}
			heartbeat.Active, heartbeat.CancelRequested, heartbeat.JobState = false, true, execution.JobCancelled
			return insertAudit(ctx, tx, organizationID, "runner", runnerID, "scan_job.cancellation_observed", "scan_job", jobID,
				map[string]any{"lease_id": leaseID, "attempt": leaseAttempt})
		}
		if !expiresAt.After(now) {
			return fmt.Errorf("renew lease: lease already expired: %w", ErrConflict)
		}
		newExpiry := now.Add(ttl)
		if newExpiry.After(deadline) {
			newExpiry = deadline
		}
		if !newExpiry.After(now) {
			return fmt.Errorf("renew lease: job deadline has passed: %w", ErrConflict)
		}
		if newExpiry.Before(expiresAt) {
			newExpiry = expiresAt
		}
		leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET expires_at=$1,last_heartbeat_at=$2,
			renewal_count=renewal_count+1,version=version+1 WHERE organization_id=$3 AND id=$4 AND active AND version=$5`,
			newExpiry, now, organizationID, leaseID, leaseVersion)
		if err != nil {
			return fmt.Errorf("renew lease: update heartbeat: %w", err)
		}
		if err := requireOneRow(leaseResult, "renew lease: concurrent heartbeat transition"); err != nil {
			return err
		}
		heartbeat.ExpiresAt, heartbeat.Active = newExpiry.UTC(), true
		return nil
	})
	return heartbeat, err
}

// ReportJobFailure accepts only a bounded classification. It closes the exact
// lease and atomically requeues, fails, or dead-letters the job. Raw errors and
// arbitrary messages are deliberately absent from the contract and schema.
func (s *Store) ReportJobFailure(ctx context.Context, organizationID, runnerID string, report execution.JobFailureReport, recordedAt time.Time, maxAttempts uint64) (execution.JobFailureDecision, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return execution.JobFailureDecision{}, invalidInput(err)
	}
	if !runnerIDPattern.MatchString(runnerID) || execution.ValidateJobFailureReport(report) != nil || recordedAt.IsZero() || !isUTC(recordedAt) || maxAttempts < 1 || maxAttempts > 100 {
		return execution.JobFailureDecision{}, invalidInput(errors.New("report job failure: invalid runner, report, timestamp, or attempt policy"))
	}
	var decision execution.JobFailureDecision
	err := s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		var existing execution.JobFailureReport
		var existingRunner string
		var disposition execution.FailureDisposition
		var existingRecorded time.Time
		err := tx.QueryRowContext(ctx, `SELECT job_id,lease_id,lease_attempt,runner_id,stage,failure_code,retryable,disposition,recorded_at
			FROM scan_job_failures WHERE organization_id=$1 AND report_id=$2`, organizationID, report.ReportID).
			Scan(&existing.JobID, &existing.LeaseID, &existing.LeaseAttempt, &existingRunner, &existing.Stage,
				&existing.Code, &existing.Retryable, &disposition, &existingRecorded)
		if err == nil {
			existing.ReportID = report.ReportID
			if existing != report || existingRunner != runnerID {
				return fmt.Errorf("report job failure: report id already contains different content: %w", ErrConflict)
			}
			decision = execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID,
				Disposition: disposition, Attempt: report.LeaseAttempt, RecordedAt: existingRecorded.UTC()}
			switch disposition {
			case execution.FailureRetryQueued:
				decision.JobState = execution.JobQueued
			case execution.FailureDeadLettered:
				decision.JobState = execution.JobDeadLettered
			case execution.FailureCancelled:
				decision.JobState = execution.JobCancelled
			default:
				decision.JobState = execution.JobFailed
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("report job failure: inspect idempotency: %w", err)
		}
		var state execution.JobState
		var deadline time.Time
		var cancelAt sql.NullTime
		var jobVersion int64
		err = tx.QueryRowContext(ctx, `SELECT state,deadline,cancel_requested_at,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, report.JobID).
			Scan(&state, &deadline, &cancelAt, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("report job failure: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("report job failure: load job: %w", err)
		}
		lease, leaseVersion, err := loadLease(ctx, tx, organizationID, report.LeaseID)
		if err != nil {
			return err
		}
		if lease.JobID != report.JobID || lease.RunnerID != runnerID || lease.Attempt != report.LeaseAttempt || !lease.Active || state != execution.JobRunning || !lease.ExpiresAt.After(recordedAt) {
			return fmt.Errorf("report job failure: lease is not the authenticated active attempt: %w", ErrConflict)
		}
		if cancelAt.Valid {
			_, err = tx.ExecContext(ctx, `INSERT INTO scan_job_failures(
				organization_id,report_id,job_id,lease_id,lease_attempt,runner_id,stage,failure_code,retryable,disposition,recorded_at
			) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, organizationID, report.ReportID, report.JobID,
				report.LeaseID, report.LeaseAttempt, runnerID, report.Stage, report.Code, report.Retryable,
				execution.FailureCancelled, recordedAt)
			if err != nil {
				if hasSQLState(err, "23505") {
					return fmt.Errorf("report job failure: lease attempt already has a report: %w", ErrConflict)
				}
				return fmt.Errorf("report job failure: persist cancelled report: %w", err)
			}
			leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET active=false,version=version+1
				WHERE organization_id=$1 AND id=$2 AND active AND version=$3`, organizationID, report.LeaseID, leaseVersion)
			if err != nil {
				return fmt.Errorf("report job failure: close cancelled lease: %w", err)
			}
			if err := requireOneRow(leaseResult, "report job failure: concurrent cancelled lease transition"); err != nil {
				return err
			}
			jobResult, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state='CANCELLED',terminal_reason_code='CANCELLED_BY_ADMIN',
				terminal_at=$1,version=version+1,updated_at=$1 WHERE organization_id=$2 AND id=$3 AND state='RUNNING' AND version=$4`,
				recordedAt, organizationID, report.JobID, jobVersion)
			if err != nil {
				return fmt.Errorf("report job failure: finalize requested cancellation: %w", err)
			}
			if err := requireOneRow(jobResult, "report job failure: concurrent cancelled job transition"); err != nil {
				return err
			}
			decision = execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID,
				Disposition: execution.FailureCancelled, JobState: execution.JobCancelled, Attempt: report.LeaseAttempt, RecordedAt: recordedAt}
			return insertAudit(ctx, tx, organizationID, "runner", runnerID, "scan_job.cancellation_observed", "scan_job", report.JobID,
				map[string]any{"lease_id": report.LeaseID, "attempt": report.LeaseAttempt})
		}
		disposition, nextState := execution.FailureTerminal, execution.JobFailed
		if report.Retryable && report.LeaseAttempt < maxAttempts && deadline.After(recordedAt) {
			disposition, nextState = execution.FailureRetryQueued, execution.JobQueued
		} else if report.Retryable {
			disposition, nextState = execution.FailureDeadLettered, execution.JobDeadLettered
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scan_job_failures(
			organization_id,report_id,job_id,lease_id,lease_attempt,runner_id,stage,failure_code,retryable,disposition,recorded_at
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, organizationID, report.ReportID, report.JobID,
			report.LeaseID, report.LeaseAttempt, runnerID, report.Stage, report.Code, report.Retryable, disposition, recordedAt)
		if err != nil {
			if hasSQLState(err, "23505") {
				return fmt.Errorf("report job failure: lease attempt already has a report: %w", ErrConflict)
			}
			return fmt.Errorf("report job failure: persist report: %w", err)
		}
		leaseResult, err := tx.ExecContext(ctx, `UPDATE scan_leases SET active=false,version=version+1
			WHERE organization_id=$1 AND id=$2 AND active AND version=$3`, organizationID, report.LeaseID, leaseVersion)
		if err != nil {
			return fmt.Errorf("report job failure: close lease: %w", err)
		}
		if err := requireOneRow(leaseResult, "report job failure: concurrent lease transition"); err != nil {
			return err
		}
		terminalReason, terminalAt := any(nil), any(nil)
		if nextState.Terminal() {
			terminalReason, terminalAt = report.Code, recordedAt
		}
		jobResult, err := tx.ExecContext(ctx, `UPDATE scan_jobs SET state=$1,failure_count=failure_count+1,
			terminal_reason_code=$2,terminal_at=$3,version=version+1,updated_at=$4
			WHERE organization_id=$5 AND id=$6 AND state='RUNNING' AND version=$7`, nextState,
			terminalReason, terminalAt, recordedAt, organizationID, report.JobID, jobVersion)
		if err != nil {
			return fmt.Errorf("report job failure: transition job: %w", err)
		}
		if err := requireOneRow(jobResult, "report job failure: concurrent job transition"); err != nil {
			return err
		}
		decision = execution.JobFailureDecision{ReportID: report.ReportID, JobID: report.JobID,
			Disposition: disposition, JobState: nextState, Attempt: report.LeaseAttempt, RecordedAt: recordedAt}
		return insertAudit(ctx, tx, organizationID, "runner", runnerID, "scan_job.attempt_failed", "scan_job", report.JobID,
			map[string]any{"lease_id": report.LeaseID, "attempt": report.LeaseAttempt, "stage": report.Stage,
				"failure_code": report.Code, "retryable": report.Retryable, "disposition": disposition})
	})
	return decision, err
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
	err := s.withCreationTenantTx(ctx, organizationID, resultReceiverRole, func(tx *sql.Tx) error {
		var state execution.JobState
		var jobJSON []byte
		var storedJobSchema string
		var cancelAt sql.NullTime
		var jobVersion int64
		err := tx.QueryRowContext(ctx, `SELECT state,job_json,job_schema_version,cancel_requested_at,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, submission.Envelope.JobID).Scan(&state, &jobJSON, &storedJobSchema, &cancelAt, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept result: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("accept result: load job: %w", err)
		}
		if cancelAt.Valid {
			return invalidInput(errors.New("accept result: job cancellation is pending"))
		}
		job, err := execution.ParseJob(jobJSON)
		if err != nil {
			return fmt.Errorf("accept result: invalid stored job: %w", err)
		}
		if job.SchemaVersion != storedJobSchema || job.OrganizationID != organizationID || job.JobID != submission.Envelope.JobID {
			return invalidInput(errors.New("accept result: stored job identity or schema is inconsistent"))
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
	err := s.withCreationTenantTx(ctx, organizationID, resultReceiverRole, func(tx *sql.Tx) error {
		var state execution.JobState
		var jobJSON []byte
		var storedJobSchema string
		var cancelAt sql.NullTime
		var jobVersion int64
		err := tx.QueryRowContext(ctx, `SELECT state,job_json,job_schema_version,cancel_requested_at,version FROM scan_jobs
			WHERE organization_id=$1 AND id=$2 FOR UPDATE`, organizationID, submission.Envelope.JobID).Scan(&state, &jobJSON, &storedJobSchema, &cancelAt, &jobVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("accept hybrid result: job: %w", ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("accept hybrid result: load job: %w", err)
		}
		if cancelAt.Valid {
			return invalidInput(errors.New("accept hybrid result: job cancellation is pending"))
		}
		job, err := execution.ParseJob(jobJSON)
		if err != nil {
			return fmt.Errorf("accept hybrid result: invalid stored job: %w", err)
		}
		if job.SchemaVersion != storedJobSchema || job.OrganizationID != organizationID || job.JobID != submission.Envelope.JobID {
			return invalidInput(errors.New("accept hybrid result: stored job identity or schema is inconsistent"))
		}
		var policyProfile *policyprofile.Profile
		var policyRegistryDigest string
		if job.SchemaVersion == execution.PolicyJobSchemaVersion || job.SchemaVersion == execution.NPMJobSchemaVersion {
			profile, digest, err := loadSelectedPolicy(ctx, tx, organizationID, job.Policy)
			if err != nil {
				return invalidInput(errors.New("accept hybrid result: selected policy is unavailable"))
			}
			policyProfile, policyRegistryDigest = &profile, digest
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
			Context: ctx, ReceivedAt: receivedAt, JobState: state, Job: job, Lease: lease, Keys: keys,
			Compatibility: compatibility, ExistingReceipt: receipt, PolicyProfile: policyProfile,
			PolicyRegistryDigest: policyRegistryDigest,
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
	if scope, ok := ctx.Value(providerBrowserTxKey{}).(*providerBrowserTx); ok {
		if scope.store != s || scope.organizationID != organizationID {
			return ErrInvalidInput
		}
		return fn(scope.tx)
	}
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
