package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/webaccess"
)

func webRequestDigest(value any) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
}

func (s *Store) Locate(ctx context.Context, key webaccess.CorrelationDigest) (string, error) {
	if webaccess.ValidateCorrelationDigest(key) != nil || key.Purpose != webaccess.PurposeSession {
		return "", webaccess.ErrInvalidContract
	}
	var organizationID sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT pqcscan_locate_web_session($1,$2,$3)`, key.ProfileVersion, key.Purpose, key.Value).Scan(&organizationID)
	if errors.Is(err, sql.ErrNoRows) || !organizationID.Valid || organizationID.String == "" {
		return "", webaccess.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("locate web session: %w", err)
	}
	return organizationID.String, nil
}

func (s *Store) Create(ctx context.Context, request webaccess.CreateRequest, policy webaccess.SessionPolicy) error {
	if webaccess.ValidateCreateRequest(request, policy) != nil {
		return webaccess.ErrInvalidContract
	}
	digest, err := webRequestDigest(request)
	if err != nil {
		return err
	}
	record := request.Record
	return s.withTenantTx(ctx, record.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if replay, err := webSessionReplay(ctx, tx, record.OrganizationID, request.RequestID, digest); err != nil || replay {
			return err
		}
		if err := insertWebSession(ctx, tx, record, request.RequestID, digest); err != nil {
			return err
		}
		return insertAudit(ctx, tx, record.OrganizationID, "system", "pqcscan-web", "web_session.created", "web_session", webSessionObjectID(record.Key), map[string]any{"provider_id": record.ProviderID, "strength": record.Strength})
	})
}

func (s *Store) Load(ctx context.Context, organizationID string, key webaccess.CorrelationDigest) (webaccess.SessionRecord, error) {
	if validateOrganizationID(organizationID) != nil || webaccess.ValidateCorrelationDigest(key) != nil || key.Purpose != webaccess.PurposeSession {
		return webaccess.SessionRecord{}, webaccess.ErrInvalidContract
	}
	var record webaccess.SessionRecord
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var err error
		record, err = loadWebSession(ctx, tx, organizationID, key, false)
		return err
	})
	return record, err
}

func (s *Store) Rotate(ctx context.Context, organizationID string, key webaccess.CorrelationDigest, request webaccess.RotationRequest, policy webaccess.SessionPolicy) error {
	if validateOrganizationID(organizationID) != nil || webaccess.ValidateCorrelationDigest(key) != nil {
		return webaccess.ErrInvalidContract
	}
	digest, err := webRequestDigest(request)
	if err != nil {
		return err
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if replay, err := webSessionReplay(ctx, tx, organizationID, request.RequestID, digest); err != nil || replay {
			return err
		}
		current, err := loadWebSession(ctx, tx, organizationID, key, true)
		if err != nil {
			return err
		}
		if webaccess.ValidateRotationRequest(current, request, policy) != nil {
			return webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_sessions SET state='REVOKED',revoked_at=$1,version=version+1,last_request_id=$2,last_request_digest=$3,updated_at=$1 WHERE organization_id=$4 AND digest_profile=$5 AND digest_purpose=$6 AND digest_value=$7 AND version=$8 AND state='ACTIVE'`, request.RequestedAt, request.RequestID, digest, organizationID, key.ProfileVersion, key.Purpose, key.Value, request.ExpectedVersion)
		if err != nil {
			return err
		}
		if count, _ := result.RowsAffected(); count != 1 {
			return webaccess.ErrConflict
		}
		nextID := "rotation-next-" + strings.TrimPrefix(digest, "sha3-384:")[:32]
		if err := insertWebSession(ctx, tx, request.Next, nextID, digest); err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "system", "pqcscan-web", "web_session.rotated", "web_session", webSessionObjectID(key), map[string]any{"next_session": webSessionObjectID(request.Next.Key)})
	})
}

func (s *Store) Revoke(ctx context.Context, organizationID string, key webaccess.CorrelationDigest, request webaccess.RevocationRequest, policy webaccess.SessionPolicy) (webaccess.SessionRecord, error) {
	if validateOrganizationID(organizationID) != nil || webaccess.ValidateCorrelationDigest(key) != nil {
		return webaccess.SessionRecord{}, webaccess.ErrInvalidContract
	}
	digest, err := webRequestDigest(request)
	if err != nil {
		return webaccess.SessionRecord{}, err
	}
	var output webaccess.SessionRecord
	err = s.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if replay, err := webSessionReplay(ctx, tx, organizationID, request.RequestID, digest); err != nil {
			return err
		} else if replay {
			output, err = loadWebSession(ctx, tx, organizationID, key, false)
			return err
		}
		current, err := loadWebSession(ctx, tx, organizationID, key, true)
		if err != nil {
			return err
		}
		if webaccess.ValidateRevocationRequest(current, request, policy) != nil {
			return webaccess.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_sessions SET state='REVOKED',revoked_at=$1,version=version+1,revocation_version=revocation_version+1,last_request_id=$2,last_request_digest=$3,updated_at=$1 WHERE organization_id=$4 AND digest_profile=$5 AND digest_purpose=$6 AND digest_value=$7 AND version=$8 AND state='ACTIVE'`, request.RequestedAt, request.RequestID, digest, organizationID, key.ProfileVersion, key.Purpose, key.Value, request.ExpectedVersion)
		if err != nil {
			return err
		}
		if count, _ := result.RowsAffected(); count != 1 {
			return webaccess.ErrConflict
		}
		output, err = loadWebSession(ctx, tx, organizationID, key, false)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, organizationID, "system", "pqcscan-web", "web_session.revoked", "web_session", webSessionObjectID(key), map[string]any{"reason": request.Reason})
	})
	return output, err
}

func webSessionReplay(ctx context.Context, tx *sql.Tx, organizationID, requestID, digest string) (bool, error) {
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT last_request_digest FROM web_sessions WHERE organization_id=$1 AND last_request_id=$2`, organizationID, requestID).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if existing != digest {
		return false, webaccess.ErrConflict
	}
	return true, nil
}

func insertWebSession(ctx context.Context, tx *sql.Tx, record webaccess.SessionRecord, requestID, requestDigest string) error {
	roles, _ := json.Marshal(record.Roles)
	var psProfile, psPurpose, psValue any
	if record.ProviderSession != nil {
		psProfile, psPurpose, psValue = record.ProviderSession.ProfileVersion, record.ProviderSession.Purpose, record.ProviderSession.Value
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO web_sessions(organization_id,digest_profile,digest_purpose,digest_value,csrf_profile,csrf_purpose,csrf_value,schema_version,provider_id,provider_session_profile,provider_session_purpose,provider_session_value,subject,roles_json,strength,state,custody_adapter,custody_reference,custody_version,authenticated_at,issued_at,last_seen_at,idle_expires_at,absolute_expires_at,revoked_at,revocation_version,version,last_request_id,last_request_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29)`, record.OrganizationID, record.Key.ProfileVersion, record.Key.Purpose, record.Key.Value, record.CSRF.ProfileVersion, record.CSRF.Purpose, record.CSRF.Value, record.SchemaVersion, record.ProviderID, psProfile, psPurpose, psValue, record.Subject, roles, record.Strength, record.State, record.CustodyReference.Adapter, record.CustodyReference.Value, record.CustodyReference.Version, record.AuthenticatedAt, record.IssuedAt, record.LastSeenAt, record.IdleExpiresAt, record.AbsoluteExpiresAt, record.RevokedAt, record.RevocationVersion, record.Version, requestID, requestDigest)
	if err != nil {
		return fmt.Errorf("insert web session: %w", err)
	}
	return nil
}

func loadWebSession(ctx context.Context, tx *sql.Tx, organizationID string, key webaccess.CorrelationDigest, lock bool) (webaccess.SessionRecord, error) {
	query := `SELECT csrf_profile,csrf_purpose,csrf_value,schema_version,provider_id,provider_session_profile,provider_session_purpose,provider_session_value,subject,roles_json,strength,state,custody_adapter,custody_reference,custody_version,authenticated_at,issued_at,last_seen_at,idle_expires_at,absolute_expires_at,revoked_at,revocation_version,version FROM web_sessions WHERE organization_id=$1 AND digest_profile=$2 AND digest_purpose=$3 AND digest_value=$4`
	if lock {
		query += ` FOR UPDATE`
	}
	record := webaccess.SessionRecord{Key: key, OrganizationID: organizationID}
	var csrfProfile, csrfPurpose, csrfValue sql.NullString
	var psProfile, psPurpose, psValue sql.NullString
	var roles []byte
	var revoked sql.NullTime
	err := tx.QueryRowContext(ctx, query, organizationID, key.ProfileVersion, key.Purpose, key.Value).Scan(&csrfProfile, &csrfPurpose, &csrfValue, &record.SchemaVersion, &record.ProviderID, &psProfile, &psPurpose, &psValue, &record.Subject, &roles, &record.Strength, &record.State, &record.CustodyReference.Adapter, &record.CustodyReference.Value, &record.CustodyReference.Version, &record.AuthenticatedAt, &record.IssuedAt, &record.LastSeenAt, &record.IdleExpiresAt, &record.AbsoluteExpiresAt, &revoked, &record.RevocationVersion, &record.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return webaccess.SessionRecord{}, webaccess.ErrNotFound
	}
	if err != nil {
		return webaccess.SessionRecord{}, err
	}
	if !csrfProfile.Valid || !csrfPurpose.Valid || !csrfValue.Valid {
		return webaccess.SessionRecord{}, webaccess.ErrUnauthenticated
	}
	record.CSRF = webaccess.CorrelationDigest{ProfileVersion: csrfProfile.String, Purpose: webaccess.CorrelationPurpose(csrfPurpose.String), Value: csrfValue.String}
	if err := json.Unmarshal(roles, &record.Roles); err != nil {
		return webaccess.SessionRecord{}, err
	}
	if psProfile.Valid {
		record.ProviderSession = &webaccess.CorrelationDigest{ProfileVersion: psProfile.String, Purpose: webaccess.CorrelationPurpose(psPurpose.String), Value: psValue.String}
	}
	if revoked.Valid {
		value := revoked.Time.UTC()
		record.RevokedAt = &value
	}
	record.AuthenticatedAt, record.IssuedAt, record.LastSeenAt = record.AuthenticatedAt.UTC(), record.IssuedAt.UTC(), record.LastSeenAt.UTC()
	record.IdleExpiresAt, record.AbsoluteExpiresAt = record.IdleExpiresAt.UTC(), record.AbsoluteExpiresAt.UTC()
	return record.DefensiveCopy(), nil
}

func webSessionObjectID(key webaccess.CorrelationDigest) string { return "session-" + key.Value[:32] }
