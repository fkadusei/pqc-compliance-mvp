package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	directoryidentity "github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const maximumProviderCandidates = 64

type providerManagementReceipt struct {
	action  string
	request []byte
	outcome []byte
}

type providerManagementReceiptAuthority struct {
	Kind                      providermanagement.AuthorityKind `json:"kind"`
	Principal                 webaccess.GovernedPrincipal      `json:"principal"`
	ActorAccountID            string                           `json:"actor_account_id"`
	ActorProviderID           string                           `json:"actor_provider_id,omitempty"`
	ActorSessionObjectID      string                           `json:"actor_session_object_id,omitempty"`
	ExpectedCredentialVersion uint64                           `json:"expected_credential_version"`
	ExpectedLifecycleVersion  uint64                           `json:"expected_lifecycle_version"`
}

type providerRowScanner interface {
	Scan(...any) error
}

func (s *Store) ListCandidates(ctx context.Context, authority providermanagement.Authority,
	plane identityprofile.AccessPlane) ([]providermanagement.Candidate, error) {
	if providermanagement.ValidateAuthority(authority) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return nil, providermanagement.ErrForbidden
	}
	var result []providermanagement.Candidate
	err := s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, providerCandidateSelect+`
			WHERE organization_id=$1 AND access_plane=$2 AND reference_status='VALID' ORDER BY provider_id LIMIT $3`,
			authority.Principal.OrganizationID, plane, maximumProviderCandidates+1)
		if err != nil {
			return fmt.Errorf("list identity provider candidates: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			candidate, err := scanProviderCandidate(rows)
			if err != nil {
				return err
			}
			result = append(result, candidate)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(result) > maximumProviderCandidates {
			return providermanagement.ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) GetCandidate(ctx context.Context, authority providermanagement.Authority,
	providerID string) (providermanagement.Candidate, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providerID == "" {
		return providermanagement.Candidate{}, providermanagement.ErrForbidden
	}
	var candidate providermanagement.Candidate
	err := s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		loaded, err := loadProviderCandidate(ctx, tx, authority.Principal.OrganizationID, providerID, false)
		if err != nil {
			return err
		}
		candidate = loaded
		return nil
	})
	return candidate, err
}

func (s *Store) GetPolicyEvidence(ctx context.Context, authority providermanagement.Authority,
	evidenceID string) (providermanagement.PolicyEvidence, error) {
	if providermanagement.ValidateAuthority(authority) != nil || evidenceID == "" {
		return providermanagement.PolicyEvidence{}, providermanagement.ErrForbidden
	}
	var evidence providermanagement.PolicyEvidence
	err := s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		loaded, err := loadProviderPolicyEvidence(ctx, tx, authority.Principal.OrganizationID, evidenceID)
		if err != nil {
			return err
		}
		evidence = loaded
		return nil
	})
	return evidence, err
}

func (s *Store) LookupTestResult(ctx context.Context, authority providermanagement.Authority,
	request providermanagement.TestRequest) (providermanagement.Result, bool, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidateTestRequest(request) != nil {
		return providermanagement.Result{}, false, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := marshalProviderTestReceiptRequest(authority, request)
	if err != nil {
		return providermanagement.Result{}, false, err
	}
	var result providermanagement.Result
	var found bool
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		stored, exists, err := loadProviderManagementReceipt(ctx, tx, authority.Principal.OrganizationID, request.RequestID)
		if err != nil || !exists {
			return err
		}
		if stored.action != "TEST" || !jsonEquivalent(stored.request, receiptRequest) ||
			json.Unmarshal(stored.outcome, &result.Candidate) != nil || providermanagement.ValidateCandidate(result.Candidate) != nil {
			return providermanagement.ErrConflict
		}
		result.Replayed, found = true, true
		return nil
	})
	return result, found, err
}

func (s *Store) CreateCandidate(ctx context.Context, authority providermanagement.Authority,
	request providermanagement.CreateRequest, digest string) (providermanagement.Result, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidateCreateRequest(request) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	wantDigest, err := providermanagement.ConfigurationDigest(request.Configuration)
	if err != nil || digest != wantDigest {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := json.Marshal(struct {
		Authority providerManagementReceiptAuthority `json:"authority"`
		Request   providermanagement.CreateRequest   `json:"request"`
		Digest    string                             `json:"configuration_digest"`
	}{providerReceiptAuthority(authority), request, digest})
	if err != nil || len(receiptRequest) > providermanagement.MaximumRequestBytes {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	var result providermanagement.Result
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,59001))`,
			authority.Principal.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		stored, found, err := loadProviderManagementReceipt(ctx, tx, authority.Principal.OrganizationID, request.RequestID)
		if err != nil {
			return err
		}
		if found {
			if stored.action != "CREATE" || !jsonEquivalent(stored.request, receiptRequest) ||
				json.Unmarshal(stored.outcome, &result.Candidate) != nil || providermanagement.ValidateCandidate(result.Candidate) != nil {
				return providermanagement.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if _, err := loadProviderCandidate(ctx, tx, authority.Principal.OrganizationID, request.ProviderID, true); err == nil {
			return providermanagement.ErrConflict
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		candidate := providermanagement.Candidate{SchemaVersion: providermanagement.SchemaVersion,
			OrganizationID: authority.Principal.OrganizationID, ProviderID: request.ProviderID, DisplayName: request.DisplayName,
			Plane: request.Plane, State: providermanagement.StateDraft, Version: 1, ConfigurationDigest: digest,
			Configuration: request.Configuration.DefensiveCopy(), CreatedAt: authority.RequestedAt, UpdatedAt: authority.RequestedAt}
		if providermanagement.ValidateCandidate(candidate) != nil {
			return providermanagement.ErrInvalidContract
		}
		var amr any
		if len(candidate.Configuration.RequiredAMR) > 0 {
			amr, _ = json.Marshal(candidate.Configuration.RequiredAMR)
		}
		var directorySchema, directoryEndpoint, directoryTransport, directoryTLSProfile, directoryServerName, directoryBaseDN any
		var directoryLoginAttribute, directoryUserObjectClass, directoryStableIDAttribute, directoryStableIDKind any
		var directoryGroupStrategy, directoryMaximumGroups, directoryTimeout any
		var maximumAuthAge any
		if candidate.Configuration.MaximumAuthAgeSecs > 0 {
			maximumAuthAge = candidate.Configuration.MaximumAuthAgeSecs
		}
		if directory := candidate.Configuration.Directory; directory != nil {
			directorySchema, directoryEndpoint = directory.SchemaVersion, directory.Endpoint
			directoryTransport, directoryTLSProfile = directory.Transport, directory.TLSProfile
			directoryServerName, directoryBaseDN = directory.ServerName, directory.BaseDN
			directoryLoginAttribute, directoryUserObjectClass = directory.LoginAttribute, directory.UserObjectClass
			directoryStableIDAttribute, directoryStableIDKind = directory.StableIDAttribute, directory.StableIDKind
			directoryGroupStrategy, directoryMaximumGroups = directory.GroupStrategy, directory.MaximumGroups
			directoryTimeout = directory.OperationTimeoutSeconds
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_candidates(
			organization_id,provider_id,schema_version,display_name,access_plane,state,version,configuration_digest,
			identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,metadata_url,
			group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
			public_trust_reference,credential_reference,directory_schema_version,directory_endpoint,directory_transport_mode,directory_tls_profile,
			directory_server_name,directory_base_dn,directory_login_attribute,directory_user_object_class,
			directory_stable_id_attribute,directory_stable_id_kind,directory_group_strategy,directory_maximum_groups,
			directory_operation_timeout_seconds,created_at,updated_at)
			VALUES($1,$2,$3,$4,$5,$6,1,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$35)`,
			candidate.OrganizationID, candidate.ProviderID, candidate.SchemaVersion, candidate.DisplayName, candidate.Plane,
			candidate.State, candidate.ConfigurationDigest, candidate.Configuration.IdentityProfile, candidate.Configuration.MFA,
			candidate.Configuration.Assurance, nullableString(candidate.Configuration.AuthorityURL), nullableString(candidate.Configuration.RelyingPartyID),
			nullableString(candidate.Configuration.CallbackURL), nullableString(candidate.Configuration.MetadataURL), nullableString(candidate.Configuration.GroupClaim),
			candidate.Configuration.ExternalGroupID, nullableString(candidate.Configuration.RequiredACR), amr,
			maximumAuthAge, candidate.Configuration.PublicTrustReference,
			nullableString(candidate.Configuration.CredentialReference), directorySchema, directoryEndpoint, directoryTransport, directoryTLSProfile,
			directoryServerName, directoryBaseDN, directoryLoginAttribute, directoryUserObjectClass, directoryStableIDAttribute,
			directoryStableIDKind, directoryGroupStrategy, directoryMaximumGroups, directoryTimeout, authority.RequestedAt)
		if err != nil {
			return fmt.Errorf("create identity provider candidate: %w", err)
		}
		result.Candidate = candidate
		if err := insertProviderManagementReceipt(ctx, tx, candidate.OrganizationID, request.RequestID, candidate.ProviderID,
			"CREATE", receiptRequest, candidate, authority.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, candidate.OrganizationID, "user", authority.Principal.Subject,
			"identity_provider.candidate_created", "identity_provider", candidate.ProviderID,
			map[string]any{"access_plane": candidate.Plane, "identity_profile": candidate.Configuration.IdentityProfile,
				"version": candidate.Version, "configuration_digest": candidate.ConfigurationDigest})
	})
	return result, err
}

func (s *Store) RecordTest(ctx context.Context, authority providermanagement.Authority,
	request providermanagement.TestRequest, proof providermanagement.TestProof) (providermanagement.Result, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidateTestRequest(request) != nil ||
		providermanagement.ValidateTestProof(proof) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := marshalProviderTestReceiptRequest(authority, request)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	var result providermanagement.Result
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,59002))`,
			authority.Principal.OrganizationID+"\n"+request.RequestID); err != nil {
			return err
		}
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		stored, found, err := loadProviderManagementReceipt(ctx, tx, authority.Principal.OrganizationID, request.RequestID)
		if err != nil {
			return err
		}
		if found {
			if stored.action != "TEST" || !jsonEquivalent(stored.request, receiptRequest) ||
				json.Unmarshal(stored.outcome, &result.Candidate) != nil || providermanagement.ValidateCandidate(result.Candidate) != nil {
				return providermanagement.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		candidate, err := loadProviderCandidate(ctx, tx, authority.Principal.OrganizationID, request.ProviderID, true)
		if err != nil || candidate.Version != request.ExpectedProviderVersion ||
			(candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged &&
				candidate.State != providermanagement.StateTested) ||
			providermanagement.ValidateTestProofAgainstCandidate(proof, candidate, request, authority.RequestedAt) != nil {
			return providermanagement.ErrConflict
		}
		amr, _ := json.Marshal(proof.AMR)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_provider_tests(
			organization_id,provider_id,test_id,schema_version,request_id,provider_version,configuration_digest,
			access_plane,identity_profile,issuer,immutable_subject,external_group_id,acr,amr_json,
			authentication_strength,authenticated_at,tested_at,expires_at,directory_stable_id_kind,directory_group_id_kind)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
			proof.OrganizationID, proof.ProviderID, proof.TestID, proof.SchemaVersion, request.RequestID, proof.ProviderVersion,
			proof.ConfigurationDigest, proof.Plane, proof.IdentityProfile, nullableString(proof.Issuer), proof.Subject,
			proof.ExternalGroupID, nullableString(proof.ACR), amr, proof.Strength, proof.AuthenticatedAt, proof.TestedAt, proof.ExpiresAt,
			nullableString(string(proof.DirectoryStableIDKind)), nullableString(string(proof.DirectoryGroupIDKind))); err != nil {
			return fmt.Errorf("record identity provider test: %w", err)
		}
		candidate.State, candidate.Version, candidate.LatestTestID = providermanagement.StateTested, candidate.Version+1, proof.TestID
		candidate.UpdatedAt = authority.RequestedAt
		if _, err := tx.ExecContext(ctx, `UPDATE web_identity_provider_candidates SET state=$3,version=$4,latest_test_id=$5,updated_at=$6
			WHERE organization_id=$1 AND provider_id=$2`, candidate.OrganizationID, candidate.ProviderID, candidate.State,
			candidate.Version, candidate.LatestTestID, candidate.UpdatedAt); err != nil {
			return fmt.Errorf("record identity provider test: update candidate: %w", err)
		}
		result.Candidate = candidate
		if err := insertProviderManagementReceipt(ctx, tx, candidate.OrganizationID, request.RequestID, candidate.ProviderID,
			"TEST", receiptRequest, candidate, authority.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, candidate.OrganizationID, "user", authority.Principal.Subject,
			"identity_provider.test_recorded", "identity_provider", candidate.ProviderID,
			map[string]any{"test_id": proof.TestID, "access_plane": proof.Plane, "provider_version": proof.ProviderVersion,
				"candidate_version": candidate.Version, "authentication_strength": proof.Strength})
	})
	return result, err
}

func (s *Store) RecordPolicyEvidence(ctx context.Context, authority providermanagement.Authority,
	evidence providermanagement.PolicyEvidence) (providermanagement.PolicyEvidenceResult, error) {
	if providermanagement.ValidateAuthority(authority) != nil || providermanagement.ValidatePolicyEvidence(evidence) != nil ||
		evidence.OrganizationID != authority.Principal.OrganizationID || evidence.EvaluatedAt.After(authority.RequestedAt) ||
		evidence.ExpiresAt.Before(authority.RequestedAt) {
		return providermanagement.PolicyEvidenceResult{}, providermanagement.ErrInvalidContract
	}
	receiptRequest, err := json.Marshal(struct {
		Authority providerManagementReceiptAuthority `json:"authority"`
		Evidence  providermanagement.PolicyEvidence  `json:"evidence"`
	}{providerReceiptAuthority(authority), evidence})
	if err != nil || len(receiptRequest) > providermanagement.MaximumRequestBytes {
		return providermanagement.PolicyEvidenceResult{}, providermanagement.ErrInvalidContract
	}
	var result providermanagement.PolicyEvidenceResult
	err = s.withTenantTx(ctx, authority.Principal.OrganizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,59003))`,
			authority.Principal.OrganizationID+"\n"+evidence.EvidenceID); err != nil {
			return err
		}
		if err := requireProviderManagementAdministrator(ctx, tx, authority); err != nil {
			return err
		}
		stored, found, err := loadProviderManagementReceipt(ctx, tx, authority.Principal.OrganizationID, evidence.EvidenceID)
		if err != nil {
			return err
		}
		if found {
			if stored.action != "POLICY_EVIDENCE" || !jsonEquivalent(stored.request, receiptRequest) ||
				json.Unmarshal(stored.outcome, &result.Evidence) != nil || providermanagement.ValidatePolicyEvidence(result.Evidence) != nil {
				return providermanagement.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		candidate, err := loadProviderCandidate(ctx, tx, evidence.OrganizationID, evidence.ProviderID, true)
		if err != nil || candidate.State != providermanagement.StateTested || candidate.Version != evidence.ProviderVersion ||
			candidate.LatestTestID != evidence.TestID || candidate.Plane != evidence.Plane {
			return providermanagement.ErrConflict
		}
		var testExpires sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM web_identity_provider_tests
			WHERE organization_id=$1 AND test_id=$2 AND provider_id=$3`, evidence.OrganizationID, evidence.TestID,
			evidence.ProviderID).Scan(&testExpires); err != nil || !testExpires.Valid || testExpires.Time.Before(authority.RequestedAt) {
			return providermanagement.ErrConflict
		}
		requirements, _ := json.Marshal(evidence.Requirements)
		references, _ := json.Marshal(evidence.EvidenceRefs)
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_identity_provider_policy_evidence(
			organization_id,evidence_id,provider_id,schema_version,provider_version,test_id,access_plane,policy_id,
			policy_version,policy_digest,requirements_json,evidence_references_json,evaluated_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, evidence.OrganizationID, evidence.EvidenceID,
			evidence.ProviderID, evidence.SchemaVersion, evidence.ProviderVersion, evidence.TestID, evidence.Plane,
			evidence.PolicyID, evidence.PolicyVersion, evidence.PolicyDigest, requirements, references,
			evidence.EvaluatedAt, evidence.ExpiresAt); err != nil {
			return fmt.Errorf("record identity provider policy evidence: %w", err)
		}
		result.Evidence = evidence.DefensiveCopy()
		if err := insertProviderManagementReceipt(ctx, tx, evidence.OrganizationID, evidence.EvidenceID, evidence.ProviderID,
			"POLICY_EVIDENCE", receiptRequest, evidence, authority.RequestedAt); err != nil {
			return err
		}
		return insertAudit(ctx, tx, evidence.OrganizationID, "user", authority.Principal.Subject,
			"identity_provider.policy_evidence_recorded", "identity_provider", evidence.ProviderID,
			map[string]any{"evidence_id": evidence.EvidenceID, "test_id": evidence.TestID,
				"provider_version": evidence.ProviderVersion, "policy_id": evidence.PolicyID,
				"policy_version": evidence.PolicyVersion, "requirements": evidence.Requirements})
	})
	return result, err
}

func requireProviderManagementAdministrator(ctx context.Context, tx *sql.Tx, authority providermanagement.Authority) error {
	if providermanagement.ValidateAuthority(authority) != nil {
		return providermanagement.ErrForbidden
	}
	if authority.Kind == providermanagement.AuthorityFederatedSession {
		session, err := loadWebSession(ctx, tx, authority.Principal.OrganizationID, authority.ActorSession, true)
		if err != nil || session.State != webaccess.SessionActive || session.ProviderID != authority.ActorProviderID ||
			session.Subject != authority.Principal.Subject || session.RevocationVersion != authority.Principal.RevocationVersion ||
			len(session.Roles) != 1 || session.Roles[0] != webaccess.RoleOrganizationAdministrator ||
			authority.RequestedAt.Before(session.IssuedAt) || !authority.RequestedAt.Before(session.IdleExpiresAt) ||
			!authority.RequestedAt.Before(session.AbsoluteExpiresAt) {
			return providermanagement.ErrForbidden
		}
		var current bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM web_identity_provider_bindings b
			JOIN web_identity_provider_candidates c ON c.organization_id=b.organization_id AND c.provider_id=b.provider_id
			WHERE b.organization_id=$1 AND b.access_plane=$2 AND b.provider_id=$3
			  AND c.state='ACTIVE' AND c.access_plane=b.access_plane AND c.version=b.provider_version
			  AND b.activated_at<=$4 AND c.activated_at<=$4
		)`, authority.Principal.OrganizationID, identityprofile.PlaneAdministration,
			authority.ActorProviderID, authority.RequestedAt).Scan(&current)
		if err != nil || !current {
			return providermanagement.ErrForbidden
		}
		return nil
	}
	var authorized bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM web_production_local_accounts a
		JOIN web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		JOIN web_administrator_group_memberships m ON m.organization_id=p.organization_id AND m.account_id=p.account_id
			AND m.application_subject=p.application_subject
		JOIN web_administrator_groups g ON g.organization_id=m.organization_id AND g.group_id=m.group_id
		WHERE a.organization_id=$1 AND a.account_id=$2 AND a.state='ACTIVE'
		  AND a.credential_version=$3 AND a.lifecycle_version=$4
		  AND p.application_subject=$5 AND p.revocation_version=$6
		  AND m.state='ACTIVE' AND g.group_id=$7 AND g.state='ACTIVE' AND g.source_kind='LOCAL_MEMBERSHIP'
		  AND g.role='organization-admin'
		  AND NOT EXISTS (SELECT 1 FROM web_identity_provider_bindings b
		      WHERE b.organization_id=a.organization_id AND b.access_plane='ADMINISTRATION'
		        AND b.provider_id<>'local-managed')
	)`, authority.Principal.OrganizationID, authority.ActorAccountID, authority.ExpectedCredentialVersion,
		authority.ExpectedLifecycleVersion, authority.Principal.Subject, authority.Principal.RevocationVersion,
		adminauthority.BuiltInGroupID).Scan(&authorized)
	if err != nil {
		return fmt.Errorf("authorize identity provider management: %w", err)
	}
	if !authorized {
		return providermanagement.ErrForbidden
	}
	return nil
}

const providerCandidateSelect = `SELECT schema_version,organization_id,provider_id,display_name,access_plane,state,version,
	configuration_digest,identity_profile,mfa_profile,assurance_policy,authority_url,relying_party_id,callback_url,
	metadata_url,group_claim,external_group_id,required_acr,required_amr_json,maximum_authentication_age_seconds,
	public_trust_reference,credential_reference,directory_schema_version,directory_endpoint,directory_transport_mode,directory_tls_profile,
	directory_server_name,directory_base_dn,directory_login_attribute,directory_user_object_class,
	directory_stable_id_attribute,directory_stable_id_kind,directory_group_strategy,directory_maximum_groups,
	directory_operation_timeout_seconds,latest_test_id,created_at,updated_at,activated_at,disabled_at,revoked_at
	FROM web_identity_provider_candidates`

func loadProviderCandidate(ctx context.Context, tx *sql.Tx, organizationID, providerID string,
	forUpdate bool) (providermanagement.Candidate, error) {
	query := providerCandidateSelect + ` WHERE organization_id=$1 AND provider_id=$2 AND reference_status='VALID'`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	return scanProviderCandidate(tx.QueryRowContext(ctx, query, organizationID, providerID))
}

func scanProviderCandidate(scanner providerRowScanner) (providermanagement.Candidate, error) {
	var candidate providermanagement.Candidate
	var authorityURL, relyingPartyID, callbackURL, metadata, groupClaim, requiredACR, credential, latest sql.NullString
	var directorySchema, directoryEndpoint, directoryTransport, directoryTLSProfile, directoryServerName, directoryBaseDN sql.NullString
	var directoryLoginAttribute, directoryUserObjectClass, directoryStableIDAttribute, directoryStableIDKind sql.NullString
	var directoryGroupStrategy sql.NullString
	var maximumAuthAge, directoryMaximumGroups, directoryTimeout sql.NullInt64
	var activated, disabled, revoked sql.NullTime
	var amr []byte
	err := scanner.Scan(&candidate.SchemaVersion, &candidate.OrganizationID, &candidate.ProviderID, &candidate.DisplayName,
		&candidate.Plane, &candidate.State, &candidate.Version, &candidate.ConfigurationDigest,
		&candidate.Configuration.IdentityProfile, &candidate.Configuration.MFA, &candidate.Configuration.Assurance,
		&authorityURL, &relyingPartyID, &callbackURL, &metadata, &groupClaim, &candidate.Configuration.ExternalGroupID, &requiredACR,
		&amr, &maximumAuthAge, &candidate.Configuration.PublicTrustReference, &credential,
		&directorySchema, &directoryEndpoint, &directoryTransport, &directoryTLSProfile, &directoryServerName, &directoryBaseDN,
		&directoryLoginAttribute, &directoryUserObjectClass, &directoryStableIDAttribute, &directoryStableIDKind,
		&directoryGroupStrategy, &directoryMaximumGroups, &directoryTimeout, &latest,
		&candidate.CreatedAt, &candidate.UpdatedAt, &activated, &disabled, &revoked)
	if err != nil {
		return providermanagement.Candidate{}, err
	}
	if len(amr) > 0 && json.Unmarshal(amr, &candidate.Configuration.RequiredAMR) != nil {
		return providermanagement.Candidate{}, providermanagement.ErrUnavailable
	}
	candidate.Configuration.AuthorityURL = authorityURL.String
	candidate.Configuration.RelyingPartyID = relyingPartyID.String
	candidate.Configuration.CallbackURL = callbackURL.String
	candidate.Configuration.MetadataURL = metadata.String
	candidate.Configuration.GroupClaim = groupClaim.String
	candidate.Configuration.RequiredACR = requiredACR.String
	if maximumAuthAge.Valid && (maximumAuthAge.Int64 < 1 || maximumAuthAge.Int64 > int64(1<<32-1)) {
		return providermanagement.Candidate{}, providermanagement.ErrUnavailable
	}
	if maximumAuthAge.Valid {
		candidate.Configuration.MaximumAuthAgeSecs = uint32(maximumAuthAge.Int64)
	}
	candidate.Configuration.CredentialReference = credential.String
	if directorySchema.Valid || directoryEndpoint.Valid || directoryTransport.Valid || directoryTLSProfile.Valid || directoryServerName.Valid || directoryBaseDN.Valid ||
		directoryLoginAttribute.Valid || directoryUserObjectClass.Valid || directoryStableIDAttribute.Valid || directoryStableIDKind.Valid ||
		directoryGroupStrategy.Valid || directoryMaximumGroups.Valid || directoryTimeout.Valid {
		if !directorySchema.Valid || !directoryEndpoint.Valid || !directoryTransport.Valid || !directoryTLSProfile.Valid || !directoryServerName.Valid || !directoryBaseDN.Valid ||
			!directoryLoginAttribute.Valid || !directoryUserObjectClass.Valid || !directoryStableIDAttribute.Valid || !directoryStableIDKind.Valid ||
			!directoryGroupStrategy.Valid || !directoryMaximumGroups.Valid || !directoryTimeout.Valid || directoryMaximumGroups.Int64 < 0 || directoryMaximumGroups.Int64 > 65535 ||
			directoryTimeout.Int64 < 0 || directoryTimeout.Int64 > 255 {
			return providermanagement.Candidate{}, providermanagement.ErrUnavailable
		}
		candidate.Configuration.Directory = &providermanagement.DirectoryConfiguration{SchemaVersion: directorySchema.String, Endpoint: directoryEndpoint.String,
			Transport: directoryidentity.TransportMode(directoryTransport.String), TLSProfile: directoryTLSProfile.String,
			ServerName: directoryServerName.String, BaseDN: directoryBaseDN.String, LoginAttribute: directoryLoginAttribute.String,
			UserObjectClass: directoryUserObjectClass.String, StableIDAttribute: directoryStableIDAttribute.String,
			StableIDKind:  directoryidentity.StableIDKind(directoryStableIDKind.String),
			GroupStrategy: directoryidentity.GroupStrategy(directoryGroupStrategy.String), MaximumGroups: uint16(directoryMaximumGroups.Int64),
			OperationTimeoutSeconds: uint8(directoryTimeout.Int64)}
	}
	candidate.LatestTestID = latest.String
	candidate.CreatedAt, candidate.UpdatedAt = candidate.CreatedAt.UTC(), candidate.UpdatedAt.UTC()
	if activated.Valid {
		value := activated.Time.UTC()
		candidate.ActivatedAt = &value
	}
	if disabled.Valid {
		value := disabled.Time.UTC()
		candidate.DisabledAt = &value
	}
	if revoked.Valid {
		value := revoked.Time.UTC()
		candidate.RevokedAt = &value
	}
	if providermanagement.ValidateCandidate(candidate) != nil {
		return providermanagement.Candidate{}, providermanagement.ErrUnavailable
	}
	return candidate, nil
}

func loadProviderPolicyEvidence(ctx context.Context, tx *sql.Tx, organizationID,
	evidenceID string) (providermanagement.PolicyEvidence, error) {
	var evidence providermanagement.PolicyEvidence
	var requirements, references []byte
	err := tx.QueryRowContext(ctx, `SELECT schema_version,evidence_id,organization_id,provider_id,provider_version,test_id,
		access_plane,policy_id,policy_version,policy_digest,requirements_json,evidence_references_json,evaluated_at,expires_at
		FROM web_identity_provider_policy_evidence WHERE organization_id=$1 AND evidence_id=$2`, organizationID, evidenceID).Scan(
		&evidence.SchemaVersion, &evidence.EvidenceID, &evidence.OrganizationID, &evidence.ProviderID, &evidence.ProviderVersion,
		&evidence.TestID, &evidence.Plane, &evidence.PolicyID, &evidence.PolicyVersion, &evidence.PolicyDigest,
		&requirements, &references, &evidence.EvaluatedAt, &evidence.ExpiresAt)
	if err != nil {
		return providermanagement.PolicyEvidence{}, err
	}
	if json.Unmarshal(requirements, &evidence.Requirements) != nil || json.Unmarshal(references, &evidence.EvidenceRefs) != nil {
		return providermanagement.PolicyEvidence{}, providermanagement.ErrUnavailable
	}
	evidence.EvaluatedAt, evidence.ExpiresAt = evidence.EvaluatedAt.UTC(), evidence.ExpiresAt.UTC()
	if providermanagement.ValidatePolicyEvidence(evidence) != nil {
		return providermanagement.PolicyEvidence{}, providermanagement.ErrUnavailable
	}
	return evidence, nil
}

func loadProviderManagementReceipt(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (providerManagementReceipt, bool, error) {
	var receipt providerManagementReceipt
	err := tx.QueryRowContext(ctx, `SELECT action,request_json,outcome_json FROM web_identity_provider_receipts
		WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).Scan(&receipt.action, &receipt.request, &receipt.outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return providerManagementReceipt{}, false, nil
	}
	return receipt, err == nil, err
}

func marshalProviderTestReceiptRequest(authority providermanagement.Authority,
	request providermanagement.TestRequest) ([]byte, error) {
	body, err := json.Marshal(struct {
		Authority providerManagementReceiptAuthority `json:"authority"`
		Request   providermanagement.TestRequest     `json:"request"`
	}{providerReceiptAuthority(authority), request})
	if err != nil || len(body) > providermanagement.MaximumRequestBytes {
		return nil, providermanagement.ErrInvalidContract
	}
	return body, nil
}

func providerReceiptAuthority(authority providermanagement.Authority) providerManagementReceiptAuthority {
	value := providerManagementReceiptAuthority{Kind: authority.Kind, Principal: authority.Principal,
		ActorAccountID: authority.ActorAccountID, ExpectedCredentialVersion: authority.ExpectedCredentialVersion,
		ExpectedLifecycleVersion: authority.ExpectedLifecycleVersion}
	if authority.Kind == providermanagement.AuthorityFederatedSession {
		value.ActorProviderID = authority.ActorProviderID
		value.ActorSessionObjectID = webSessionObjectID(authority.ActorSession)
	}
	return value
}

func insertProviderManagementReceipt(ctx context.Context, tx *sql.Tx, organizationID, requestID, providerID,
	action string, request []byte, outcome any, createdAt time.Time) error {
	outcomeJSON, err := json.Marshal(outcome)
	if err != nil || len(outcomeJSON) > providermanagement.MaximumRequestBytes {
		return providermanagement.ErrInvalidContract
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_identity_provider_receipts(
		organization_id,request_id,provider_id,schema_version,action,request_json,outcome_json,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, organizationID, requestID, providerID, providermanagement.SchemaVersion,
		action, request, outcomeJSON, createdAt)
	if err != nil {
		return fmt.Errorf("record identity provider request receipt: %w", err)
	}
	return nil
}

var _ providermanagement.Store = (*Store)(nil)
