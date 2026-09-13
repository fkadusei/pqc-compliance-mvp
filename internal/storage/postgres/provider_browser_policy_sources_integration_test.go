//go:build postgres_integration

package postgres

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestPostgresProviderChangePolicyBaselineAndApprovalSources(t *testing.T) {
	adminDSN, appDSN := os.Getenv("PQC_POSTGRES_ADMIN_TEST_DSN"), os.Getenv("PQC_POSTGRES_APP_TEST_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("set PostgreSQL integration DSNs")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin := openIntegrationDB(t, ctx, adminDSN)
	defer admin.Close()
	if err := ApplyMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	app := openIntegrationDB(t, ctx, appDSN)
	defer app.Close()
	store, _ := New(app)
	organizationID, _ := randomID("provider-policy-baseline-")
	defer cleanupIntegrationOrganization(t, admin, organizationID)
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Provider policy baseline"}); err != nil {
		t.Fatal(err)
	}
	policySource, err := NewProductionBrowserPolicySource(store)
	if err != nil || policySource.Descriptor().Class != webaccess.ClassProduction {
		t.Fatalf("policy source error=%v", err)
	}
	approvalSource, err := NewProductionBrowserApprovalSource(store)
	if err != nil || approvalSource.Descriptor().Class != webaccess.ClassProduction {
		t.Fatalf("approval source error=%v", err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	policies := map[identityprofile.AccessPlane]providermanagement.BrowserChangePolicy{}
	for _, plane := range []identityprofile.AccessPlane{identityprofile.PlaneAdministration, identityprofile.PlaneUser} {
		policy, err := policySource.CurrentBrowserPolicy(ctx, organizationID, plane, at)
		expected, _ := providermanagement.BaselineBrowserChangePolicy(organizationID, plane)
		if err != nil || policy != expected {
			t.Fatalf("plane=%s policy=%+v expected=%+v error=%v", plane, policy, expected, err)
		}
		policies[plane] = policy
	}
	if err := store.UpsertOrganization(ctx, Organization{ID: organizationID, Name: "Provider policy baseline updated"}); err != nil {
		t.Fatal(err)
	}
	var policyCount, auditCount int
	if err := admin.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM web_provider_change_policies WHERE organization_id=$1),
		(SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='identity_provider.change_policy_initialized')`,
		organizationID).Scan(&policyCount, &auditCount); err != nil || policyCount != 2 || auditCount != 2 {
		t.Fatalf("policy count=%d audit count=%d error=%v", policyCount, auditCount, err)
	}
	if _, err := policySource.CurrentBrowserPolicy(ctx, organizationID, identityprofile.PlaneAdministration,
		at.Add(-time.Hour)); err == nil {
		t.Fatal("policy was visible before initialization")
	}
	if _, err := policySource.CurrentBrowserPolicy(ctx, organizationID+"-other",
		identityprofile.PlaneAdministration, at); err == nil {
		t.Fatal("cross-tenant policy lookup succeeded")
	}

	current := policies[identityprofile.PlaneAdministration]
	proposalRequest := providermanagement.PolicyProposalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: "approval-proposal-001", Plane: current.Plane, ExpectedPolicyVersion: current.Version,
		ExpectedPolicyDigest: current.Digest, MinimumStrength: webaccess.StrengthAAL2,
		MaximumAuthenticationAgeSeconds: 600, RequireApproval: true}
	proposal, _ := providermanagement.BuildPolicyProposal(proposalRequest, current, "actor-subject", at)
	commandDigest, policyDigest := proposal.CommandDigest, current.Digest
	if _, err := approvalSource.CurrentBrowserApproval(ctx, organizationID, "actor-subject", commandDigest,
		policyDigest, at); err == nil {
		t.Fatal("missing approval was accepted")
	}
	approvedAt, expiresAt := at, at.Add(5*time.Minute)
	insertApproval := func(db *sql.DB) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, organizationID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_provider_change_policy_proposals(
			organization_id,proposal_id,schema_version,access_plane,actor_subject,
			current_policy_version,current_policy_digest,current_minimum_strength,current_maximum_authentication_age_seconds,current_require_approval,
			proposed_policy_version,proposed_policy_digest,proposed_minimum_strength,proposed_maximum_authentication_age_seconds,proposed_require_approval,
			command_digest,impact,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
			proposal.OrganizationID, proposal.ProposalID, proposal.SchemaVersion, proposal.CurrentPolicy.Plane, proposal.ActorSubject,
			proposal.CurrentPolicy.Version, proposal.CurrentPolicy.Digest, proposal.CurrentPolicy.MinimumStrength,
			proposal.CurrentPolicy.MaximumAuthenticationAgeSeconds, proposal.CurrentPolicy.RequireApproval,
			proposal.ProposedPolicy.Version, proposal.ProposedPolicy.Digest, proposal.ProposedPolicy.MinimumStrength,
			proposal.ProposedPolicy.MaximumAuthenticationAgeSeconds, proposal.ProposedPolicy.RequireApproval,
			proposal.CommandDigest, proposal.Impact, proposal.CreatedAt, proposal.ExpiresAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(organization_id,occurred_at,actor_type,actor_id,action,object_type,object_id,details)
			VALUES($1,$2,'user',$3,'identity_provider.change_policy_proposed','identity_provider_change_policy_proposal',$4,
			jsonb_build_object('command_digest',$5::text,'current_policy_digest',$6::text,'proposed_policy_digest',$7::text))`,
			organizationID, at, proposal.ActorSubject, proposal.ProposalID, proposal.CommandDigest,
			proposal.CurrentPolicy.Digest, proposal.ProposedPolicy.Digest); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO web_provider_change_approvals(
			organization_id,approval_id,schema_version,access_plane,actor_subject,approver_subject,
			command_digest,policy_digest,approved_at,expires_at,proposal_id) VALUES($1,$2,'1.0.0','ADMINISTRATION',$3,$4,$5,$6,$7,$8,$9)`,
			organizationID, "approval-001", "actor-subject", "approver-subject", commandDigest,
			policyDigest, approvedAt, expiresAt, proposal.ProposalID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(organization_id,occurred_at,actor_type,actor_id,action,object_type,object_id,details)
			VALUES($1,$2,'user',$3,'identity_provider.change_policy_approved','identity_provider_change_policy_proposal',$4,
			jsonb_build_object('command_digest',$5::text,'policy_digest',$6::text))`, organizationID, approvedAt,
			"approver-subject", proposal.ProposalID, commandDigest, policyDigest); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := insertApproval(admin); err != nil {
		t.Fatal(err)
	}
	approval, err := approvalSource.CurrentBrowserApproval(ctx, organizationID, "actor-subject", commandDigest,
		policyDigest, at.Add(time.Second))
	if err != nil || approval.OrganizationID != organizationID || approval.ActorSubject != "actor-subject" ||
		approval.ApproverSubject != "approver-subject" || approval.CommandDigest != commandDigest ||
		approval.PolicyDigest != policyDigest || approval.ApprovedAt != approvedAt || approval.ExpiresAt != expiresAt {
		t.Fatalf("approval=%+v error=%v", approval, err)
	}
	if _, err := approvalSource.CurrentBrowserApproval(ctx, organizationID, "other-actor", commandDigest,
		policyDigest, at.Add(time.Second)); err == nil {
		t.Fatal("approval crossed actor authority")
	}
	if _, err := approvalSource.CurrentBrowserApproval(ctx, organizationID, "actor-subject", commandDigest,
		policyDigest, expiresAt); err == nil {
		t.Fatal("expired approval was accepted")
	}

	err = store.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO web_provider_change_approvals(
			organization_id,approval_id,schema_version,access_plane,actor_subject,approver_subject,
			command_digest,policy_digest,approved_at,expires_at) VALUES($1,'forbidden-app-write','1.0.0',
			'ADMINISTRATION','actor-subject','other-approver',$2,$3,$4,$5)`, organizationID,
			commandDigest, policyDigest, approvedAt, expiresAt)
		return err
	})
	if err == nil {
		t.Fatal("application role inserted approval without guarded authoring")
	}
	if _, err := admin.ExecContext(ctx, `UPDATE web_provider_change_policies SET maximum_authentication_age_seconds=1
		WHERE organization_id=$1`, organizationID); err == nil {
		t.Fatal("immutable baseline policy was updated")
	}
	err = store.withTenantTx(ctx, organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM web_provider_change_approvals WHERE organization_id=$1`, organizationID)
		return err
	})
	if err == nil {
		t.Fatal("application role deleted immutable approval")
	}
	var persisted string
	if err := admin.QueryRowContext(ctx, `SELECT string_agg(row_to_json(v)::text,' ') FROM (
		SELECT * FROM web_provider_change_policies WHERE organization_id=$1
		UNION ALL SELECT organization_id,access_plane,0::bigint,schema_version,'',0,false,policy_digest,
		actor_subject,approved_at FROM web_provider_change_approvals WHERE organization_id=$1) v`, organizationID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"password", "access_token", "refresh_token", "private_key", "cookie"} {
		if strings.Contains(strings.ToLower(persisted), forbidden) {
			t.Fatalf("provider change governance persistence contained %q", forbidden)
		}
	}
}
