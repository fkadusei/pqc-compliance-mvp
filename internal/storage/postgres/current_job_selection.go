package postgres

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

var ErrCurrentJobSelectionUnavailable = errors.New("current job selection is unavailable or inconsistent")
var currentSelectionCommitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// CurrentJobSelection identifies the exact existing job and policy being checked.
// It supplies no actor, clock, group, authority, build or purpose claim. It is
// NOT a public request schema, creation receipt, approval or reusable capability.
type CurrentJobSelection struct {
	JobID, AssetID, SourceCommit string
	Policy                       execution.PolicyRef
	RegistryDigest               string
}

// CheckCurrentManagedJobSelection is dormant C12B2B2B2A groundwork. In one
// read-only forced-RLS snapshot it verifies possession of the opaque session
// and CSRF, current managed-local group/account/credential/revocation state,
// and exact current asset/job/registered-policy binding using a DB-owned clock.
// Only nil/error is returned; nothing is created, recorded, renewed or approved.
// Success is current consistency, NOT original creation provenance or action
// authority. A matching RequestedBy does not prove who originally created it.
// The existing accepted-hybrid checkpoint is separate, not atomically composed.
func (s *Store) CheckCurrentManagedJobSelection(ctx context.Context, org string,
	session, csrf webaccess.OpaqueValue, selection CurrentJobSelection) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil ||
		validateOrganizationID(org) != nil || !validCurrentJobSelection(selection) {
		return ErrCurrentJobSelectionUnavailable
	}
	if _, borrowed := ctx.Value(providerBrowserTxKey{}).(*providerBrowserTx); borrowed {
		return ErrCurrentJobSelectionUnavailable
	}
	key, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	if _, err := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF); err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(bounded, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(bounded, `SELECT set_config('app.organization_id',$1,true),
		set_config('statement_timeout','5000',true),set_config('search_path','pg_catalog, public, pg_temp',true)`, org); err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	var now time.Time
	var restricted bool
	if err := tx.QueryRowContext(bounded, `SELECT clock_timestamp(),
		current_user='pqcscan_app' AND session_user=current_user AND current_setting('row_security')='on'
		AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolinherit
		AND (rolvaliduntil IS NULL OR rolvaliduntil>clock_timestamp())
		AND NOT pg_has_role(current_user,'pqcscan_job_issuer','MEMBER')
		AND NOT pg_has_role(current_user,'pqcscan_result_receiver','MEMBER')
		AND NOT has_any_column_privilege(current_user,'public.scan_jobs','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.scan_results','INSERT')
		AND NOT has_any_column_privilege(current_user,'public.result_receipts','INSERT')
		FROM pg_roles WHERE rolname=current_user`).Scan(&now, &restricted); err != nil || !restricted {
		return ErrCurrentJobSelectionUnavailable
	}
	now = now.UTC()
	// Bound the existing session loader before allocating any text/role JSON.
	var sessionBounded bool
	if err := tx.QueryRowContext(bounded, `SELECT octet_length(roles_json::text)<=1024
		AND octet_length(subject)<=256 AND octet_length(provider_id)<=256
		AND octet_length(custody_adapter)<=256 AND octet_length(custody_reference)<=512
		FROM public.web_sessions WHERE organization_id=$1 AND digest_profile=$2 AND digest_purpose=$3 AND digest_value=$4`,
		org, key.ProfileVersion, key.Purpose, key.Value).Scan(&sessionBounded); err != nil || !sessionBounded {
		return ErrCurrentJobSelectionUnavailable
	}
	record, err := loadWebSession(bounded, tx, org, key, false)
	accountID, valid := currentManagedSelectionSession(record, csrf, now)
	if err != nil || !valid {
		return ErrCurrentJobSelectionUnavailable
	}
	var current bool
	if err := tx.QueryRowContext(bounded, `SELECT EXISTS(
		SELECT 1 FROM public.web_production_local_accounts a
		JOIN public.web_production_local_principals p ON p.organization_id=a.organization_id AND p.account_id=a.account_id
		JOIN public.web_administrator_group_memberships m ON m.organization_id=p.organization_id
		  AND m.account_id=p.account_id AND m.application_subject=p.application_subject
		JOIN public.web_administrator_groups g ON g.organization_id=m.organization_id AND g.group_id=m.group_id
		WHERE a.organization_id=$1 AND a.account_id=$2 AND a.state='ACTIVE' AND a.credential_version=$3
		  AND p.application_subject=$4 AND p.revocation_version=$5 AND m.state='ACTIVE'
		  AND g.group_id=$6 AND g.state='ACTIVE' AND g.source_kind='LOCAL_MEMBERSHIP'
		  AND g.provider_id='local-managed' AND g.role='organization-admin' AND g.activated_at<=$7
		  AND m.created_at<=$7 AND m.updated_at<=$7
		  AND NOT EXISTS (SELECT 1 FROM public.web_identity_provider_bindings b
		    WHERE b.organization_id=a.organization_id AND b.access_plane='ADMINISTRATION' AND b.provider_id<>'local-managed')
	)`, org, accountID, record.CustodyReference.Version, record.Subject, record.RevocationVersion,
		adminauthority.BuiltInGroupID, now).Scan(&current); err != nil || !current {
		return ErrCurrentJobSelectionUnavailable
	}
	var jobBody []byte
	var schema, assetID, creator string
	var mode execution.ExecutionMode
	var requestedAt, deadline time.Time
	if err := tx.QueryRowContext(bounded, `SELECT job_json,job_schema_version,asset_id,requested_by,execution_mode,requested_at,deadline
		FROM public.scan_jobs WHERE organization_id=$1 AND id=$2 AND octet_length(job_json::text)<=65536
		AND octet_length(job_schema_version)<=32 AND octet_length(requested_by)<=256
		AND state IN ('QUEUED','RUNNING','COMPLETED','PARTIAL') AND cancel_requested_at IS NULL`, org, selection.JobID).
		Scan(&jobBody, &schema, &assetID, &creator, &mode, &requestedAt, &deadline); err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	job, err := execution.ParseJob(jobBody)
	if err != nil || (schema != execution.PolicyJobSchemaVersion && schema != execution.NPMJobSchemaVersion) ||
		job.SchemaVersion != schema || job.OrganizationID != org || job.JobID != selection.JobID ||
		assetID != selection.AssetID || job.Asset.ID != assetID || creator != record.Subject || job.RequestedBy != creator ||
		job.ExecutionMode != mode || !job.RequestedAt.Truncate(time.Microsecond).Equal(requestedAt) ||
		!job.Deadline.Truncate(time.Microsecond).Equal(deadline) || job.RequestedAt.After(now) ||
		job.Target.Repository == nil || job.Target.Repository.CommitSHA != selection.SourceCommit || job.Policy != selection.Policy {
		return ErrCurrentJobSelectionUnavailable
	}
	var asset execution.AssetContext
	if err := tx.QueryRowContext(bounded, `SELECT id,name,type,platform,owner_directory_id,owner_name,owner_email,owner_team
		FROM public.assets WHERE organization_id=$1 AND id=$2`, org, assetID).
		Scan(&asset.ID, &asset.Name, &asset.Type, &asset.Platform, &asset.Owner.DirectoryID,
			&asset.Owner.Name, &asset.Owner.Email, &asset.Owner.Team); err != nil || asset != job.Asset {
		return ErrCurrentJobSelectionUnavailable
	}
	var profileBody []byte
	var digest string
	var registeredAt time.Time
	if err := tx.QueryRowContext(bounded, `SELECT profile_json,digest,created_at FROM public.policy_profiles
		WHERE organization_id=$1 AND id=$2 AND version=$3 AND state='REGISTERED' AND octet_length(profile_json::text)<=$4`,
		org, selection.Policy.Name, selection.Policy.Version, policyprofile.MaxProfileBytes).
		Scan(&profileBody, &digest, &registeredAt); err != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	profile, err := policyprofile.Parse(profileBody)
	reportVersion := "1.5.0"
	if schema == execution.NPMJobSchemaVersion {
		reportVersion = "1.6.0"
	}
	if err != nil || digest != selection.RegistryDigest || policyprofile.VerifyDigest(profile, digest) != nil || policyprofile.VerifyDigest(profile, selection.Policy.Digest) != nil ||
		profile.ID != selection.Policy.Name || profile.Version != selection.Policy.Version ||
		profile.Issuer.Type != policyprofile.AuthorityOrganization || profile.Issuer.ID != org ||
		registeredAt.After(job.RequestedAt) || !policyprofile.ActiveAt(profile, job.RequestedAt) || !policyprofile.ActiveAt(profile, now) ||
		policyeval.ValidateExecutableProfile(profile) != nil || !versionAllowed(profile.Compatibility.JobSchemaVersions, schema) ||
		!versionAllowed(profile.Compatibility.ReportSchemaVersions, reportVersion) ||
		(len(profile.Compatibility.RulesetDigests) > 0 && !versionAllowed(profile.Compatibility.RulesetDigests, job.Ruleset.Digest)) || bounded.Err() != nil {
		return ErrCurrentJobSelectionUnavailable
	}
	return nil // ROLLBACK: no creation, receipt, session renewal, audit or action.
}

func validCurrentJobSelection(s CurrentJobSelection) bool {
	algorithm, _, err := contentdigest.Parse(s.RegistryDigest)
	jobAlgorithm, _, jobErr := contentdigest.Parse(s.Policy.Digest)
	return organizationIDPattern.MatchString(s.JobID) && assetIDPattern.MatchString(s.AssetID) &&
		currentSelectionCommitPattern.MatchString(s.SourceCommit) && policyProfileIDPattern.MatchString(s.Policy.Name) &&
		policyProfileVersionPattern.MatchString(s.Policy.Version) && err == nil && algorithm == contentdigest.SHA3_384 && jobErr == nil && jobAlgorithm == contentdigest.SHA256
}

func currentManagedSelectionSession(record webaccess.SessionRecord, csrf webaccess.OpaqueValue, now time.Time) (string, bool) {
	policy := webaccess.SessionPolicy{IdleTTL: webaccess.MaximumIdleTTL, AbsoluteTTL: webaccess.MaximumAbsoluteTTL}
	accountID := strings.TrimPrefix(record.CustodyReference.Value, "production-local-account:")
	return accountID, now.Location() == time.UTC && webaccess.ValidateSessionForUse(record, policy, now.Truncate(time.Second), record.RevocationVersion) == nil &&
		webaccess.MatchCorrelation(csrf, record.CSRF) && record.ProviderID == localmanaged.AdapterName && record.ProviderSession == nil &&
		record.CustodyReference.Adapter == localmanaged.AdapterName && accountID != record.CustodyReference.Value &&
		localmanaged.ValidateAccountID(accountID) == nil && len(record.Roles) == 1 && record.Roles[0] == webaccess.RoleOrganizationAdministrator &&
		record.Strength == webaccess.StrengthAAL1 && !now.Before(record.LastSeenAt) && now.Sub(record.AuthenticatedAt) <= 15*time.Minute
}
