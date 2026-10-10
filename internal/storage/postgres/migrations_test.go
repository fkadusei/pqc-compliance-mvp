package postgres

import (
	"regexp"
	"strings"
	"testing"
)

func TestMigrationCatalogIsOrderedAndChecksummed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for index, candidate := range migrations {
		if !strings.HasPrefix(candidate.checksum, "sha256:") || len(candidate.checksum) != 71 {
			t.Fatalf("migration %s has invalid checksum %q", candidate.version, candidate.checksum)
		}
		if index > 0 && migrations[index-1].version >= candidate.version {
			t.Fatalf("migrations are not strictly ordered: %s then %s", migrations[index-1].version, candidate.version)
		}
	}
}

func TestCreationRolesMigrationClosesRuntimeInsert(t *testing.T) {
	all, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, m := range all {
		if m.version == "092_separate_creation_roles.sql" {
			body = m.body
		}
	}
	for _, want := range []string{"REVOKE INSERT ON scan_jobs,scan_results,result_receipts FROM pqcscan_app;", "REVOKE INSERT (organization_id,id,asset_id,state,execution_mode,requested_at,", "ON scan_jobs FROM pqcscan_app;", "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS", "ON scan_jobs TO pqcscan_job_issuer;", "ON scan_results TO pqcscan_result_receiver;", "ON result_receipts TO pqcscan_result_receiver;"} {
		if !strings.Contains(body, want) {
			t.Errorf("migration missing %q", want)
		}
	}
	for _, bad := range []string{"DROP CONSTRAINT", "GRANT pqcscan_job_issuer TO pqcscan_app", "GRANT pqcscan_result_receiver TO pqcscan_app", "CREATE FUNCTION", "LOGIN PASSWORD"} {
		if strings.Contains(body, bad) {
			t.Errorf("migration widened authority: %q", bad)
		}
	}
}

func TestReport17LeaseShapeMigrationKeepsIssuanceDormant(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "088_report17_lease_capability_shape.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{
		"scan_leases_source_context_capability_shape CHECK",
		"source_context_report_schema_version IS NULL",
		"source_context_schema_version IS NULL",
		"source_context_result_schema_version IS NULL",
		"source_context_report_schema_version IS NOT NULL",
		"source_context_schema_version IS NOT NULL",
		"source_context_result_schema_version IS NOT NULL",
		"source_context_report_schema_version = '1.7.0'",
		"source_context_schema_version = '1.0.0'",
		"source_context_result_schema_version = '1.1.0'",
		") NOT VALID", "VALIDATE CONSTRAINT scan_leases_source_context_capability_shape",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("report-1.7 staged lease migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{
		"DROP CONSTRAINT scan_leases_source_context_capability_dormant",
		"GRANT ", "UPDATE scan_leases SET", "INSERT INTO scan_leases",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("staged lease migration activates or writes capability through %q", forbidden)
		}
	}
}

func TestLeaseRuntimeGrantMigrationExcludesCapabilityColumns(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "089_lease_runtime_column_grants.sql" {
			body = migration.body
		}
	}
	if !strings.Contains(body, "REVOKE INSERT, UPDATE, DELETE ON scan_leases FROM pqcscan_app") {
		t.Fatal("lease grant migration must remove table-wide runtime writes")
	}
	grants := regexp.MustCompile(`(?s)GRANT (INSERT|UPDATE) \((.*?)\) ON scan_leases TO pqcscan_app;`).FindAllStringSubmatch(body, -1)
	if len(grants) != 2 {
		t.Fatalf("lease grant migration must have exactly two column-scoped grants; got %d", len(grants))
	}
	for _, grant := range grants {
		if strings.Contains(grant[2], "source_context_") {
			t.Errorf("runtime %s grant includes report-1.7 capability columns", grant[1])
		}
	}
	for _, column := range []string{"active", "version", "credential_authorization_count", "expires_at", "last_heartbeat_at", "renewal_count"} {
		if !strings.Contains(grants[1][2], column) {
			t.Errorf("runtime UPDATE grant is missing lifecycle column %q", column)
		}
	}
}

func TestDormantReport17JobGuardMigrationKeepsRuntimeWritesNarrow(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "090_dormant_report17_job_write_guard.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{
		"scan_jobs_report17_dormant CHECK",
		"job_schema_version IN ('1.0.0', '1.1.0', '1.2.0')",
		"COALESCE(job_json->>'schema_version', '') = job_schema_version",
		"VALIDATE CONSTRAINT scan_jobs_report17_dormant",
		"REVOKE INSERT, UPDATE, DELETE ON scan_jobs FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("dormant job write migration is missing %q", fragment)
		}
	}
	grants := regexp.MustCompile(`(?s)GRANT (INSERT|UPDATE) \((.*?)\) ON scan_jobs TO pqcscan_app;`).FindAllStringSubmatch(body, -1)
	if len(grants) != 2 {
		t.Fatalf("job write migration must have exactly two column-scoped grants; got %d", len(grants))
	}
	insertColumns := map[string]bool{}
	for _, column := range strings.Split(grants[0][2], ",") {
		insertColumns[strings.TrimSpace(column)] = true
	}
	updateColumns := map[string]bool{}
	for _, column := range strings.Split(grants[1][2], ",") {
		updateColumns[strings.TrimSpace(column)] = true
	}
	for _, column := range []string{"organization_id", "id", "asset_id", "state", "execution_mode", "requested_at", "deadline", "requested_by", "job_schema_version", "job_json"} {
		if !insertColumns[column] {
			t.Errorf("runtime job INSERT grant is missing %q", column)
		}
	}
	for _, column := range []string{"state", "version", "updated_at", "cancel_requested_at", "cancel_requested_by", "terminal_reason_code", "terminal_at", "failure_count"} {
		if !updateColumns[column] {
			t.Errorf("runtime job UPDATE grant is missing %q", column)
		}
	}
	for _, forbidden := range []string{"job_json", "job_schema_version", "asset_id", "organization_id", "requested_by"} {
		if updateColumns[forbidden] {
			t.Errorf("runtime job UPDATE grant rewrites immutable field %q", forbidden)
		}
	}
}

func TestAcceptedResultRuntimeGrantMigrationKeepsReceiptsNonMutable(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "091_accepted_result_runtime_write_restriction.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{
		"REVOKE ALL PRIVILEGES ON scan_results, result_receipts FROM pqcscan_app;",
		"GRANT SELECT, INSERT ON scan_results, result_receipts TO pqcscan_app;",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("accepted-result runtime grant migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"GRANT UPDATE", "GRANT DELETE", "GRANT ALL", "DROP CONSTRAINT", "UPDATE scan_results", "UPDATE result_receipts"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("accepted-result runtime grant migration adds prohibited write authority through %q", forbidden)
		}
	}
}

func TestProviderReferenceKindMigrationFailsClosed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "068_provider_reference_kinds.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"GENERATED ALWAYS AS", "trust:[A-Za-z0-9]", "custody:[A-Za-z0-9]",
		"THEN 'VALID'", "ELSE 'QUARANTINED'", "CHECK (reference_status='VALID') NOT VALID",
		"hidden from runtime reads and cannot transition"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("provider reference migration missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"UPDATE web_identity_provider_candidates", "DELETE FROM web_identity_provider_candidates", "DISABLE TRIGGER", "credential_reference='"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("provider reference migration silently changes legacy data via %q", forbidden)
		}
	}
}

func TestLDAPProviderCandidateMigrationKeepsProfilesDisjointAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "071_ldap_provider_candidates.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"identity_profile IN ('oidc_v1','saml_brokered_v1','ldap_v1')",
		"web_identity_provider_candidates_profile_shape_check", "identity_profile='ldap_v1'", "directory_endpoint",
		"directory_transport_mode='LDAPS'", "directory_transport_mode='STARTTLS'", "directory_tls_profile='directory-tls-server-auth-v1'",
		"directory_stable_id_attribute='entryUUID'", "directory_stable_id_kind='ENTRY_UUID'",
		"directory_group_strategy='LDAP_MEMBEROF_ENTRY_UUID_V1'", "credential_reference IS NOT NULL",
		"Active Directory remains unavailable"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("LDAP provider candidate migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"bind_password", "user_password", "private_key", "active_directory_v1"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("LDAP provider candidate migration contains forbidden %q", forbidden)
		}
	}
}

func TestDirectoryProviderSchemaVersionMigrationPreservesFederatedDigests(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "072_directory_provider_schema_version.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"ADD COLUMN directory_schema_version", "directory_schema_version IS NULL",
		"identity_profile='ldap_v1' AND directory_schema_version='1.0.0'", "without changing historical federated candidate digests"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("directory schema-version migration is missing %q", fragment)
		}
	}
}

func TestDirectoryProviderTestProofMigrationIsOneUseAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "073_directory_provider_test_proofs.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"web_identity_provider_tests_profile_shape_check", "identity_profile='ldap_v1'",
		"directory_stable_id_kind='ENTRY_UUID'", "directory_group_id_kind='ENTRY_UUID'", "amr_json='[\"pwd\"]'::jsonb",
		"web_directory_provider_test_attempts", "FORCE ROW LEVEL SECURITY", "confirmation_purpose='provider-mutation'",
		"pqcscan_immutable_directory_provider_test_attempt", "pqcscan_require_directory_provider_test_completion",
		"DEFERRABLE INITIALLY DEFERRED", "GRANT SELECT,INSERT,UPDATE(completed_at,completion_digest)",
		"login, password, raw peer address and directory response bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("directory provider test migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"login text", "password text", "password_body", "raw_response", "directory_response_json"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("directory provider test migration persists forbidden %q", forbidden)
		}
	}
}

func TestDirectoryProviderTestClaimGuardNarrowsInsertAndRequiresAudit(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "074_directory_provider_test_claim_guards.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"TG_OP='INSERT'", "must begin as a claim", "BEFORE INSERT OR UPDATE OR DELETE",
		"REVOKE INSERT ON web_directory_provider_test_attempts", "GRANT INSERT(organization_id,test_id,request_id",
		"pqcscan_require_directory_provider_test_claim", "identity_provider.directory_test_claimed",
		"DEFERRABLE INITIALLY DEFERRED", "exact confirmation and audit"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("directory provider claim guard is missing %q", fragment)
		}
	}
}

func TestManagedLocalUserBrowserFormMigrationIsTenantScopedOneUseAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "058_managed_local_user_browser_forms.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"web_production_local_user_forms", "LOGIN','ACTIVATION", "FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)", "GRANT UPDATE(consumed_at)",
		"pqcscan_prevent_managed_user_form_reopen", "REVOKE ALL ON FUNCTION",
		"cookies, passwords, activation capabilities, usernames and request bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("managed user form migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"password_body", "plaintext_password", "activation_token", "cookie_value",
		"username text", "security definer"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("managed user form migration contains forbidden field %q", forbidden)
		}
	}
}

func TestPlatformHeartbeatMigrationIsTenantIsolatedAndAggregateOnly(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "032_platform_component_freshness.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"platform_component_heartbeats", "FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)", "SECURITY DEFINER", "SET search_path = pg_catalog",
		"REVOKE ALL ON FUNCTION", "max(heartbeat.last_seen_at)", "no organization, workload identity, or count"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("platform freshness migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"token_value", "credential_body", "private_key", "repository_id", "job_id", "evidence_json"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("platform freshness migration contains forbidden data field %q", forbidden)
		}
	}
}

func TestLocalIdentityLifecycleMigrationIsVersionedTenantScopedAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "030_local_identity_lifecycle.sql" {
			body = migration.body
			break
		}
	}
	if body == "" {
		t.Fatal("local identity lifecycle migration is missing")
	}
	for _, fragment := range []string{"lifecycle_version", "RECOVERY_PENDING", "REMOVED", "recovery_digest", "local-recovery",
		"recovery_failures BETWEEN 0 AND 10", "GRANT UPDATE (revocation_version)", "removed_at", "verifier_digest IS NULL"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("local lifecycle migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"recovery_bearer", "password_body", "plaintext_password", "token_value"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("local lifecycle migration contains forbidden field %q", forbidden)
		}
	}
}

func TestLocalAdministratorMutationMigrationIsImmutableTenantScopedAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "031_local_administrator_mutations.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"web_local_administrator_mutations", "FORCE ROW LEVEL SECURITY", "request_json",
		"outcome_json", "GRANT SELECT, INSERT", "REVOKE UPDATE, DELETE, TRUNCATE", "password and activation bearer bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("administrator mutation migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"plaintext_password", "current_password", "activation_bearer", "token_value"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("administrator mutation migration contains forbidden field %q", forbidden)
		}
	}
}

func TestInitialMigrationEnforcesTenantAndAcceptanceBoundaries(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	body := migrations[0].body
	required := []string{
		"CREATE TABLE IF NOT EXISTS organizations",
		"CREATE TABLE IF NOT EXISTS assets",
		"CREATE TABLE IF NOT EXISTS scan_jobs",
		"CREATE TABLE IF NOT EXISTS scan_leases",
		"CREATE TABLE IF NOT EXISTS runner_keys",
		"CREATE TABLE IF NOT EXISTS scan_results",
		"CREATE TABLE IF NOT EXISTS result_receipts",
		"CREATE TABLE IF NOT EXISTS audit_events",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"scan_leases_one_active_job",
		"PRIMARY KEY (organization_id, job_id, idempotency_key)",
		"submission_json jsonb NOT NULL",
		"FOREIGN KEY (organization_id, lease_id, job_id, lease_attempt)",
		"FOREIGN KEY (organization_id, runner_id, key_id)",
	}
	for _, fragment := range required {
		if !strings.Contains(body, fragment) {
			t.Errorf("initial migration is missing %q", fragment)
		}
	}
}

func TestRuntimeGrantMigrationIsExplicitAndProtectsMigrationHistory(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 2 {
		t.Fatalf("expected runtime grant migration, got %d migrations", len(migrations))
	}
	body := migrations[1].body
	for _, fragment := range []string{
		"required runtime role pqcscan_app does not exist",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON",
		"GRANT USAGE, SELECT ON SEQUENCE audit_events_sequence_seq",
		"REVOKE ALL ON schema_migrations FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("runtime grant migration is missing %q", fragment)
		}
	}
}

func TestWebhookSecretGovernanceMigrationIsAppendOnlyTenantScopedAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "023_webhook_secret_governance.sql" {
			body = migration.body
			break
		}
	}
	if body == "" {
		t.Fatal("webhook secret governance migration is missing")
	}
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS webhook_secret_governance_events",
		"UNIQUE (organization_id, request_id)",
		"governance_version",
		"request_digest",
		"event_digest",
		"state IN ('ACTIVE','REVOKED')",
		"interval '24 hours'",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT ON webhook_secret_governance_events TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("webhook secret governance migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"secret_value", "secret_base64", "webhook_body", "provider_response", "token_value"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("webhook secret governance migration contains forbidden field %q", forbidden)
		}
	}
}

func TestHybridRunnerKeyMigrationBindsAlgorithmToPublicKeySize(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 3 {
		t.Fatalf("expected hybrid runner-key migration, got %d migrations", len(migrations))
	}
	body := migrations[2].body
	for _, fragment := range []string{
		"algorithm IN ('Ed25519', 'ML-DSA-65')",
		"algorithm = 'Ed25519' AND octet_length(public_key) = 32",
		"algorithm = 'ML-DSA-65' AND octet_length(public_key) = 1952",
		"runner_keys_active_algorithm_lookup",
		"WHERE revoked_at IS NULL",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("hybrid runner-key migration is missing %q", fragment)
		}
	}
}

func TestHybridResultAcceptanceMigrationBindsProfilesAndAlgorithms(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 4 {
		t.Fatalf("expected hybrid result-acceptance migration, got %d migrations", len(migrations))
	}
	body := migrations[3].body
	for _, fragment := range []string{
		"runner_keys_identity_algorithm_unique",
		"ADD COLUMN signature_profile text",
		"GENERATED ALWAYS AS ('ML-DSA-65'::text) STORED",
		"GENERATED ALWAYS AS ('Ed25519'::text) STORED",
		"signature_profile = 'Ed25519-v1'",
		"signature_profile = 'ML-DSA-65+Ed25519-v1'",
		"ALTER COLUMN key_id DROP NOT NULL",
		"FOREIGN KEY (organization_id, runner_id, ml_dsa_key_id, ml_dsa_algorithm)",
		"FOREIGN KEY (organization_id, runner_id, ed25519_key_id, ed25519_algorithm)",
		"scan_leases_signature_profile_lookup",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("hybrid result-acceptance migration is missing %q", fragment)
		}
	}
}

func TestPolicyProfileMigrationIsImmutableAndTenantScoped(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 5 {
		t.Fatalf("expected policy-profile migration, got %d migrations", len(migrations))
	}
	body := migrations[4].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS policy_profiles",
		"PRIMARY KEY (organization_id, id, version)",
		"state = 'REGISTERED'",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT ON policy_profiles TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON policy_profiles FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("policy-profile migration is missing %q", fragment)
		}
	}
}

func TestTenantPolicyPublisherMigrationPreventsAuthorityImpersonation(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 6 {
		t.Fatalf("expected tenant policy publisher migration, got %d migrations", len(migrations))
	}
	body := migrations[5].body
	for _, fragment := range []string{
		"policy_profiles_tenant_issuer",
		"issuer_type = 'organization' AND issuer_id = organization_id",
		"VALIDATE CONSTRAINT policy_profiles_tenant_issuer",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("tenant policy publisher migration is missing %q", fragment)
		}
	}
}

func TestPolicyProfileDigestAgilityMigrationUsesClosedAllowlist(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 7 {
		t.Fatalf("expected policy-profile digest-agility migration, got %d migrations", len(migrations))
	}
	body := migrations[6].body
	for _, fragment := range []string{
		"DROP CONSTRAINT IF EXISTS policy_profiles_digest_check",
		"^sha256:[0-9a-f]{64}$",
		"^sha384:[0-9a-f]{96}$",
		"^sha3-384:[0-9a-f]{96}$",
		"^sha3-512:[0-9a-f]{128}$",
		"VALIDATE CONSTRAINT policy_profiles_digest_check",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("policy-profile digest-agility migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"md5", "sha1:"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("policy-profile digest-agility migration permits forbidden algorithm %q", forbidden)
		}
	}
}

func TestAssetGraphMigrationIsImmutableTenantScopedAndReferential(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 8 {
		t.Fatalf("expected asset-graph migration, got %d migrations", len(migrations))
	}
	body := migrations[7].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS asset_attribute_sets",
		"CREATE TABLE IF NOT EXISTS asset_relationships",
		"PRIMARY KEY (organization_id, asset_id, version)",
		"PRIMARY KEY (organization_id, id, version)",
		"FOREIGN KEY (organization_id, source_asset_id) REFERENCES assets",
		"FOREIGN KEY (organization_id, target_asset_id) REFERENCES assets",
		"CHECK (source_asset_id <> target_asset_id)",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT ON asset_attribute_sets, asset_relationships TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON asset_attribute_sets, asset_relationships FROM pqcscan_app",
		"^sha3-384:[0-9a-f]{96}$",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("asset-graph migration is missing %q", fragment)
		}
	}
}

func TestLocalEvaluationIdentityMigrationIsBoundedAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "029_local_evaluation_identity.sql" {
			body = candidate.body
		}
	}
	if body == "" {
		t.Fatal("local evaluation identity migration is missing")
	}
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS web_local_accounts",
		"CREATE TABLE IF NOT EXISTS web_local_principals",
		"CREATE TABLE IF NOT EXISTS web_local_login_sources",
		"argon2id-rfc9106-evaluation-v1",
		"PENDING_ACTIVATION",
		"UNIQUE (account_id)",
		"UNIQUE (organization_id,username)",
		"multiple organization administrators are supported",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT, UPDATE ON web_local_accounts, web_local_login_sources TO pqcscan_app",
		"GRANT SELECT, INSERT ON web_local_principals TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON web_local_principals FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("local identity migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"plaintext_password", "password_body", "activation_bearer", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("local identity migration contains forbidden field %q", forbidden)
		}
	}
}

func TestProductionLocalIdentityMigrationIsSeparatedForcedRLSAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "033_production_local_identity_foundation.sql" {
			body = candidate.body
		}
	}
	if body == "" {
		t.Fatal("production local identity migration is missing")
	}
	for _, fragment := range []string{"web_production_local_accounts", "web_production_local_principals",
		"web_production_local_login_sources", "argon2id-rfc9106-production-v1", "nist-sp800-63b-4-single-factor-v1",
		"normalized-exact-blocklist-v1", "verifier_memory_kib = 65536", "STAGED", "ACTIVE", "FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)", "GRANT SELECT, INSERT ON web_production_local_principals TO pqcscan_app",
		"password bodies and evaluation verifier material are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("production local identity migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"plaintext_password", "password_body text", "activation_bearer", "recovery_bearer", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("production local identity migration contains forbidden field %q", forbidden)
		}
	}
	var hardening string
	for _, candidate := range migrations {
		if candidate.version == "034_production_local_identity_least_privilege.sql" {
			hardening = candidate.body
		}
	}
	for _, fragment := range []string{"DROP CONSTRAINT IF EXISTS web_production_local_accounts_account_id_key", "REVOKE UPDATE",
		"GRANT UPDATE (login_failures,login_window_started_at,blocked_until,updated_at)", "cross-tenant existence oracles"} {
		if !strings.Contains(hardening, fragment) {
			t.Errorf("production local hardening migration is missing %q", fragment)
		}
	}
}

func TestAdministratorGroupAuthorityMigrationIsForcedRLSVersionedAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "044_administrator_group_authority.sql" {
			body = candidate.body
		}
	}
	if body == "" {
		t.Fatal("administrator group authority migration is missing")
	}
	for _, fragment := range []string{
		"web_administrator_groups", "web_administrator_group_memberships", "web_administrator_group_receipts",
		"organization-administrators", "LOCAL_MEMBERSHIP", "EXTERNAL_PROVIDER_GROUP", "organization-admin",
		"membership_version", "FORCE ROW LEVEL SECURITY", "current_setting('app.organization_id', true)",
		"pqcscan_require_local_administrator_group", "web_production_local_principals_membership_identity_key",
		"GRANT UPDATE (version,membership_version,updated_at)", "REVOKE UPDATE, DELETE, TRUNCATE",
		"names and target/provider claims cannot grant authority", "Append-only secret-free idempotency outcomes",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("administrator group authority migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"password_body", "plaintext_password", "activation_bearer", "private_key", "token_body"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("administrator group authority migration contains forbidden field %q", forbidden)
		}
	}
	var cleanup string
	for _, candidate := range migrations {
		if candidate.version == "045_administrator_group_admin_cleanup.sql" {
			cleanup = candidate.body
		}
	}
	for _, fragment := range []string{"current_user = 'pqcscan_app'", "separately governed database administrator", "RETURN OLD"} {
		if !strings.Contains(cleanup, fragment) {
			t.Errorf("administrator group cleanup migration is missing %q", fragment)
		}
	}
	if strings.Contains(strings.ToUpper(cleanup), "SECURITY DEFINER") {
		t.Error("administrator group cleanup function must not gain security-definer authority")
	}
	var canonicalization string
	for _, candidate := range migrations {
		if candidate.version == "046_administrator_group_text_canonicalization.sql" {
			canonicalization = candidate.body
		}
	}
	for _, fragment := range []string{"display_name = btrim(display_name)", "external_group_id = btrim(external_group_id)",
		"[[:cntrl:]]", "mutable display text, controls and surrounding whitespace are forbidden"} {
		if !strings.Contains(canonicalization, fragment) {
			t.Errorf("administrator group canonicalization migration is missing %q", fragment)
		}
	}
}

func TestStagedIdentityProofMigrationIsImmutableForcedRLSAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "047_staged_identity_proof_receipts.sql" {
			body = candidate.body
		}
	}
	if body == "" {
		t.Fatal("staged identity proof migration is missing")
	}
	for _, fragment := range []string{"web_identity_proof_sets", "web_identity_proof_receipts", "web_identity_proof_revocations",
		"PROVIDER_CONFIGURATION", "AUTHENTICATION", "ADMINISTRATOR_GROUP", "ASSURANCE", "RECOVERY_READINESS",
		"local_managed_v1", "LOCAL_PEER_ADMINISTRATOR_V1", "sha3-384", "interval '10 minutes'",
		"FORCE ROW LEVEL SECURITY", "current_setting('app.organization_id', true)", "GRANT SELECT, INSERT",
		"REVOKE UPDATE, DELETE, TRUNCATE", "credential, token, assertion, cookie, recovery capability and private material bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("staged identity proof migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"password_body", "plaintext_password", "access_token", "id_token", "saml_assertion", "recovery_bearer", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("staged identity proof migration contains forbidden field %q", forbidden)
		}
	}
	var authority string
	for _, candidate := range migrations {
		if candidate.version == "048_identity_proof_database_authority.sql" {
			authority = candidate.body
		}
	}
	for _, fragment := range []string{"pqcscan_validate_identity_proof_set_authority", "identity proof recovery readiness is insufficient",
		"pqcscan_require_complete_identity_proof_set", "DEFERRABLE INITIALLY DEFERRED", "receipt_count <> 5", "kind_count <> 5",
		"exact staged local group, account, versions and peer recovery readiness", "password_body", "access_token", "saml_assertion"} {
		if !strings.Contains(authority, fragment) {
			t.Errorf("identity proof database authority migration is missing %q", fragment)
		}
	}
	if strings.Contains(strings.ToUpper(authority), "SECURITY DEFINER") {
		t.Error("identity proof database authority must not use security-definer functions")
	}
	var peer string
	for _, candidate := range migrations {
		if candidate.version == "049_identity_proof_peer_control.sql" {
			peer = candidate.body
		}
	}
	for _, fragment := range []string{"recovery_account_id", "recovery_application_subject", "recovery_credential_version",
		"recovery_lifecycle_version", "recovery_revocation_version", "distinct_recovery_identity_check",
		"web_identity_proof_sets_recovery_principal_fkey", "NOT EXISTS", "recovery_username",
		"real credential control was proven for managed-local recovery readiness"} {
		if !strings.Contains(peer, fragment) {
			t.Errorf("identity proof peer-control migration is missing %q", fragment)
		}
	}
	var configuration string
	for _, candidate := range migrations {
		if candidate.version == "050_staged_identity_configuration_authority.sql" {
			configuration = candidate.body
		}
	}
	for _, fragment := range []string{"web_staged_identity_configurations", "IDENTITY_STAGED",
		"web_identity_proof_sets_staged_configuration_fkey", "pqcscan_require_staged_identity_configuration",
		"identity proof configuration is unstaged or substituted", "FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT",
		"REVOKE UPDATE, DELETE, TRUNCATE", "endpoints, credentials, tokens, assertions and secret references are outside"} {
		if !strings.Contains(configuration, fragment) {
			t.Errorf("staged identity configuration migration is missing %q", fragment)
		}
	}
	var versioned string
	for _, candidate := range migrations {
		if candidate.version == "051_versioned_staged_identity_configurations.sql" {
			versioned = candidate.body
		}
	}
	for _, fragment := range []string{"PRIMARY KEY (organization_id,provider_config_version)",
		"SELECT max(latest.provider_config_version)", "unstaged, superseded or substituted",
		"Append-only monotonic staged human-identity configurations", "only the latest version may produce a new proof set"} {
		if !strings.Contains(versioned, fragment) {
			t.Errorf("versioned staged configuration migration is missing %q", fragment)
		}
	}
	var monotonic string
	for _, candidate := range migrations {
		if candidate.version == "052_staged_configuration_monotonicity.sql" {
			monotonic = candidate.body
		}
	}
	for _, fragment := range []string{"pqcscan_require_next_staged_identity_configuration",
		"provider_config_version <> latest_version + 1", "rollback, duplicate and gapped staged configuration versions",
		"bypasses application orchestration"} {
		if !strings.Contains(monotonic, fragment) {
			t.Errorf("staged configuration monotonicity migration is missing %q", fragment)
		}
	}
	var requestSchemas string
	for _, candidate := range migrations {
		if candidate.version == "053_identity_proof_request_schemas.sql" {
			requestSchemas = candidate.body
		}
	}
	for _, fragment := range []string{"jsonb_object_length(NEW.request_json) <> 11", "jsonb_object_length(NEW.request_json) <> 24",
		"jsonb_object_length(NEW.request_json) <> 6", "pqcscan_validate_staged_identity_configuration_request",
		"pqcscan_validate_identity_proof_request_schema", "pqcscan_validate_identity_proof_revocation_request",
		"Exact-key typed envelope prevents arbitrary or nested request content"} {
		if !strings.Contains(requestSchemas, fragment) {
			t.Errorf("identity proof request schema migration is missing %q", fragment)
		}
	}
	var portable string
	for _, candidate := range migrations {
		if candidate.version == "054_portable_exact_json_object_keys.sql" {
			portable = candidate.body
		}
	}
	for _, fragment := range []string{"pqcscan_jsonb_has_exact_keys", "jsonb_object_keys(value)", "unnest(expected)",
		"NOT pqcscan_jsonb_has_exact_keys", "rejects missing, extra and nested top-level authority fields"} {
		if !strings.Contains(portable, fragment) {
			t.Errorf("portable identity proof request schema migration is missing %q", fragment)
		}
	}
}

func TestAtomicProductionIdentityActivationMigrationIsOneUseForcedRLSAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "055_atomic_production_identity_activation.sql" {
			body = candidate.body
		}
	}
	if body == "" {
		t.Fatal("atomic production identity activation migration is missing")
	}
	for _, fragment := range []string{"web_production_bootstrap_authorities", "web_production_identity_activations",
		"opaque-random-sha3-384-v1", "local-activation", "ACTIVE", "CONSUMED", "interval '30 minutes'",
		"PRODUCTION_ACTIVE", "activated_at", "UNIQUE (organization_id)", "FORCE ROW LEVEL SECURITY",
		"GRANT UPDATE (state,version,consumed_at)", "GRANT UPDATE (state,activated_at)",
		"One lifetime installer bootstrap digest per organization", "bearer bodies, cookies, passwords and tokens are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("atomic identity activation migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"bootstrap_bearer", "password_body", "access_token", "id_token", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("atomic identity activation migration contains forbidden field %q", forbidden)
		}
	}
	var atomicity string
	for _, candidate := range migrations {
		if candidate.version == "056_activation_receipt_atomicity.sql" {
			atomicity = candidate.body
		}
	}
	for _, fragment := range []string{"pqcscan_validate_identity_activation_receipt", "pqcscan_jsonb_has_exact_keys",
		"production identity activation outcome is incomplete or substituted", "pqcscan_require_identity_activation_receipt",
		"DEFERRABLE INITIALLY DEFERRED", "active configuration or consumed bootstrap without one immutable activation receipt",
		"NEW.activated_at < p.expires_at", "b.state='CONSUMED'"} {
		if !strings.Contains(atomicity, fragment) {
			t.Errorf("activation receipt atomicity migration is missing %q", fragment)
		}
	}
	if strings.Contains(strings.ToUpper(atomicity), "SECURITY DEFINER") {
		t.Error("activation receipt atomicity functions must not be security-definer")
	}
}

func TestManagedLocalOrdinaryUserInvitationMigrationIsOneUseForcedRLSAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 57 {
		t.Fatalf("expected ordinary-user invitation migration, got %d", len(migrations))
	}
	body := migrations[56].body
	for _, fragment := range []string{
		"CREATE TABLE web_production_local_user_invitations",
		"CREATE TABLE web_production_local_user_activation_receipts",
		"CREATE TABLE web_production_local_user_invitation_receipts",
		"local-user-activation",
		"state IN ('ACTIVE','CONSUMED','EXPIRED','REVOKED')",
		"roles_json <@",
		"FORCE ROW LEVEL SECURITY",
		"GRANT UPDATE (state,version,closed_at)",
		"ordinary user activation receipts are immutable",
		"DEFERRABLE INITIALLY DEFERRED",
		"ordinary user activation receipt is required",
		"capability and password bodies, email and security questions are forbidden",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("ordinary-user invitation migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"password_body", "plaintext_password", "access_token", "id_token", "private_key", "security definer"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("ordinary-user invitation migration contains forbidden material %q", forbidden)
		}
	}
}

func TestProductionLocalLifecycleMigrationIsImmutableForcedRLSAndBounded(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "035_production_local_lifecycle.sql" {
			body = candidate.body
		}
	}
	for _, fragment := range []string{"web_production_local_lifecycle_receipts", "DISABLE", "REMOVE",
		"FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT", "REVOKE UPDATE, DELETE", "GRANT UPDATE (state,credential_version,lifecycle_version",
		"GRANT UPDATE (revocation_version)", "password, recovery and verifier bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("production local lifecycle migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"password_body", "recovery_bearer", "plaintext_password"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("production local lifecycle migration contains %q", forbidden)
		}
	}
}

func TestProductionLocalPasswordChangeMigrationIsOneUseAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "036_production_local_password_change.sql" {
			body += candidate.body
		}
	}
	for _, fragment := range []string{"web_production_local_credential_receipts", "PASSWORD_CHANGE",
		"opaque-random-sha3-384-v1", "local-form", "UNIQUE (organization_id,intent_digest)",
		"FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT", "REVOKE UPDATE, DELETE",
		"current/new password and verifier bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("production local password-change migration is missing %q", fragment)
		}
	}
}

func TestProductionLocalRecoveryMigrationIsOneUseRevokingAndSecretSafe(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, candidate := range migrations {
		if candidate.version == "037_production_local_recovery.sql" {
			body = candidate.body
		}
	}
	for _, fragment := range []string{"RECOVERY_PENDING", "recovery_failures BETWEEN 0 AND 10",
		"opaque-random-sha3-384-v1", "local-recovery", "recovery_return_state IN ('ACTIVE','DISABLED')",
		"web_production_local_accounts_recovery_digest_key", "web_production_local_recovery_receipts",
		"RECOVERY_BEGIN", "RECOVERY_COMPLETE", "FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT",
		"recovery bearer and password/verifier bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("production local recovery migration is missing %q", fragment)
		}
	}
}

func TestExternalEvidenceMigrationStoresOnlyNormalizedTenantScopedRecords(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 9 {
		t.Fatalf("expected external-evidence migration, got %d migrations", len(migrations))
	}
	body := migrations[8].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS evidence_imports",
		"acquisition_type = 'EXTERNAL_EVIDENCE_IMPORT'",
		"trust = 'CUSTOMER_ATTESTED'",
		"visibility = 'PARTIAL'",
		"readiness_status IN ('RED','YELLOW','GRAY')",
		"normalized_json jsonb NOT NULL",
		"FOREIGN KEY (organization_id, asset_id) REFERENCES assets",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT ON evidence_imports TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON evidence_imports FROM pqcscan_app",
		"^sha3-384:[0-9a-f]{96}$",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("external-evidence migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"payload_json", "raw_payload", "source_payload"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("external-evidence migration persists forbidden source material through %q", forbidden)
		}
	}
}

func TestWorkerLifecycleMigrationIsTenantScopedAndStoresOnlyClassifiedFailures(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 10 {
		t.Fatalf("expected worker-lifecycle migration, got %d migrations", len(migrations))
	}
	body := migrations[9].body
	for _, fragment := range []string{
		"'DEAD_LETTERED'",
		"cancel_requested_at timestamptz",
		"last_heartbeat_at timestamptz",
		"renewal_count integer",
		"CREATE TABLE scan_job_failures",
		"TARGET_ACQUISITION_FAILED",
		"OUTBOX_PERSIST_FAILED",
		"UNIQUE (organization_id, job_id, lease_attempt)",
		"FORCE ROW LEVEL SECURITY",
		"current_setting('app.organization_id', true)",
		"GRANT SELECT, INSERT ON scan_job_failures TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON scan_job_failures FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("worker-lifecycle migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"raw_error", "error_message", "stack_trace", "provider_response"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("worker-lifecycle migration permits raw failure material through %q", forbidden)
		}
	}
}

func TestCancelledFailureReportMigrationPreservesIdempotency(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 11 {
		t.Fatalf("expected cancelled-failure idempotency migration, got %d migrations", len(migrations))
	}
	body := migrations[10].body
	for _, fragment := range []string{
		"DROP CONSTRAINT scan_job_failures_disposition_check",
		"'RETRY_QUEUED', 'FAILED', 'DEAD_LETTERED', 'CANCELLED'",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("cancelled-failure idempotency migration is missing %q", fragment)
		}
	}
}

func TestWebSessionMigrationIsTenantIsolatedAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body, csrfBody string
	for _, migration := range migrations {
		if migration.version == "026_web_sessions.sql" {
			body = migration.body
		}
		if migration.version == "028_web_session_csrf_binding.sql" {
			csrfBody = migration.body
		}
	}
	if body == "" {
		t.Fatal("web-session migration missing")
	}
	if csrfBody == "" {
		t.Fatal("web-session CSRF migration missing")
	}
	for _, fragment := range []string{"CREATE TABLE IF NOT EXISTS web_sessions", "FORCE ROW LEVEL SECURITY", "current_setting('app.organization_id', true)", "SECURITY DEFINER", "SET search_path = pg_catalog", "REVOKE ALL ON FUNCTION", "GRANT SELECT, INSERT, UPDATE ON web_sessions", "bearer cookies and identity-provider token bodies are forbidden"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("web-session migration is missing %q", fragment)
		}
	}
	for _, fragment := range []string{"schema_version IN ('1.0.0','1.1.0')", "csrf_profile", "csrf_purpose = 'csrf'", "web_sessions_csrf_unique", "browser CSRF bearer value is never stored"} {
		if !strings.Contains(csrfBody, fragment) {
			t.Errorf("web-session CSRF migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"access_token", "refresh_token", "id_token", "cookie_value", "authorization_code", "saml_response"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("web-session migration permits secret material through %q", forbidden)
		}
	}
}

func TestWorkerResourceFailureMigrationUsesClosedClassification(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 12 {
		t.Fatalf("expected worker-resource failure migration, got %d migrations", len(migrations))
	}
	body := migrations[11].body
	for _, fragment := range []string{"'RESOURCE_GOVERNANCE'", "'JOB_RUNTIME_EXCEEDED'", "scan_job_failures_resource_pair"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("worker-resource migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"raw_error", "error_message", "stack_trace"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("worker-resource migration permits raw failure material through %q", forbidden)
		}
	}
}

func TestLeaseBoundRepositoryCredentialMigrationStoresOnlyDigest(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 13 {
		t.Fatalf("expected lease-bound credential migration, got %d migrations", len(migrations))
	}
	body := migrations[12].body
	for _, fragment := range []string{"acquisition_grant_digest bytea", "octet_length(acquisition_grant_digest) = 48", "credential_authorization_count", "<= 32"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("lease-bound credential migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"acquisition_grant text", "access_token", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("lease-bound credential migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestCredentialBrokerAuditActorMigrationIsClosed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 14 {
		t.Fatalf("expected credential-broker audit migration, got %d migrations", len(migrations))
	}
	body := migrations[13].body
	if !strings.Contains(body, "'user', 'runner', 'credential_broker', 'system'") || strings.Contains(body, "arbitrary") {
		t.Fatalf("credential-broker audit actor constraint is not closed: %s", body)
	}
}

func TestRepositoryCredentialRevocationLedgerMigrationIsSecretFreeAndTenantIsolated(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 24 {
		t.Fatalf("expected repository credential revocation ledger migration, got %d migrations", len(migrations))
	}
	body := migrations[23].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS repository_credential_revocation_events",
		"'AUTHORIZED','ISSUED','NOT_ISSUED','CLEANUP_CONFIRMED'",
		"credential_fingerprint text",
		"^sha3-384:[0-9a-f]{96}$",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON repository_credential_revocation_events TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER",
		"fingerprints cannot authenticate provider revocation",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("repository credential revocation migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"access_token", "private_key", "provider_response", "raw_error"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("repository credential revocation migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestCollectorCredentialRevocationLedgerMigrationIsSecretFreeAndTenantIsolated(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 25 {
		t.Fatalf("expected collector credential revocation ledger migration, got %d migrations", len(migrations))
	}
	body := migrations[24].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS collector_credential_revocation_events",
		"'AUTHORIZED','ISSUED','NOT_ISSUED','CLEANUP_CONFIRMED'",
		"credential_fingerprint text",
		"^sha3-384:[0-9a-f]{96}$",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON collector_credential_revocation_events TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER",
		"fingerprints cannot authenticate provider revocation",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("collector credential revocation migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"access_token", "private_key", "provider_response", "raw_error", "acquisition_grant"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("collector credential revocation migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestContinuousDiscoveryMigrationIsTenantIsolatedAndImmutable(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 15 {
		t.Fatalf("expected continuous-discovery migration, got %d migrations", len(migrations))
	}
	body := migrations[14].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS asset_observations",
		"CREATE TABLE IF NOT EXISTS discovery_scan_intents",
		"FORCE ROW LEVEL SECURITY",
		"UNIQUE (organization_id, observation_digest)",
		"reason IN ('NEW','CHANGED')",
		"state = 'PENDING'",
		"GRANT SELECT, INSERT ON asset_observations, discovery_scan_intents TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON asset_observations, discovery_scan_intents FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("continuous-discovery migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "clone_url", "provider_payload", "raw_body"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("continuous-discovery migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestGovernedDispatchMigrationIsAppendOnlyTenantIsolatedAndClosed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 16 {
		t.Fatalf("expected governed-dispatch migration, got %d migrations", len(migrations))
	}
	body := migrations[15].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS discovery_dispatch_configs",
		"CREATE TABLE IF NOT EXISTS discovery_scan_dispatches",
		"state IN ('JOB_CREATED','REJECTED')",
		"DUPLICATE_SCAN_JOB",
		"discovery_scan_dispatches_job_identity",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON discovery_dispatch_configs, discovery_scan_dispatches TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_dispatch_configs, discovery_scan_dispatches FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("governed-dispatch migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "clone_url", "provider_payload", "raw_body", "credential"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("governed-dispatch migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestDispatchRecoveryMigrationIsAppendOnlyTenantIsolatedAndClosed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 17 {
		t.Fatalf("expected dispatch-recovery migration, got %d migrations", len(migrations))
	}
	body := migrations[16].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS discovery_dispatch_attempts",
		"DISPATCH_INTERNAL_ERROR",
		"RETRY_SCHEDULED",
		"DEAD_LETTERED",
		"DISPATCH_RETRY_EXHAUSTED",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON discovery_dispatch_attempts TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_dispatch_attempts FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("dispatch-recovery migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "clone_url", "provider_payload", "raw_body", "error_message"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("dispatch-recovery migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestScheduledDiscoveryLifecycleMigrationIsAppendOnlyTenantIsolatedAndClosed(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 18 {
		t.Fatalf("expected scheduled-lifecycle migration, got %d migrations", len(migrations))
	}
	body := migrations[17].body
	for _, fragment := range []string{
		"CREATE TABLE IF NOT EXISTS discovery_lifecycle_configs",
		"CREATE TABLE IF NOT EXISTS discovery_lifecycle_events",
		"state IN ('AWAITING','CURRENT','STALE','MISSING','RETIRED')",
		"EXPECTED_EVIDENCE_MISSING",
		"ADMINISTRATOR_RETIRED",
		"ASSET_RETIRED",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON discovery_lifecycle_configs, discovery_lifecycle_events TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_lifecycle_configs, discovery_lifecycle_events FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("scheduled-lifecycle migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "clone_url", "provider_payload", "raw_body", "error_message", "source_code"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("scheduled-lifecycle migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestApprovedRepositoryCollectorMigrationPreservesProvenanceAndImmutability(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 19 {
		t.Fatalf("expected approved-collector migration, got %d migrations", len(migrations))
	}
	body := migrations[18].body
	for _, fragment := range []string{
		"asset_observations_source_kind_check",
		"discovery_lifecycle_configs_source_kind_check",
		"'repository-webhook','repository-collector'",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("approved-collector migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "provider_payload", "raw_body", "source_code"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("approved-collector migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestAuthenticatedCollectorRunMigrationPreservesAuthorityAndClosedCoverage(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 20 {
		t.Fatalf("expected authenticated-collector migration, got %d migrations", len(migrations))
	}
	body := migrations[19].body
	for _, fragment := range []string{
		"discovery_collector_run_authorities",
		"discovery_collector_run_outcomes",
		"repository_collector",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON discovery_collector_run_authorities, discovery_collector_run_outcomes TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_collector_run_authorities, discovery_collector_run_outcomes FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("authenticated-collector migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "provider_payload", "raw_body", "source_code", "clone_url"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("authenticated-collector migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestCollectorTelemetryRecoveryMigrationIsImmutableAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 21 {
		t.Fatalf("expected collector recovery migration, got %d migrations", len(migrations))
	}
	body := migrations[20].body
	for _, fragment := range []string{
		"discovery_collector_run_recoveries",
		"OPERATOR_RETRY",
		"TRANSIENT_FAILURE",
		"LOST_RESPONSE",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT ON discovery_collector_run_recoveries TO pqcscan_app",
		"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_collector_run_recoveries FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("collector recovery migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "access_token", "provider_payload", "raw_body", "source_code", "clone_url", "raw_error", "signature"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("collector recovery migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestDistributedIngressRateMigrationIsTenantIsolatedAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 22 {
		t.Fatalf("expected distributed ingress rate migration, got %d", len(migrations))
	}
	body := migrations[21].body
	for _, fragment := range []string{
		"discovery_ingress_rate_windows",
		"PRIMARY KEY (organization_id, integration_id)",
		"request_count integer",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT, UPDATE ON discovery_ingress_rate_windows TO pqcscan_app",
		"REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON discovery_ingress_rate_windows FROM pqcscan_app",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("distributed ingress rate migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"private_key", "secret", "signature", "provider_payload", "raw_body", "repository_id", "asset_id"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("distributed ingress rate migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestIdentityProviderManagementMigrationIsTenantIsolatedImmutableAndSecretFree(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "059_identity_provider_management.sql" {
			body = migration.body
			break
		}
	}
	if body == "" {
		t.Fatal("identity-provider management migration is missing")
	}
	for _, fragment := range []string{
		"web_identity_provider_candidates", "web_identity_provider_tests",
		"web_identity_provider_policy_evidence", "web_identity_provider_receipts",
		"FORCE ROW LEVEL SECURITY", "pqcscan_reject_identity_provider_immutable_mutation",
		"GRANT UPDATE (state,version,latest_test_id,updated_at,activated_at,disabled_at,revoked_at)",
		"REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER",
		"configuration_digest", "public_trust_reference", "credential_reference",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"client_secret", "password_body", "private_key", "access_token", "refresh_token", "id_token", "saml_assertion", "raw_assertion", "cookie_body"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("identity-provider migration persists forbidden material through %q", forbidden)
		}
	}
}

func TestIdentityProviderURLConstraintRepairIsBoundedAndPostgresCompatible(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "060_identity_provider_url_constraints.sql" {
			body = migration.body
			break
		}
	}
	for _, fragment := range []string{
		"DROP CONSTRAINT web_identity_provider_candidates_authority_url_check",
		"char_length(authority_url) BETWEEN 9 AND 2048",
		"char_length(callback_url) BETWEEN 9 AND 2048",
		"char_length(metadata_url) BETWEEN 9 AND 2048",
		"char_length(issuer) BETWEEN 9 AND 2048",
		"application URL parsing remains authoritative",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider URL repair migration is missing %q", fragment)
		}
	}
}

func TestIdentityProviderAdminCleanupKeepsApplicationHistoryImmutable(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "061_identity_provider_admin_cleanup.sql" {
			body = migration.body
			break
		}
	}
	for _, fragment := range []string{
		"current_user='pqcscan_app'", "identity provider record is immutable",
		"RETURN OLD", "REVOKE ALL", "separately governed database administrator",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider cleanup migration is missing %q", fragment)
		}
	}
}

func TestIdentityProviderTransitionGuardDeniesDirectActivationAndNonStringArrays(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "062_identity_provider_transition_guards.sql" {
			body = migration.body
			break
		}
	}
	for _, fragment := range []string{
		"jsonb_typeof(value)<>'string'", "pqcscan_require_identity_provider_test_transition",
		"NEW.state<>'TESTED'", "t.test_id=NEW.latest_test_id", "t.provider_version=OLD.version",
		"REVOKE UPDATE ON web_identity_provider_candidates FROM pqcscan_app",
		"GRANT UPDATE (state,version,latest_test_id,updated_at)",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider transition guard is missing %q", fragment)
		}
	}
}

func TestIdentityProviderDeferredReceiptsClosePartialDirectWrites(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "063_identity_provider_atomic_receipts.sql" {
			body = migration.body
			break
		}
	}
	for _, fragment := range []string{
		"DEFERRABLE INITIALLY DEFERRED", "pqcscan_require_identity_provider_candidate_receipt",
		"pqcscan_require_identity_provider_test_receipt", "pqcscan_require_identity_provider_policy_receipt",
		"identity_provider.candidate_created", "identity_provider.test_recorded",
		"identity_provider.policy_evidence_recorded", "REVOKE ALL",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider receipt guard is missing %q", fragment)
		}
	}
}

func TestIdentityProviderAtomicCutoverMigrationIsTenantBoundAndAudited(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "064_identity_provider_atomic_cutover.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"web_identity_provider_bindings", "web_identity_provider_transitions",
		"FORCE ROW LEVEL SECURITY", "DEFERRABLE INITIALLY DEFERRED", "ENABLE", "ROLLBACK",
		"pqcscan_require_identity_provider_binding_transition", "identity provider transition is immutable"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("identity-provider cutover migration is missing %q", fragment)
		}
	}
}

func TestExternalProviderTransitionMigrationRetainsExactRestorableVersion(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "065_external_provider_transition.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"previous_source", "EXTERNAL_CANDIDATE", "OLD.state IN ('TESTED','DISABLED')",
		"replaced_candidate", "restored_candidate", "identity provider restore receipt is required", "never an outage fallback selector"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("external-provider transition migration is missing %q", fragment)
		}
	}
}

func TestProviderOperationsMigrationKeepsRateTenantBoundAndRetentionPrivileged(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "080_provider_operations_retention_and_rate.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"web_provider_ingress_rate_windows", "actor_subject", "POLICY_MUTATION",
		"FORCE ROW LEVEL SECURITY", "GRANT SELECT,INSERT,UPDATE", "web_provider_history_retention_receipts",
		"operational_retention_days BETWEEN 1 AND 90", "proposal_retention_days BETWEEN 30 AND 3650",
		"provider retention receipts are immutable", "REVOKE ALL ON web_provider_history_retention_receipts FROM PUBLIC,pqcscan_app",
		"audit history and current provider policies are retained"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("provider operations migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"cookie_value", "password_body", "access_token", "client_secret", "private_key"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Errorf("provider operations migration persists forbidden field %q", forbidden)
		}
	}
}

func TestProviderRetentionCommentClarificationIsAdditive(t *testing.T) {
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, migration := range migrations {
		if migration.version == "081_provider_retention_comment_clarification.sql" {
			body = migration.body
		}
	}
	for _, fragment := range []string{"COMMENT ON TABLE web_provider_change_policy_proposals",
		"Immutable to application users", "bounded database-operator retention while audit remains",
		"COMMENT ON TABLE web_provider_change_policy_proposal_withdrawals", "old rows may cascade only"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("provider retention comment migration is missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"CREATE TABLE", "ALTER TABLE", "DROP TABLE", "GRANT ", "REVOKE "} {
		if strings.Contains(body, forbidden) {
			t.Errorf("comment-only retention migration contains %q", forbidden)
		}
	}
}
