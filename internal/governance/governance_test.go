package governance_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
)

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve governance test path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", ".."))
}

func readFile(t *testing.T, root, name string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(contents)
}

func requireText(t *testing.T, name, contents string, required ...string) {
	t.Helper()
	for _, value := range required {
		if !strings.Contains(contents, value) {
			t.Errorf("%s must contain %q", name, value)
		}
	}
}

func forbidText(t *testing.T, name, contents string, forbidden ...string) {
	t.Helper()
	for _, value := range forbidden {
		if strings.Contains(contents, value) {
			t.Errorf("%s must not contain stale text %q", name, value)
		}
	}
}

func TestGovernanceSourceOfTruth(t *testing.T) {
	root := repositoryRoot(t)
	requiredFiles := []string{
		"BACKLOG.md",
		"docs/PROJECT_CHARTER.md",
		"docs/PRODUCTION_QUALIFICATION_PLAN.md",
		"docs/PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md",
		"docs/AWS_KMS_GITHUB_APP_QUALIFICATION.md",
		"deploy/aws-kms-github-app/cloudformation.yaml",
		"deploy/aws-kms-github-app/aws-kms-github-app.guard",
		"docs/schema/webhook-secret-governance.schema.json",
		"deploy/vault-webhook/github-discovery.example.json",
		"docs/qualification/VAULT_WEBHOOK_LIVE_QUALIFICATION.md",
		"docs/qualification/GITHUB_LIVE_QUALIFICATION.md",
		"docs/qualification/KUBERNETES_OPENSHIFT_QUALIFICATION.md",
		"docs/qualification/POSTGRES_HA_QUALIFICATION.md",
		"docs/qualification/OIDC_SAML_QUALIFICATION.md",
		"docs/qualification/AIR_GAPPED_QUALIFICATION.md",
		"docs/qualification/WORKLOAD_PKI_QUALIFICATION.md",
		"docs/STATUS.md",
		"docs/TRACEABILITY.md",
		"docs/CURRENT_ARCHITECTURE_V3.html",
		"docs/CURRENT_ARCHITECTURE_V4.html",
		"docs/CURRENT_ARCHITECTURE_V5.html",
		"docs/CURRENT_ARCHITECTURE_V6.html",
		"docs/CURRENT_ARCHITECTURE_V7.html",
		"docs/CURRENT_ARCHITECTURE_V8.html",
		"docs/CURRENT_ARCHITECTURE_V9.html",
		"docs/CURRENT_ARCHITECTURE_V10.html",
		"docs/CURRENT_ARCHITECTURE_V11.html",
		"docs/CURRENT_ARCHITECTURE_V12.html",
		"docs/CURRENT_ARCHITECTURE_V13.html",
		"docs/CURRENT_ARCHITECTURE_V14.html",
		"docs/CURRENT_ARCHITECTURE_V15.html",
		"docs/CURRENT_ARCHITECTURE_V16.html",
		"docs/CURRENT_ARCHITECTURE_V17.html",
		"docs/CURRENT_ARCHITECTURE_V18.html",
		"docs/CURRENT_ARCHITECTURE_V19.html",
		"docs/CURRENT_ARCHITECTURE_V20.html",
		"docs/CURRENT_ARCHITECTURE_V21.html",
		"docs/CURRENT_ARCHITECTURE_V23.html",
		"docs/CURRENT_ARCHITECTURE_V24.html",
		"docs/CURRENT_ARCHITECTURE_V25.html",
		"docs/CURRENT_ARCHITECTURE_V29.html",
		"docs/CURRENT_ARCHITECTURE_V39.html",
		"docs/CURRENT_ARCHITECTURE_V40.html",
		"docs/CURRENT_ARCHITECTURE_V41.html",
		"docs/CURRENT_ARCHITECTURE_V42.html",
		"docs/CURRENT_ARCHITECTURE_V43.html",
		"docs/CURRENT_ARCHITECTURE_V44.html",
		"docs/CURRENT_ARCHITECTURE_V45.html",
		"docs/CURRENT_ARCHITECTURE_V46.html",
		"docs/CURRENT_ARCHITECTURE_V47.html",
		"docs/CURRENT_ARCHITECTURE_V48.html",
		"docs/CURRENT_ARCHITECTURE_V49.html",
		"docs/CURRENT_ARCHITECTURE_V50.html",
		"docs/CURRENT_ARCHITECTURE_V51.html",
		"docs/CURRENT_ARCHITECTURE_V52.html",
		"docs/CURRENT_ARCHITECTURE_V53.html",
		"docs/CURRENT_ARCHITECTURE_V54.html",
		"docs/CURRENT_ARCHITECTURE_V55.html",
		"docs/CURRENT_ARCHITECTURE_V56.html",
		"docs/CURRENT_ARCHITECTURE_V57.html",
		"docs/CURRENT_ARCHITECTURE_V58.html",
		"docs/CURRENT_ARCHITECTURE_V59.html",
		"docs/CURRENT_ARCHITECTURE_V60.html",
		"docs/CURRENT_ARCHITECTURE_V61.html",
		"docs/CURRENT_ARCHITECTURE_V62.html",
		"docs/CURRENT_ARCHITECTURE_V63.html",
		"docs/CURRENT_ARCHITECTURE_V64.html",
		"docs/CURRENT_ARCHITECTURE_V65.html",
		"docs/CURRENT_ARCHITECTURE_V66.html",
		"docs/CURRENT_ARCHITECTURE_V67.html",
		"docs/CURRENT_ARCHITECTURE_V68.html",
		"docs/CURRENT_ARCHITECTURE_V69.html",
		"docs/CURRENT_ARCHITECTURE_V70.html",
		"docs/CURRENT_ARCHITECTURE_V71.html",
		"docs/CURRENT_ARCHITECTURE_V72.html",
		"docs/CURRENT_ARCHITECTURE_V73.html",
		"docs/CURRENT_ARCHITECTURE_V74.html",
		"docs/CURRENT_ARCHITECTURE_V75.html",
		"docs/CURRENT_ARCHITECTURE_V76.html",
		"docs/CURRENT_ARCHITECTURE_V77.html",
		"docs/CURRENT_ARCHITECTURE_V78.html",
		"docs/CURRENT_ARCHITECTURE_V79.html",
		"docs/CURRENT_ARCHITECTURE_V80.html",
		"docs/CURRENT_ARCHITECTURE_V81.html",
		"docs/CURRENT_ARCHITECTURE_V82.html",
		"docs/CURRENT_ARCHITECTURE_V83.html",
		"docs/CURRENT_ARCHITECTURE_V84.html",
		"docs/CURRENT_ARCHITECTURE_V85.html",
		"docs/CURRENT_ARCHITECTURE_V86.html",
		"docs/CURRENT_ARCHITECTURE_V87.html",
		"docs/CURRENT_ARCHITECTURE_V88.html",
		"docs/CURRENT_ARCHITECTURE_V89.html",
		"docs/CURRENT_ARCHITECTURE_V90.html",
		"docs/CURRENT_ARCHITECTURE_V91.html",
		"docs/CURRENT_ARCHITECTURE_V92.html",
		"docs/CURRENT_ARCHITECTURE_V93.html",
		"docs/CURRENT_ARCHITECTURE_V94.html",
		"docs/CURRENT_ARCHITECTURE_V95.html",
		"docs/CURRENT_ARCHITECTURE_V109.html",
		"docs/CURRENT_ARCHITECTURE_V110.html",
		"docs/CURRENT_ARCHITECTURE_V111.html",
		"docs/CURRENT_ARCHITECTURE_V112.html",
		"docs/CURRENT_ARCHITECTURE_V113.html",
		"docs/CURRENT_ARCHITECTURE_V114.html",
		"docs/CURRENT_ARCHITECTURE_V115.html",
		"docs/CURRENT_ARCHITECTURE_V116.html",
		"docs/CURRENT_ARCHITECTURE_V117.html",
		"docs/CURRENT_ARCHITECTURE_V118.html",
		"docs/CURRENT_ARCHITECTURE_V119.html",
		"docs/CURRENT_ARCHITECTURE_V120.html",
		"docs/CURRENT_ARCHITECTURE_V121.html",
		"docs/CURRENT_ARCHITECTURE_V122.html",
		"docs/CURRENT_ARCHITECTURE_V123.html",
		"docs/CURRENT_ARCHITECTURE_V124.html",
		"docs/CURRENT_ARCHITECTURE_V125.html",
		"docs/CURRENT_ARCHITECTURE_V126.html",
		"docs/CURRENT_ARCHITECTURE_V127.html",
		"docs/CURRENT_ARCHITECTURE_V128.html",
		"docs/CURRENT_ARCHITECTURE_V129.html",
		"docs/CURRENT_ARCHITECTURE_V130.html",
		"docs/CURRENT_ARCHITECTURE_V131.html",
		"docs/CURRENT_ARCHITECTURE_V132.html",
		"docs/CURRENT_ARCHITECTURE_V133.html",
		"docs/CURRENT_ARCHITECTURE_V134.html",
		"docs/CURRENT_ARCHITECTURE_V135.html",
		"docs/CURRENT_ARCHITECTURE_V136.html",
		"docs/openapi/provider-admin.openapi.json",
		"docs/PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md",
		"docs/ADMINISTRATION_ARCHITECTURE.md",
		"docs/ADMIN_UX_TASK_CATALOG.md",
		"docs/ADMIN_ACTIVITY_LOGGING.md",
		"docs/LOCAL_IDENTITY_OPERATIONS.md",
		"docs/qualification/LDAP_ACTIVE_DIRECTORY.md",
		"docs/PQCSCAN_FRONTEND_ARCHITECTURE.html",
		"docs/LOCAL_WEB_DASHBOARD.md",
		"docs/openapi/dashboard-bff.openapi.json",
		"docs/adr/0106-locked-frontend-workspace-and-contract-generation.md",
		"docs/adr/0107-authenticated-dashboard-read-bridge.md",
		"docs/adr/0108-bounded-enterprise-context-and-algorithm-inventory.md",
		"docs/adr/0109-typed-cryptographic-parameters-and-real-scan-dashboard-qualification.md",
		"docs/adr/0110-pinned-browser-accessibility-and-visual-harness.md",
		"docs/adr/0111-matched-evaluation-web-listener-and-local-composition.md",
		"docs/adr/0112-separately-authorized-history-comparison-and-relationships.md",
		"docs/adr/0113-governed-administration-and-identity-profiles.md",
		"docs/adr/0114-local-evaluation-identity-bootstrap-foundation.md",
		"docs/adr/0115-explicit-local-browser-identity-composition.md",
		"docs/adr/0116-local-administrator-lifecycle-core.md",
		"docs/adr/0117-sponsored-agent-administration.md",
		"docs/adr/0118-browser-password-change-and-recovery-composition.md",
		"docs/adr/0119-governed-peer-administrator-management.md",
		"docs/adr/0120-audit-activity-and-diagnostic-log-separation.md",
		"docs/adr/0121-role-scoped-administration-status-projection.md",
		"docs/adr/0122-operational-cryptographic-source-registration.md",
		"docs/adr/0123-authoritative-organization-administration-status.md",
		"docs/adr/0124-bounded-live-platform-dependency-probes.md",
		"docs/adr/0125-authenticated-aggregate-workload-freshness.md",
		"docs/adr/0126-explicit-administration-scope-and-local-platform-operator.md",
		"docs/adr/0127-network-enforced-privileged-administration-profiles.md",
		"docs/adr/0128-installer-bootstrap-and-atomic-production-identity-activation.md",
		"docs/adr/0129-optional-production-identity-and-assurance-profiles.md",
		"docs/adr/0130-emergency-administrative-recovery-and-break-glass.md",
		"docs/adr/0131-closed-production-identity-profile-contract.md",
		"docs/adr/0164-separate-install-bootstrap-from-provider-enablement.md",
		"docs/adr/0144-supervised-recovery-reconciler-runtime.md",
		"docs/adr/0145-private-production-local-recovery-handler-contract.md",
		"docs/adr/0146-durable-production-recovery-adapters.md",
		"docs/adr/0147-production-recovery-form-issuance.md",
		"docs/adr/0148-exact-production-recovery-composition.md",
		"docs/adr/0149-private-recovery-browser-qualification.md",
		"docs/adr/0150-exact-recovery-restart-file-qualification.md",
		"docs/adr/0151-live-recovery-supervisor-postgres-outage.md",
		"docs/adr/0152-provider-file-fault-recovery.md",
		"docs/adr/0153-manual-private-recovery-evaluation.md",
		"docs/schema/administration-status.schema.json",
		"docs/schema/platform-component-freshness.schema.json",
		"docs/schema/local-identity-status.schema.json",
		"docs/schema/production-identity-profile.schema.json",
		"docs/schema/pqcscan-web-config.schema.json",
		"web/package.json",
		"web/package-lock.json",
		"web/tsconfig.json",
		"web/apps/dashboard/src/App.tsx",
		"web/apps/dashboard/src/pages/OverviewPage.tsx",
		"web/apps/dashboard/src/pages/AssetDetailPage.tsx",
		"web/apps/dashboard/src/pages/AssetHistoryPage.tsx",
		"web/apps/dashboard/src/pages/AssetRelationshipsPage.tsx",
		"web/apps/dashboard/src/RealScanQualification.test.tsx",
		"web/playwright.config.ts",
		"web/e2e/dashboard.spec.ts",
		"web/tooling/qualify-local-login.mjs",
		"web/tooling/qualify-local-lifecycle.mjs",
		"scripts/test-frontend-browser-container.sh",
		"scripts/start-local-web.sh",
		"cmd/pqcscan-web/main.go",
		"cmd/pqcscan-web/config.go",
		"configs/pqcscan-web.local-evaluation.example.json",
		"cmd/pqcscan-db/main.go",
		"internal/identityprovider/localpassword/password.go",
		"internal/identityprovider/localpassword/provider.go",
		"internal/identityprovider/localpassword/types.go",
		"internal/authintent/localmemory/memory.go",
		"internal/webaccess/local_form.go",
		"internal/webbff/local_handler.go",
		"internal/storage/postgres/local_password.go",
		"internal/storage/postgres/migrations/030_local_identity_lifecycle.sql",
		"internal/storage/postgres/migrations/029_local_evaluation_identity.sql",
		"internal/webapp/static.go",
		"internal/webgovernance/static.go",
		"configs/pqcscan-web.evaluation.example.json",
		"web/packages/api-client/src/generated/schema.ts",
		"web/packages/api-client/src/dashboard.ts",
		"web/packages/api-client/src/validation.ts",
		"internal/webbff/dashboard.go",
		"internal/webbff/dashboard_handler.go",
		"internal/webbff/evaluation_dashboard_reader.go",
		"internal/dashboard/projection.go",
		"internal/model/cryptographic_parameters.go",
		"scripts/test-real-scan-dashboard.sh",
		"web/packages/design-tokens/src/tokens.css",
		"web/packages/frontend-policy/src/index.ts",
		"web/tooling/check-boundaries.mjs",
		"docs/schema/dashboard-portfolio-summary.schema.json",
		"docs/schema/dashboard-finding-page.schema.json",
		"docs/schema/dashboard-cbom-page.schema.json",
		"docs/schema/dashboard-history-page.schema.json",
		"docs/schema/dashboard-evidence-comparison.schema.json",
		"docs/schema/dashboard-artifacts.schema.json",
		"docs/schema/dashboard-relationship-page.schema.json",
		"docs/schema/dashboard-audit-page.schema.json",
		"docs/schema/dashboard-asset-detail.schema.json",
		"docs/schema/dashboard-npm-reconciliation.schema.json",
		"docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html",
		"docs/adr/0058-versioned-governance-and-drift-control.md",
		"docs/adr/0059-governed-scan-intent-dispatch.md",
		"docs/adr/0060-authenticated-provider-ingress-and-dispatch-recovery.md",
		"docs/adr/0061-scheduled-discovery-visibility-lifecycle.md",
		"docs/adr/0062-authenticated-scheduled-discovery-controller.md",
		"docs/adr/0063-approved-github-repository-collector-core.md",
		"docs/adr/0064-authenticated-repository-collector-runner.md",
		"docs/adr/0065-collector-telemetry-and-governed-recovery.md",
		"docs/adr/0066-distributed-ingress-rate-and-webhook-secret-rotation.md",
		"docs/adr/0067-discovery-workload-packaging-and-enrollment-handoff.md",
		"docs/adr/0068-keyless-discovery-image-release-and-admission.md",
		"docs/adr/0069-collector-broker-mtls-peer-identity.md",
		"docs/adr/0070-pinned-local-secrets-store-csi-core.md",
		"docs/adr/0071-node-generated-workload-certificate-provider.md",
		"docs/adr/0072-role-bound-certificate-request-approval.md",
		"docs/adr/0073-pinned-certificate-approver-policy.md",
		"docs/adr/0074-local-external-vault-pki.md",
		"docs/adr/0076-broker-image-release-and-exact-admission.md",
		"docs/adr/0080-local-authenticated-discovery-service-traffic.md",
		"docs/adr/0089-authenticated-webhook-secret-governance.md",
		"docs/adr/0090-aws-kms-imported-github-app-signing.md",
		"docs/adr/0091-immediate-github-collector-token-revocation.md",
		"docs/adr/0092-immediate-github-worker-token-revocation.md",
		"docs/adr/0093-secret-free-worker-credential-revocation-ledger.md",
		"docs/adr/0094-secret-free-collector-credential-revocation-ledger.md",
		"docs/adr/0095-explicit-dual-credential-recovery-custody-profiles.md",
		"docs/adr/0096-worker-credential-broker-release-and-admission.md",
		"docs/adr/0097-separate-worker-broker-mtls-transport.md",
		"docs/adr/0098-separate-worker-broker-helm-packaging.md",
		"docs/adr/0099-worker-node-generated-certificate-packaging.md",
		"docs/adr/0100-controlled-released-worker-pair-execution.md",
		"docs/adr/0101-runtime-preparation-and-continuous-broker-trust-projection.md",
		"docs/adr/0102-matching-runtime-release-and-atomic-public-trust-mount.md",
		"docs/adr/0103-bounded-dashboard-read-projections.md",
		"docs/adr/0104-portable-frontend-and-server-session-architecture.md",
		"docs/DASHBOARD_REFERENCE_REVIEW.md",
		"docs/schema/dashboard-asset-page.schema.json",
		"internal/dashboard/dashboard.go",
		"internal/webaccess/session.go",
		"internal/webaccess/crypto.go",
		"internal/webaccess/identity.go",
		"internal/webaccess/gateway.go",
		"internal/webaccess/roles.go",
		"internal/storage/postgres/web_sessions.go",
		"internal/storage/postgres/migrations/026_web_sessions.sql",
		"internal/storage/postgres/migrations/027_web_session_organization_cleanup.sql",
		"internal/storage/postgres/dashboard.go",
		"docs/schema/broker-trust-bundle.schema.json",
		"docs/schema/broker-trust-projection-plan.schema.json",
		"internal/runtimeprep/runtime.go",
		"internal/enrollment/trust_projection.go",
		"internal/credentialbroker/worker_peer.go",
		"internal/worker/http_credential_broker.go",
		"config/worker.github-broker-mtls.example.json",
		"config/credential-broker.worker-mtls.example.json",
		"deploy/worker-broker/Dockerfile",
		"deploy/helm/pqcscan-worker/templates/broker-deployment.yaml",
		"deploy/helm/pqcscan-worker/templates/broker-service.yaml",
		"deploy/helm/pqcscan-worker/templates/broker-disruption-budget.yaml",
		"deploy/helm/pqcscan-worker/templates/certificate-request-policies.yaml",
		"scripts/test-local-released-worker-pair.sh",
		"scripts/helpers/released-worker-pair/main.go",
		"deploy/release/verify-worker-broker-image.sh",
		".github/workflows/release-worker-broker-image.yml",
		".agents/skills/pqc-change-governance/SKILL.md",
		".agents/skills/pqc-change-governance/agents/openai.yaml",
		".agents/skills/pqc-release-validation/SKILL.md",
		".agents/skills/pqc-release-validation/agents/openai.yaml",
	}
	for _, name := range requiredFiles {
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err != nil {
			t.Errorf("required governance artifact %s: %v", name, err)
		} else if info.IsDir() {
			t.Errorf("required governance artifact %s is a directory", name)
		}
	}

	agents := readFile(t, root, "AGENTS.md")
	requireText(t, "AGENTS.md", agents,
		"docs/PROJECT_CHARTER.md",
		"docs/STATUS.md",
		"docs/TRACEABILITY.md",
		"pqc-change-governance",
		"pqc-release-validation",
		"make test-governance",
		"private-key bodies",
	)

	charter := readFile(t, root, "docs/PROJECT_CHARTER.md")
	requireText(t, "docs/PROJECT_CHARTER.md", charter,
		"Non-negotiable invariants",
		"Unknown, stale, failed, partial",
		"Private-key bodies never enter the platform",
		"Every cryptographic use by PQCScan is registered",
		"Algorithms are never tenant- or target-selected",
		"Administration remains domain-specific and least-privileged",
		"configured identity providers never fall back",
		"Status vocabulary",
		"Definition of done",
	)
}

func TestProductionQualificationDocumentationContract(t *testing.T) {
	root := repositoryRoot(t)
	plan := readFile(t, root, "docs/PRODUCTION_QUALIFICATION_PLAN.md")
	requireText(t, "docs/PRODUCTION_QUALIFICATION_PLAN.md", plan,
		"executable guidance for future qualification; it is not evidence",
		"Non-negotiable qualification rules",
		"Required execution sequence",
		"Mandatory evidence package",
		"Stop conditions",
		"Requalification triggers",
		"independent security approval",
		"private keys",
	)

	evidence := readFile(t, root, "docs/PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md")
	requireText(t, "docs/PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md", evidence,
		"Do not commit completed evidence here",
		"Immutable software and configuration",
		"Audit correlation",
		"Rotation and revocation",
		"Secret and evidence safety attestation",
		"Independent approver",
	)

	runbooks := map[string][]string{
		"docs/qualification/LDAP_ACTIVE_DIRECTORY.md": {
			"qualification plan", "Qualification ladder", "Generic LDAP gate", "Microsoft AD DS VM gate", "Live provider qualification",
		},
		"docs/qualification/VAULT_WEBHOOK_LIVE_QUALIFICATION.md": {
			"executable future runbook", "Mandatory denial tests", "Rotation, outage and recovery", "Pass criteria",
		},
		"docs/qualification/GITHUB_LIVE_QUALIFICATION.md": {
			"exact GitHub.com evaluation path", "Mandatory denial tests", "Rotation, outage and recovery", "Pass criteria",
		},
		"docs/qualification/KUBERNETES_OPENSHIFT_QUALIFICATION.md": {
			"executable future runbook", "Mandatory denial tests", "Availability, upgrade and recovery", "Pass criteria",
		},
		"docs/qualification/POSTGRES_HA_QUALIFICATION.md": {
			"future runbook", "Mandatory denial and integrity tests", "Failover, backup and upgrade", "Pass criteria",
		},
		"docs/qualification/OIDC_SAML_QUALIFICATION.md": {
			"forward contract", "Mandatory denial tests", "Availability, privacy and recovery", "Pass criteria",
		},
		"docs/qualification/AIR_GAPPED_QUALIFICATION.md": {
			"executable future runbook", "Mandatory denial tests", "Update, revocation and recovery", "Pass criteria",
		},
		"docs/qualification/WORKLOAD_PKI_QUALIFICATION.md": {
			"executable future runbook", "Mandatory denial tests", "Custody, outage and recovery", "Pass criteria",
		},
	}
	for name, required := range runbooks {
		contents := readFile(t, root, name)
		requireText(t, name, contents, required...)
		requireText(t, name, contents,
			"production qualification plan",
			"evidence template",
		)
		if strings.Contains(strings.ToLower(contents), "production ready") {
			t.Errorf("%s must not make an unbounded production-ready claim", name)
		}
	}
}

func TestFixedResticMilestoneAndDeferredActivation(t *testing.T) {
	root := repositoryRoot(t)
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "docs/STATUS.md", status,
		"**Phase closed", "**Completed fixed milestone:** `RESTIC-SCANNER-1`",
		"**Deferred, not completed:**", "No more nested slices.")
	if strings.Contains(status, "**Immediate next slice:** `PQC-052B2G6C3-C12") {
		t.Fatal("deferred authorization must not remain the immediate scanner queue")
	}
	milestone := readFile(t, root, "docs/RESTIC_SCANNER_MILESTONE.md")
	requireText(t, "docs/RESTIC_SCANNER_MILESTONE.md", milestone,
		"frozen before implementation", "No child slices", "544-file",
		"scrypt", "Poly1305", "SHA-256", "OpenPGP",
		"before tuning", "one expected source site", "one final non-author review",
		"## Explicitly excluded / separately deferred", "not a fresh blind holdout")
	decision := readFile(t, root, "docs/adr/0287-close-context-groundwork-and-freeze-restic-milestone.md")
	requireText(t, "ADR 0287", decision, "deferred and incomplete",
		"No migration, binary, schema, grant or production caller changes",
		"38060480452", "b4e64eda69e42d3c259c150d61776e18d7c8faa8")
}

func TestStatusMatchesSourceVersionAndCurrentEdge(t *testing.T) {
	root := repositoryRoot(t)
	source := readFile(t, root, "internal/app/app.go")
	versionPattern := regexp.MustCompile(`const Version = "([^"]+)"`)
	match := versionPattern.FindStringSubmatch(source)
	if len(match) != 2 {
		t.Fatal("internal/app/app.go must contain one source Version constant")
	}
	version := match[1]

	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "internal/engine/engine.go", readFile(t, root, "internal/engine/engine.go"), `const ReportSchemaVersion = "1.5.0"`)
	requireText(t, "docs/STATUS.md", status,
		"**Source version:** `"+version+"`",
		"**Current development edge:** `PQC-052C9G`",
		"**Completed fixed milestone:** `RESTIC-SCANNER-1`",
		"Keep `PQC-052C9H` queued",
		"`PQC-052` is now a P0 foundation",
		"`PQC-053` is a parallel P0 context track",
		"**Future naming decision:** ADR 0188 approves **CipherPosture**",
		"`PQC-055` is a parallel P0 product-identity track",
		"Separate `pqcscan-controller` process",
		"Production qualification still required",
	)
	frontendPackage := readFile(t, root, "web/package.json")
	requireText(t, "web/package.json", frontendPackage, `"version": "`+version+`"`)
	openAPI := readFile(t, root, "docs/openapi/dashboard-bff.openapi.json")
	requireText(t, "docs/openapi/dashboard-bff.openapi.json", openAPI, `"version": "`+version+`"`)

	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V140.html")
	requireText(t, "docs/CURRENT_ARCHITECTURE_V140.html", architecture,
		"PQCScan Current Architecture V140", "Guarded Create Provider candidate UI",
		"Create candidate flow", "Legacy quarantine", "Closed retry", "Next within B3D3",
		"Architecture colors are not cryptographic posture",
	)
	if strings.Contains(strings.ToLower(architecture), "production ready") {
		t.Error("current architecture must use qualified status vocabulary, not an unbounded production-ready claim")
	}

	tabbedArchitecture := readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html", tabbedArchitecture,
		"PQCScan Production Architecture — Current",
		"shared imported-key AWS KMS GitHub App RS256 adapter",
		"Discovery ingress and dispatcher",
		"Continuous-discovery HMAC ingress, immutable observations/intents, governed dispatch, bounded recovery, and duplicate suppression",
		"Authenticated GitHub repository collector runner",
		"Split Kubernetes and OpenShift-compatible Helm charts",
		"B4A-C5 add runtime admission/status",
	)
}

func TestActionReviewProposalHasNoProductCaller(t *testing.T) {
	root := repositoryRoot(t)
	for _, directory := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if entry.Name() == "actionproposal" || entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(body), `"github.com/example/pqcscan/internal/actionproposal"`) {
				t.Errorf("non-issuing action review proposal gained a product caller: %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestTabbedProductionArchitectureContract(t *testing.T) {
	root := repositoryRoot(t)
	const name = "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html"
	architecture := readFile(t, root, name)

	if count := strings.Count(architecture, `role=&quot;tab&quot;`); count != 4 {
		t.Errorf("%s has %d tabs, want 4", name, count)
	}
	if count := strings.Count(architecture, `role=&quot;tabpanel&quot;`); count != 4 {
		t.Errorf("%s has %d tab panels, want 4", name, count)
	}
	if count := strings.Count(architecture, `role=&quot;tab&quot; aria-selected=&quot;true&quot;`); count != 1 {
		t.Errorf("%s has %d initially selected tabs, want 1", name, count)
	}
	if count := strings.Count(architecture, `role=&quot;tabpanel&quot; aria-labelledby=`); count != 4 {
		t.Errorf("%s has %d labelled tab panels, want 4", name, count)
	}

	requireText(t, name, architecture,
		"System architecture",
		"Native scan flow",
		"Imported evidence flow",
		"Current status",
		"B4A-C5 add runtime admission/status",
		"A provider event is not job authority.",
		"Authenticated single-cycle discovery controller with tenant/digest verification",
		"Split strict-schema charts built; live platform qualification remains",
		"built and locally qualified through migration 018",
		"Authenticated GitHub repository collector runner with server-selected authority, exact broker redemption, provenance, bounded egress and immutable closed coverage",
		"Retain approved live Vault/GitHub secret rotation, revocation, denial, HA and external audit-correlation evidence",
		"Add full findings/CBOM context while retaining pagination, authority separation and data minimization",
		"PQC-047A2 evaluation pqcscan-web TLS/OIDC/PKCE/PostgreSQL",
		"PQC-047B separately authorized six-operation BFF",
		"ADR 0113 and Administration Architecture define platform-versus-organization scope",
		"PQC-043C1A/B/C1/C2/C3 and ADRs 0114–0119 locally qualify evaluation activation/login/password/recovery plus peer-admin",
		"ADR 0117 and the Administration UX Task Catalog define stable task/risk/approval contracts",
		"Role-aware administration shell and governed health are built",
		"PQC-052 is a P0 scanner-foundation gate",
		"PQC-053 is the planned governed cryptographic knowledge-graph track",
		"PQC-055 will migrate the future CipherPosture product/repository identity",
		"LDAP provider-routed login/session foundations and the NTLM/MD4-free simple-bind-only wire are locally qualified for evaluation",
		"joined direct-TLS user/admin login with PostgreSQL, Vault custody, supervision, distinct cookies and probes are built or locally qualified",
		"React dashboard and role-aware administration shell are locally qualified",
		"Vault webhook resolver, local PKI/CSI and preflight-gated Transit/KV web material custody are built",
		"class=&quot;pqc-node partial&quot;&gt;&lt;strong&gt;Web dashboard",
		"class=&quot;pqc-node partial&quot;&gt;&lt;strong&gt;HSM and Vault",
		`[&quot;ArrowRight&quot;, &quot;ArrowLeft&quot;, &quot;Home&quot;, &quot;End&quot;]`,
	)
	forbidText(t, name, architecture,
		"Build PQC-046B role-aware read-only administration shell",
		"Build durable forced-RLS provider candidate, one-subject test",
		"later provider candidate/test/enablement persistence and handlers remain",
		"deployable execution remains open",
		"no admin page is claimed",
		"&lt;li&gt;Web dashboard and portfolio views&lt;/li&gt;",
		"Build an authenticated lease-safe scheduler/controller over the locally qualified lifecycle",
		"Work now moves from local qualification to production packaging",
		"Create Helm and OpenShift deployment profiles",
		"&lt;li&gt;Continuous discovery and event-driven rescanning&lt;/li&gt;",
		`class=&quot;pqc-node current&quot;&gt;&lt;strong&gt;Cosign admission`,
	)
}

func TestCurrentArchitectureAndQueueAreCanonical(t *testing.T) {
	root := repositoryRoot(t)
	for _, name := range []string{"README.md", "docs/HLD.md", "docs/STATUS.md"} {
		contents := readFile(t, root, name)
		requireText(t, name, contents,
			"CURRENT_ARCHITECTURE_V140.html",
			"PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html",
		)
	}

	todos := readFile(t, root, "TODOS.md")
	requireText(t, "TODOS.md", todos,
		"P1: Authenticated discovery ingress and dispatch recovery",
		"P1: Deployable scheduled-discovery controller",
		"P1: Approved discovery collectors",
		"Production identity and approved runtime custody integration",
		"Accept ADR 0095 dual credential-recovery profiles",
		"Implement `encrypted_revocation_custody_v1` only after an approved requirement",
		"Add the worker-side `pqcscan-credential-broker` OCI release/admission contract",
		"Publish/sign/independently verify the `v0.39.0` worker credential-broker digest",
		"Add ADR 0097 separate-workload mTLS transport contracts",
		"Wire worker schema 2.0.0 and broker schema 5.0.0",
		"Add ADR 0098 and worker chart 0.3.1",
		"Add worker chart 0.4.1 closed cert-manager CSI packaging",
		"Replace the exact-release evaluation overlays before managed authority",
		"Build provider-neutral `pqcscan-worker init-runtime` plus `project-broker-trust` commands",
		"Prepare/publish/sign/verify/pair-admit a matching release",
		"Prepare source 0.41.0 plus digest-empty chart 0.5.0",
		"Merge and publish v0.41.0",
		"Prepare source version `0.40.0` as the matching command-capable release candidate",
		"Publish matching command-capable v0.40.0 worker/broker images",
		"Execute that exact released pair in a disposable cluster",
		"Live managed signing-provider qualification",
		"PQC-043C — Local and enterprise administrator identity architecture",
		"PQC-043C1 — Local evaluation bootstrap and password identity",
		"PQC-043C1A — Bootstrap, verifier and persistence foundation",
		"PQC-043C1B — Browser activation/login and session composition",
		"PQC-043C1C — Local account lifecycle and safe recovery",
		"PQC-043C1C1 — Lifecycle persistence and operator core",
		"PQC-043C1C2 — Browser password change and recovery",
		"PQC-043C1C3 — Governed administrator management",
		"PQC-043C2 — Production human identity profiles",
		"PQC-043C2A1 — Closed deployment/identity/bootstrap/assurance contracts",
		"PQC-043C2A2 — Production local verifier and account lifecycle",
		"PQC-043C2B — Production OIDC and SAML-brokered federation",
		"PQC-043C2C — Production LDAP and Active Directory",
		"digest-pinned, isolated, disposable OpenLDAP",
		"Samba AD-compatible SID/objectGUID/UPN/nested-group compatibility",
		"macOS-hosted Windows Server AD DS VM runbook",
		"PQC-043C3 — IdP assurance validation and step-up orchestration",
		"PQC-043C4 — Emergency administrative recovery and break glass",
		"PQC-046A — Administration architecture and authority matrix",
		"PQC-046A2 — Production privileged-access, bootstrap, optional identity and break-glass governance",
		"PQC-046B — Administration shell and read-only inventory",
		"PQC-046B2A — Strict role-scoped status projection",
		"PQC-046B2A1 — HTTP/2 bodyless navigation hardening",
		"PQC-046B2A2 — Human login redirect",
		"PQC-046B2A3 — Explicit scope UX and local platform-operator evaluation",
		"PQC-046B2B1 — Authoritative organization inventory",
		"PQC-046B2B2 — Live platform dependency health",
		"PQC-046B2B — Authoritative health readers",
		"PQC-049A1 — Reusable local manual-web launcher",
		"PQC-046B2B2A — Control-plane and PostgreSQL live probes",
		"PQC-046B2B2B — Worker and collector freshness authority",
		"PQC-046C — Identity and access administration",
		"PQC-046D — Integration, scanning and discovery administration",
		"PQC-046E — Policy and evidence administration",
		"PQC-046F — Operations, audit and configuration history",
		"PQC-047C1 — Verified owner directory",
		"PQC-047C2 — Notification request and delivery status",
		"Live Kubernetes and OpenShift qualification",
		"Production operations and release approval",
		"Enforce complete product crypto agility (`PQC-041`)",
		"Enterprise policy-management lifecycle (`PQC-026`–`PQC-031`)",
		"Cryptographic TrustStore/KeyStore inventory (`PQC-032`–`PQC-036`)",
		"Standards-based exports (`PQC-037`–`PQC-040`)",
		"Organization frontend and dashboard (`PQC-042`–`PQC-050`)",
		"Production-quality repository ecosystem hardening (`PQC-052`)",
		"PQC-052A — Versioned support matrix",
		"PQC-052B — Ground-truth corpus and quality measurements",
		"PQC-052G — Production-representative qualification",
		"PQC-052H — New-language admission template",
		"Governed cryptographic knowledge graph and agent context (`PQC-053`)",
		"PQC-053A — Entity, relationship and identity contract",
		"PQC-053F — Bounded role-aware graph/context API",
		"PQC-053H — Provider-neutral AI-agent context",
		"PQC-053I — Security, scale and production qualification",
		"CipherPosture product and repository identity migration (`PQC-055`)",
		"PQC-055A — Naming registry and clearance",
		"PQC-055C — Repository rename and first new-identity release",
		"PQC-055F — Configuration, environment, HTTP and session migration",
		"PQC-055I — Upgrade, rollback and production qualification",
		"PQC-043 — User identity and session boundary",
		"PQC-044 — Dashboard query APIs",
		"PQC-048 — Frontend security gates",
		"PQC-049 — Frontend test system",
		"PQC-050 — Packaging and qualification",
		"- [x] Complete cloud-free workload enrollment and lifecycle qualification",
		"- [x] Mount node-generated identities into real controller, collector, and broker Pods",
		"- [x] Run all three long-lived applications with synchronized enrollment and lifecycle evidence",
		"Deferred product work not duplicated above",
	)
	forbidText(t, "TODOS.md", todos,
		"## Later MVP capabilities",
		"Add authenticated append-only active/previous version administration",
		"Retain live approved Vault policy-denial",
	)

	backlog := readFile(t, root, "BACKLOG.md")
	for _, id := range []string{"PQC-026", "PQC-027", "PQC-028", "PQC-029", "PQC-030", "PQC-031", "PQC-032", "PQC-033", "PQC-034", "PQC-035", "PQC-036", "PQC-037", "PQC-038", "PQC-039", "PQC-040", "PQC-041", "PQC-042", "PQC-043", "PQC-044", "PQC-045", "PQC-046", "PQC-047", "PQC-048", "PQC-049", "PQC-050", "PQC-052", "PQC-053", "PQC-055"} {
		requireText(t, "BACKLOG.md", backlog, id)
	}
	requireText(t, "BACKLOG.md", backlog,
		"private-key bodies",
		"Windows certificate-store and CNG/CSP collector",
		"Export CycloneDX 1.6 CBOM",
		"Export SARIF 2.1.0",
		"deterministic policy composition and precedence",
		"frontend session security",
		"browser never connects to PostgreSQL",
		"WCAG 2.2 AA",
		"Production-quality repository language ecosystem hardening",
		"Unsupported or unmeasured behavior stays explicit and cannot support GREEN",
		"governed cryptographic knowledge graph and agent context boundary",
		"PostgreSQL remains authoritative",
		"Migrate the product and repository identity to CipherPosture",
		"old identity only for bounded verification",
	)

	roadmap := readFile(t, root, "ROADMAP.md")
	requireText(t, "ROADMAP.md", roadmap,
		"M4 — organization frontend and dashboard (in progress)",
		"M4.0 — architecture and prototype",
		"M4.4 — frontend quality and security",
		"M4.5 — packaging and deployment",
		"never connects directly to PostgreSQL",
		"PQC-052 production-quality ecosystem hardening (planned P0)",
		"PQC-053 governed cryptographic knowledge graph (planned P0)",
		"PQC-055 CipherPosture naming migration (planned P0)",
	)

	traceability := readFile(t, root, "docs/TRACEABILITY.md")
	requireText(t, "docs/TRACEABILITY.md", traceability,
		"Product cryptographic agility and dependency visibility",
		"Continuous discovery observations",
		"Durable observation and scan-intent outbox",
		"Governed scan-intent dispatch",
		"Authenticated discovery ingress and dispatch recovery",
		"Scheduled discovery visibility lifecycle",
		"Authenticated discovery controller",
		"Approved GitHub repository collector core",
		"Authenticated repository collector and broker peer",
		"Collector telemetry and governed failed-run recovery",
		"Distributed webhook admission and external secret custody",
		"Repository language ecosystem qualification",
		"Governed cryptographic knowledge graph and agent context",
		"CipherPosture product and repository identity migration",
		"Enterprise policy management",
		"Cryptographic-store inventory",
		"Standards-based exports",
		"Organization frontend and dashboard",
		"Built and cloud-free tested",
		"Built and locally qualified",
	)
}

func TestCryptographicKnowledgeGraphPlanningGovernance(t *testing.T) {
	root := repositoryRoot(t)
	design := readFile(t, root, "docs/CRYPTOGRAPHIC_KNOWLEDGE_GRAPH.md")
	adr := readFile(t, root, "docs/adr/0187-governed-cryptographic-knowledge-graph.md")
	documentation := readFile(t, root, "docs/DOCUMENTATION_HOME.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "cryptographic knowledge graph design", design,
		"planned architecture and delivery gates only",
		"deterministic, versioned and rebuildable projection",
		"graph_entity_observations", "graph_edge_observations", "graph_projection_receipts",
		"RESOLUTION_CANDIDATE", "one-hop and selected two-hop",
		"no arbitrary SQL, Cypher, GraphQL", "MCP is a transport adapter",
		"PQC-053A", "PQC-053I", "private-key body", "cannot become GREEN")
	requireText(t, "cryptographic knowledge graph ADR", adr,
		"Accepted as planned architecture", "Domain stores remain source of truth",
		"PostgreSQL first", "read-only derived index", "AI cannot create authoritative graph facts",
		"No generalized graph schema")
	requireText(t, "cryptographic knowledge graph documentation links", documentation+status,
		"Governed cryptographic knowledge graph", "ADR 0187", "no graph entity/edge schema",
		"`PQC-053` is a parallel P0 context track")
}

func TestCipherPostureNamingMigrationPlanningGovernance(t *testing.T) {
	root := repositoryRoot(t)
	design := readFile(t, root, "docs/CIPHERPOSTURE_NAMING_MIGRATION.md")
	adr := readFile(t, root, "docs/adr/0188-cipherposture-product-and-repository-identity.md")
	charter := readFile(t, root, "docs/PROJECT_CHARTER.md")
	documentation := readFile(t, root, "docs/DOCUMENTATION_HOME.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "CipherPosture naming migration", design,
		"Approved future product brand:** CipherPosture",
		"Enterprise Cryptographic Posture Management",
		"Target repository:** `fkadusei/cipherposture-platform`",
		"Target primary CLI:** `cipherposture`",
		"planned migration only", "No repository", "formal trademark",
		"old identity for verification", "new identity", "no organization-wide",
		"GitHub URL redirects", "Conflicting old/new", "PQC-055A", "PQC-055I")
	requireText(t, "CipherPosture naming ADR", adr,
		"Accepted as the future naming decision", "No rename is executed by this ADR",
		"fkadusei/pqc-compliance-mvp", "old subject only for bounded verification",
		"Wildcards, redirect trust and rollback reactivation are prohibited",
		"stable `PQC-###` work-item history")
	requireText(t, "CipherPosture naming authority records", charter+documentation+status,
		"ADR 0188", "CipherPosture", "PQC-055", "remain authoritative",
		"This documentation has not yet been rebranded")
}

func TestFrontendArchitectureHTMLStructure(t *testing.T) {
	root := repositoryRoot(t)
	name := "docs/PQCSCAN_FRONTEND_ARCHITECTURE.html"
	html := readFile(t, root, name)
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(html)), "<!doctype html>") {
		t.Fatalf("%s must be an HTML5 document", name)
	}
	for _, tag := range []string{"html", "head", "body", "main", "header", "nav", "section", "article", "table", "footer"} {
		open := len(regexp.MustCompile(`<`+tag+`(?:\s|>)`).FindAllStringIndex(html, -1))
		close := strings.Count(html, "</"+tag+">")
		if open != close {
			t.Errorf("%s has unbalanced <%s>: open=%d close=%d", name, tag, open, close)
		}
	}
	fragment := regexp.MustCompile(`href="#([a-z0-9-]+)"`)
	for _, match := range fragment.FindAllStringSubmatch(html, -1) {
		if !strings.Contains(html, `id="`+match[1]+`"`) {
			t.Errorf("%s has unresolved navigation fragment #%s", name, match[1])
		}
	}
	forbidText(t, name, html, "<script", `src="http`, `href="http`, "Operations & governance", "unsafe-eval is acceptable")
	forbidText(t, name, html, "accent-red", "--red:")
	requireText(t, name, html, "@media(max-width:1000px)", "@media(max-width:700px)", "aria-label=\"Architecture sections\"")
}

func TestFrontendWorkspaceContract(t *testing.T) {
	root := repositoryRoot(t)
	packageJSON := readFile(t, root, "web/package.json")
	requireText(t, "web/package.json", packageJSON,
		`"node": ">=24.0.0 <25"`, `"typescript": "6.0.3"`, `"vite": "8.1.5"`,
		`"api:check"`, `"test:boundaries"`, `"storybook:build"`, `"test:browser"`,
		`"@playwright/test": "1.60.0"`, `"@axe-core/playwright": "4.12.1"`, `"playwright-core": "1.60.0"`,
	)
	dashboardPackage := readFile(t, root, "web/apps/dashboard/package.json")
	requireText(t, "web/apps/dashboard/package.json", dashboardPackage,
		`"react": "19.2.8"`, `"react-aria-components": "1.20.0"`, `"react-router": "7.18.2"`, `"dev:same-origin"`,
	)
	npmrc := readFile(t, root, "web/.npmrc")
	requireText(t, "web/.npmrc", npmrc, "engine-strict=true", "ignore-scripts=true", "save-exact=true")
	lockfile := readFile(t, root, "web/package-lock.json")
	requireText(t, "web/package-lock.json", lockfile, `"lockfileVersion": 3`, `"integrity":`, `"node": ">=24.0.0 <25"`)
	tsconfig := readFile(t, root, "web/tsconfig.json")
	requireText(t, "web/tsconfig.json", tsconfig,
		`"strict": true`, `"noUncheckedIndexedAccess": true`, `"exactOptionalPropertyTypes": true`, `"isolatedModules": true`,
	)
	openapi := readFile(t, root, "docs/openapi/dashboard-bff.openapi.json")
	requireText(t, "docs/openapi/dashboard-bff.openapi.json", openapi,
		`"openapi": "3.1.0"`, `"/auth/session"`, `"/v1/dashboard/portfolio-summary"`, `"/v1/dashboard/assets"`, `"/v1/dashboard/assets/{asset_id}"`,
		`"__Host-pqcscan-session"`, `"../schema/dashboard-asset-page.schema.json"`, `"../schema/dashboard-asset-detail.schema.json"`,
	)
	generated := readFile(t, root, "web/packages/api-client/src/generated/schema.ts")
	requireText(t, "generated frontend API types", generated,
		"This file was auto-generated by openapi-typescript", `readonly "/auth/session"`, `readonly "/v1/dashboard/assets"`, `readonly "/v1/dashboard/assets/{asset_id}"`,
	)
	client := readFile(t, root, "web/packages/api-client/src/client.ts") + readFile(t, root, "web/packages/api-client/src/dashboard.ts")
	requireText(t, "frontend API client", client, "globalThis.location.origin", `credentials: "same-origin"`, `Accept: "application/json"`)
	forbidText(t, "frontend API client", client, "Authorization", "Bearer", "localStorage", "sessionStorage")
	validation := readFile(t, root, "web/packages/api-client/src/validation.ts")
	requireText(t, "frontend runtime DTO validation", validation,
		"parseBrowserSession", "parsePortfolioSummary", "parseAssetPage", "parseAssetDetail", "parseAssetHistory", "parseEvidenceComparison", "parseRelationshipPage", "invalid_response", "sum(source)", "files_scanned",
	)
	presentation := readFile(t, root, "web/packages/frontend-policy/src/index.ts")
	requireText(t, "frontend presentation policy", presentation,
		`"RED" | "YELLOW" | "GREEN" | "GRAY"`, "Unsupported server posture status", "Unsupported evidence source",
	)
	forbidText(t, "frontend presentation policy", strings.ToLower(presentation), "score", "threshold", "compliance engine")
	tokens := readFile(t, root, "web/packages/design-tokens/src/tokens.css")
	requireText(t, "frontend design tokens", tokens,
		`[data-theme="dark"]`, "@media (prefers-contrast: more)", "--pqc-accent-text", "--pqc-status-red", "--pqc-status-yellow", "--pqc-status-green", "--pqc-status-gray",
	)
	application := readFile(t, root, "web/apps/dashboard/src/App.tsx") + readFile(t, root, "web/apps/dashboard/src/main.tsx") +
		readFile(t, root, "web/apps/dashboard/src/pages/OverviewPage.tsx") + readFile(t, root, "web/apps/dashboard/src/pages/AssetDetailPage.tsx") +
		readFile(t, root, "web/apps/dashboard/src/pages/AssetHistoryPage.tsx") + readFile(t, root, "web/apps/dashboard/src/pages/AssetRelationshipsPage.tsx") +
		readFile(t, root, "web/apps/dashboard/src/pages/PageState.tsx")
	requireText(t, "frontend application", application,
		"Synthetic organization", "Same-origin session reads", "Never treated as GREEN", "Native signed scans", "Imported evidence",
		"Your session is unavailable", "Load next page", "No current evidence is available", "Partial evidence:",
		"Only the server decides whether two acquisitions are equivalent", "does not traverse the graph",
	)
	forbidText(t, "frontend application", application,
		"dangerouslySetInnerHTML", "localStorage", "sessionStorage", "indexedDB", "serviceWorker", "Authorization", "Bearer",
	)
	tooling := readFile(t, root, "web/tooling/check-boundaries.mjs")
	requireText(t, "frontend boundary tooling", tooling,
		"persistent browser storage", "dynamic code execution", "remote runtime asset", "exact version", "generated API types", `join(root, "e2e")`,
	)
	browserConfig := readFile(t, root, "web/playwright.config.ts")
	requireText(t, "web/playwright.config.ts", browserConfig,
		`workers: 1`, `retries: 0`, `maxDiffPixels: 0`, `serviceWorkers: "block"`, `reuseExistingServer: false`,
		`127.0.0.1:5174`, `127.0.0.1:5175`, `chromium-pinned`,
	)
	forbidText(t, "web/playwright.config.ts", browserConfig, `channel:`, `reuseExistingServer: true`, `https://`)
	browserTests := readFile(t, root, "web/e2e/dashboard.spec.ts") + readFile(t, root, "web/e2e/bff-fixtures.ts")
	requireText(t, "frontend browser tests", browserTests,
		"assertNoBrowserAuthority", "deniedExternalURLs", "localStorage.length", "sessionStorage.length",
		"navigator.serviceWorker.getRegistrations", "indexedDB.databases", "AxeBuilder", "wcag22aa",
		"portfolio-phone-390x844.png", "target-shaped HTML is rendered only as inert text", "history comparison and direct relationships preserve bounded browser authority",
	)
	workflow := readFile(t, root, ".github/workflows/ci.yml")
	requireText(t, ".github/workflows/ci.yml", workflow, `node-version: "24.19.0"`, "web/package-lock.json", "make test-frontend",
		"mcr.microsoft.com/playwright@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948", "npm ci --ignore-scripts", "npm run test:browser", "working-directory: web")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "Makefile", makefile, "frontend-install", "build-frontend", "test-frontend", "test-frontend-browser", "test-frontend-browser-local", "audit --omit=dev")
	containerRunner := readFile(t, root, "scripts/test-frontend-browser-container.sh")
	requireText(t, "scripts/test-frontend-browser-container.sh", containerRunner,
		"9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948", `:/workspace:ro`, "--network none",
		"--tmpfs /tmp/pqcscan-browser-results:rw,noexec,nosuid,nodev,size=256m", "npm ci --ignore-scripts", "npm run test:browser",
		"pqcscan-playwright-provider-admin-node-modules-v160", "npm run test:admin:browser",
	)
	forbidText(t, "scripts/test-frontend-browser-container.sh", containerRunner, "--env-file", "--privileged", "/var/run/docker.sock")
	bffDashboard := readFile(t, root, "internal/webbff/dashboard.go") + readFile(t, root, "internal/webbff/dashboard_handler.go") + readFile(t, root, "internal/webbff/evaluation_dashboard_reader.go")
	requireText(t, "BFF dashboard read boundary", bffDashboard,
		"type DashboardReader interface", "DashboardPortfolioSummary", "DashboardAssetPage", "DashboardAssetDetail",
		"DashboardAssetHistory", "DashboardEvidenceCompare", "DashboardRelationships",
		"SelectDashboardReader", "CapabilityExecutiveSummaryRead", "CapabilityPortfolioRead", "CapabilityAssetRead", "CapabilityEvidenceHistoryRead", "CapabilityRelationshipRead",
		"EvaluationDashboardReaderName", "redirects are disabled", `Header.Set("Authorization", "Bearer "+reader.credential.Reveal())`,
	)
	forbidText(t, "BFF dashboard read boundary", bffDashboard, "ReverseProxy", "Director func", "X-Organization-ID", "X-Roles")
}

func TestPQCScanWebCompositionContract(t *testing.T) {
	root := repositoryRoot(t)
	config := readFile(t, root, "cmd/pqcscan-web/config.go")
	runtimeSource := readFile(t, root, "cmd/pqcscan-web/runtime.go") + readFile(t, root, "cmd/pqcscan-web/main.go")
	requireText(t, "pqcscan-web config", config,
		`webConfigSchemaVersion = "1.1.0"`, `Mode != string(webaccess.ModeEvaluation)`, `PQC_WEB_POSTGRES_DSN`,
		`PQC_WEB_OIDC_CLIENT_SECRET`, `PQC_WEB_CONTROL_PLANE_BEARER`, `validateLoopbackListener`, `RedirectURI != config.PublicOrigin+webbff.CallbackPath`,
	)
	forbidText(t, "pqcscan-web config", config, `json:"client_secret"`, `json:"postgres_dsn"`, `json:"bearer"`)
	requireText(t, "pqcscan-web runtime", runtimeSource,
		"LoadBrowserServer", "LoadRootClient", "oidc.New", "postgres.New", "NewStaticEvaluationResolver", "NewEvaluationDashboardReader",
		"webbff.New", "webapp.New", "GatewayDirectTLS", "tls.NewListener", "MaxHeaderBytes: 32 << 10",
	)
	static := readFile(t, root, "internal/webapp/static.go") + readFile(t, root, "internal/webapp/handler.go")
	requireText(t, "internal/webapp", static,
		"filepath.WalkDir", "symbolic links are forbidden", "file changed during read", "public, max-age=31536000, immutable",
		"frame-ancestors 'none'", `strings.HasPrefix(request.URL.Path, "/auth/")`, `strings.HasPrefix(request.URL.Path, "/v1/")`,
	)
	governance := readFile(t, root, "internal/webgovernance/static.go")
	requireText(t, "internal/webgovernance/static.go", governance,
		"mode != webaccess.ModeEvaluation", "mapping.ProviderID", "mapping.Issuer", "mapping.ProviderSubject", "ResolveSession", "copyPrincipal",
	)
	bff := readFile(t, root, "internal/webbff/handler.go") + readFile(t, root, "internal/webbff/local_handler.go")
	requireText(t, "internal/webbff authentication", bff, "validateSessionReference", "localProvider.ValidateSession", "RevocationSecurity", "closeInvalidSession", "maximumLocalFormBytes", "acquireLocalSlot")
	schema := []byte(readFile(t, root, "docs/schema/pqcscan-web-config.schema.json"))
	if !json.Valid(schema) {
		t.Fatal("pqcscan-web configuration schema is invalid JSON")
	}
	requireText(t, "docs/schema/pqcscan-web-config.schema.json", string(schema),
		`"additionalProperties": false`, `"mode": { "const": "evaluation" }`, `"identity_profile"`, `"local_password_evaluation_v1"`, `"supported_signing_algorithms"`, `"private_key_file"`)
	forbidText(t, "docs/schema/pqcscan-web-config.schema.json", string(schema), "client_secret", "postgres_dsn", "control_plane_bearer")
	example := readFile(t, root, "configs/pqcscan-web.evaluation.example.json")
	forbidText(t, "configs/pqcscan-web.evaluation.example.json", example, "client_secret", "postgres_dsn", "bearer")
	localExample := readFile(t, root, "configs/pqcscan-web.local-evaluation.example.json")
	forbidText(t, "configs/pqcscan-web.local-evaluation.example.json", localExample, "client_secret", "postgres_dsn", "bearer")
	integration := readFile(t, root, "cmd/pqcscan-web/postgres_integration_test.go")
	requireText(t, "cmd/pqcscan-web/postgres_integration_test.go", integration,
		"TestPostgresPQCScanWebLifecycle", "TestPostgresLocalPQCScanWebLifecycle", "code_challenge_method", "__Host-pqcscan-csrf", "local browser qualification", "state='ACTIVE'",
	)
	makefile := readFile(t, root, "Makefile")
	requireText(t, "Makefile", makefile, "build-web", "test-web-composition", "test-local-web-browser", "PostgresPQCScanWebLifecycle")
	runbook := readFile(t, root, "docs/LOCAL_WEB_DASHBOARD.md")
	requireText(t, "docs/LOCAL_WEB_DASHBOARD.md", runbook,
		"local_password_evaluation_v1", "PQC_WEB_POSTGRES_DSN", "PQC_WEB_OIDC_CLIENT_SECRET", "PQC_WEB_CONTROL_PLANE_BEARER", "make test-local-web-browser")
}

func TestLocalEvaluationIdentityFoundationContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0114-local-evaluation-identity-bootstrap-foundation.md")
	requireText(t, "docs/adr/0114-local-evaluation-identity-bootstrap-foundation.md", adr,
		"Local evaluation identity bootstrap foundation", "Deliberate `C1A`/`C1B` split", "Evaluation-only adapter",
		"argon2id-rfc9106-evaluation-v1", "transactionally single-winner", "Multiple local evaluation administrators",
		"no ordinary browser route can submit or verify a local password", "No first-browser authority", "no fallback",
	)
	operations := readFile(t, root, "docs/LOCAL_IDENTITY_OPERATIONS.md")
	requireText(t, "docs/LOCAL_IDENTITY_OPERATIONS.md", operations,
		"local_password_evaluation_v1", "provision-local-admin", "activation-output", "private `0600` activation files",
		"two independently provisioned organization administrators", "TestPostgresLocalPQCScanWebLifecycle", "PQC-043C1C2",
	)
	directoryPlan := readFile(t, root, "docs/qualification/LDAP_ACTIVE_DIRECTORY.md")
	requireText(t, "docs/qualification/LDAP_ACTIVE_DIRECTORY.md", directoryPlan,
		"macOS does not require the Mac to join a domain", "OpenLDAP", "Samba AD-compatible", "Windows Server AD DS VM",
		"Production-representative evidence", "not Microsoft AD qualification", "at least two organization administrators", "no public egress",
	)
	migration := readFile(t, root, "internal/storage/postgres/migrations/029_local_evaluation_identity.sql")
	requireText(t, "migration 029", migration,
		"web_local_accounts", "web_local_principals", "web_local_login_sources", "PENDING_ACTIVATION",
		"argon2id-rfc9106-evaluation-v1", "octet_length(verifier_salt) = 16", "verifier_memory_kib = 19456",
		"FORCE ROW LEVEL SECURITY", "current_setting('app.organization_id', true)",
		"multiple organization administrators are supported", "plaintext passwords and activation bearers are forbidden",
	)
	forbidText(t, "migration 029", strings.ToLower(migration), "plaintext_password", "password_body", "activation_bearer", "private_key")
	provider := readFile(t, root, "internal/identityprovider/localpassword/provider.go")
	password := readFile(t, root, "internal/identityprovider/localpassword/password.go")
	types := readFile(t, root, "internal/identityprovider/localpassword/types.go")
	requireText(t, "local identity provider", provider+password+types,
		"mode != webaccess.ModeEvaluation", "argon2.IDKey", "subtle.ConstantTimeCompare", "VerifierMemoryKiB", "19 * 1024",
		"invalid-user-placeholder", "local-account:", "StrengthAAL1", "[REDACTED]", "PurposeLocalActivation",
	)
	cli := readFile(t, root, "cmd/pqcscan-db/main.go")
	requireText(t, "pqcscan-db local admin", cli,
		"provision-local-admin", "activation-output", "IssueCorrelation(webaccess.PurposeLocalActivation)", "os.O_EXCL", "0o600",
		"Local evaluation administrator activation is provisioned",
	)
	forbidText(t, "pqcscan-db local admin", cli, `"--password"`, `StringVar(&localAdmin.Password`)
	makefile := readFile(t, root, "Makefile")
	requireText(t, "Makefile", makefile, "PostgresLocalEvaluationIdentityLifecycle", "PostgresLocalAccountLifecycleCore", "PostgresLocalAdminProvisioningCLI")
	catalog := readFile(t, root, "internal/cryptoagility/catalog.go")
	requireText(t, "crypto agility catalog", catalog,
		`ID: "local-password-verification"`, "argon2id-rfc9106-evaluation-v1", "ARGON2ID", "RFC 9106",
		"localpassword verifier service", "without production or provider fallback",
	)
}

func TestLocalBrowserIdentityCompositionContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0115-explicit-local-browser-identity-composition.md")
	requireText(t, "ADR 0115", adr,
		"Explicit local browser identity composition", "Closed profile selection", "One-time browser-bound forms",
		"Bounded verification and generic failure", "without OAuth fabrication", "local_password_evaluation_v1",
		"entire local POST lifecycle", "no fallback", "not a production password profile",
	)
	contract := readFile(t, root, "internal/webaccess/local_form.go") + readFile(t, root, "internal/authintent/localmemory/memory.go")
	requireText(t, "local form contract", contract,
		"type LocalFormIntent struct", "PurposeLocalForm", "PurposeLoginBinding", "LocalFormLogin", "LocalFormActivation",
		"SelectLocalFormIntentStore", "delete(store.intents", "ModeProduction", "ErrUnavailable",
	)
	handler := readFile(t, root, "internal/webbff/local_handler.go") + readFile(t, root, "internal/webbff/handler.go") + readFile(t, root, "internal/webbff/local_identity.go")
	requireText(t, "local BFF", handler,
		"/auth/local/activate", "maximumLocalFormBytes = 4096", "application/x-www-form-urlencoded", "same-origin",
		"acquireLocalSlot", "localProvider.Authenticate", "localProvider.Activate", "establishLocalSession",
		"localProvider.ValidateSession", "LocalOrganizationID", "len(dependencies.Providers) != 0", "ModeEvaluation", `Header().Set("Referrer-Policy", "same-origin")`,
	)
	forbidText(t, "local BFF", handler, "access_token", "refresh_token", "localStorage")
	runtime := readFile(t, root, "cmd/pqcscan-web/config.go") + readFile(t, root, "cmd/pqcscan-web/runtime.go")
	requireText(t, "local web runtime", runtime,
		`webConfigSchemaVersion = "1.1.0"`, "identity_profile", "local_password_evaluation_v1", "oidc_authorization_code_pkce_v1",
		"zeroOIDC", "zeroGovernance", "LocalIdentity.OrganizationID != config.ControlPlane.OrganizationID",
		"localpassword.New", "localintentmemory.New", "config.IdentityProfile == oidcIdentityProfile",
	)
	tests := readFile(t, root, "internal/webbff/local_handler_test.go") + readFile(t, root, "cmd/pqcscan-web/postgres_integration_test.go") + readFile(t, root, "web/tooling/qualify-local-login.mjs")
	requireText(t, "local browser tests", tests,
		"TestLocalPasswordWorkIsConcurrencyBounded", "TestLocalProfileProductionAndAdapterMixingClose",
		"TestPostgresLocalPQCScanWebLifecycle", "password login", "restart session", "qualifyLocalLoginBrowser",
		"request.allHeaders", "formCookiePresent", `metadata.origin !== origin`, `httpStatus: response.status()`,
	)
	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V81.html")
	requireText(t, "Current Architecture V81", architecture,
		"Architecture status legend", "Green border", "Yellow border", "Gray border",
		"Legend colors describe implementation status, not RED/YELLOW/GREEN cryptographic posture", "PQC-043C1C",
	)
}

func TestLocalAdministratorLifecycleCoreContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0116-local-administrator-lifecycle-core.md")
	requireText(t, "ADR 0116", adr,
		"Local administrator lifecycle core", "Deliberate C1C decomposition", "Versioned lifecycle states",
		"One-use recovery authority", "Password change", "Final-active-administrator protection",
		"Recovery initiation is not exposed", "REMOVED", "column-level UPDATE only",
	)
	migration := readFile(t, root, "internal/storage/postgres/migrations/030_local_identity_lifecycle.sql")
	requireText(t, "migration 030", migration,
		"lifecycle_version", "RECOVERY_PENDING", "REMOVED", "local-recovery", "recovery_failures BETWEEN 0 AND 10",
		"GRANT UPDATE (revocation_version)", "verifier_digest IS NULL", "removed_at",
	)
	forbidText(t, "migration 030", strings.ToLower(migration), "recovery_bearer", "plaintext_password", "password_body", "token_value")
	core := readFile(t, root, "internal/identityprovider/localpassword/types.go") + readFile(t, root, "internal/identityprovider/localpassword/provider.go") +
		readFile(t, root, "internal/storage/postgres/local_password.go")
	requireText(t, "local lifecycle core", core,
		"RecoveryProvisionRequest", "PasswordChangeRequest", "LifecycleDisable", "LifecycleRemove", "AccountStatus",
		"BeginRecovery", "CompleteRecovery", "ChangePassword", "ApplyLifecycle", "lockActiveLocalAdministrators",
		"credential_version=credential_version+1", "revocation_version=revocation_version+1", "final active administrator",
	)
	cli := readFile(t, root, "cmd/pqcscan-db/main.go")
	requireText(t, "local lifecycle CLI", cli,
		"local-admin-status", "disable-local-admin", "remove-local-admin", "expected-version",
		"Local evaluation administrator lifecycle update completed",
	)
	forbidText(t, "local lifecycle CLI", cli, `"--password"`)
	tests := readFile(t, root, "internal/storage/postgres/local_password_integration_test.go") + readFile(t, root, "cmd/pqcscan-db/postgres_integration_test.go")
	requireText(t, "local lifecycle tests", tests,
		"TestPostgresLocalAccountLifecycleCore", "recovery replay", "disabled account session remains valid",
		"concurrent disable winners", "removed verifier rows", "final administrator disable",
	)
	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V82.html")
	requireText(t, "Current Architecture V82", architecture,
		"Architecture status legend", "Green border", "Yellow border", "Gray border",
		"Legend colors describe implementation status, not RED/YELLOW/GREEN cryptographic posture", "PQC-043C1C2",
	)
}

func TestLocalBrowserPasswordChangeAndRecoveryContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0118-browser-password-change-and-recovery-composition.md")
	requireText(t, "ADR 0118", adr,
		"Browser password change and one-use recovery composition", "Closed local routes and form kinds",
		"Authenticated password change and atomic session rotation", "Installer/operator-owned recovery initiation",
		"Recovery completion and fresh session", "No migration or new product cryptographic use",
		"local_password_evaluation_v1", "not production password authentication or MFA",
	)
	forms := readFile(t, root, "internal/webaccess/local_form.go") + readFile(t, root, "internal/authintent/localmemory/memory.go")
	requireText(t, "local lifecycle form contracts", forms,
		"LocalFormPasswordChange", "LocalFormRecovery", "SessionKey", "ExpectedCredentialVersion",
		"ExpectedLifecycleVersion", "validLocalFormKind", "validKind",
	)
	handler := readFile(t, root, "internal/webbff/local_handler.go") + readFile(t, root, "internal/webbff/handler.go") + readFile(t, root, "internal/webbff/local_identity.go")
	requireText(t, "local lifecycle BFF", handler,
		"/auth/local/password", "/auth/local/recover", "validateSessionCSRF", "localAccountStatus",
		"localpassword.PasswordsEqual", "localProvider.ChangePassword", "localProvider.CompleteRecovery",
		"rotateLocalSession", "sessions.Rotate", "maximumLocalFormBytes", "acquireLocalSlot",
	)
	forbidText(t, "local lifecycle BFF", handler, "access_token", "refresh_token", "localStorage")
	cli := readFile(t, root, "cmd/pqcscan-db/main.go")
	requireText(t, "local recovery CLI", cli,
		"begin-local-admin-recovery", "recovery-output", "IssueCorrelation(webaccess.PurposeLocalRecovery)",
		"writeRecoveryFile", "os.O_EXCL", "Local evaluation administrator recovery is provisioned",
	)
	forbidText(t, "local recovery CLI", cli, `"--password"`, "recovery-token-output")
	tests := readFile(t, root, "internal/webbff/local_handler_test.go") + readFile(t, root, "cmd/pqcscan-db/postgres_integration_test.go") +
		readFile(t, root, "cmd/pqcscan-web/postgres_integration_test.go") + readFile(t, root, "web/tooling/qualify-local-lifecycle.mjs")
	requireText(t, "local lifecycle qualification", tests,
		"TestLocalPasswordChangeRotatesSessionAndClosesReplay", "TestLocalPasswordChangeRequiresCSRFAndExactSessionBinding",
		"TestLocalRecoveryCreatesFreshSessionAndRejectsMismatch", "begin-local-admin-recovery", "pre-recovery session",
		"password-change", "recovery", "sessionCookiePresent", "csrfCookiePresent", "password-change browser request lacks authenticated cookies",
	)
	operations := readFile(t, root, "docs/LOCAL_IDENTITY_OPERATIONS.md")
	requireText(t, "local identity operations", operations,
		"begin-local-admin-recovery", "/auth/local/password", "/auth/local/recover", "previous cookie fails immediately",
		"delete it immediately after successful recovery", "qualify-local-lifecycle.mjs",
	)
	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V84.html")
	requireText(t, "Current Architecture V84", architecture,
		"Architecture status legend", "Green border", "Yellow border", "Gray border",
		"Legend colors describe implementation status, not RED/YELLOW/GREEN cryptographic posture", "PQC-043C1C3",
	)
}

func TestGovernedPeerAdministratorContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0119-governed-peer-administrator-management.md")
	requireText(t, "ADR 0119", adr, "Governed peer-administrator management", "current-password step-up",
		"Self-disable/remove is prohibited", "Migration 031", "returned once", "Production identity, MFA")
	migration := readFile(t, root, "internal/storage/postgres/migrations/031_local_administrator_mutations.sql")
	requireText(t, "migration 031", migration, "web_local_administrator_mutations", "FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT", "REVOKE UPDATE, DELETE, TRUNCATE", "password and activation bearer bodies are forbidden")
	code := readFile(t, root, "internal/identityprovider/localpassword/administration.go") +
		readFile(t, root, "internal/storage/postgres/local_administration.go") +
		readFile(t, root, "internal/webbff/local_administration_handler.go") + readFile(t, root, "internal/webapp/handler.go")
	requireText(t, "peer administration code", code, "AdministratorMutationRequest", "ApplyAdministratorMutation",
		"ListAdministrators", "LocalAdministratorsPath", "current_password", "activation_already_issued",
		"pg_advisory_xact_lock", "webaccess.ErrConflict", `strings.HasPrefix(request.URL.Path, "/admin/")`)
	forbidText(t, "peer administration code", strings.ToLower(code), "plaintext_password", "activation_bearer", "localstorage")
	tests := readFile(t, root, "internal/storage/postgres/local_administration_integration_test.go") +
		readFile(t, root, "internal/webbff/local_handler_test.go") + readFile(t, root, "web/tooling/qualify-local-administration.mjs")
	requireText(t, "peer administration tests", tests, "TestPostgresGovernedLocalAdministratorMutations",
		"TestLocalPeerAdministratorAddDisableRemoveUI", "concurrent peer disable successes", "removedVisible",
		"sessionCookiePresent", "activation_credential")
}

func TestAdministrationShellAndLoggingBoundary(t *testing.T) {
	root := repositoryRoot(t)
	doc := readFile(t, root, "docs/ADMIN_ACTIVITY_LOGGING.md")
	adr := readFile(t, root, "docs/adr/0120-audit-activity-and-diagnostic-log-separation.md")
	requireText(t, "admin logging", doc+adr, "Security audit", "User activity", "Diagnostic logs", "Metrics/traces",
		"cannot be disabled", "ERROR", "WARN", "INFO", "DEBUG", "Passwords", "PQC-046F")
	shell := readFile(t, root, "internal/webbff/administration_shell.go") + readFile(t, root, "internal/webbff/handler.go")
	requireText(t, "admin shell", shell, "AdministrationPath", "administrationShell", "RoleOrganizationAdministrator",
		"RolePlatformOperator", "AdministrationReturnRoute", "?return_route=", "StatusSeeOther",
		"Audit and user activity", "No secret values")
}

func TestRoleScopedAdministrationStatusBoundary(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/administration/status.go") +
		readFile(t, root, "internal/webbff/administration.go") + readFile(t, root, "internal/webbff/administration_shell.go")
	requireText(t, "administration status contract", contract,
		"StatusSchemaVersion", "ORGANIZATION_ADMINISTRATION", "PLATFORM_OPERATIONS", "NOT_APPLICABLE", "UNKNOWN",
		"ReasonGovernedStateNotConnected", "AdministrationStatusPath", "AdministrationReader", "ModeProduction",
		"administrationRequestHasBody", "OrganizationID: request.OrganizationID")
	forbidText(t, "administration status contract", strings.ToLower(contract), "secret_reference", "raw_error", "private_key", "credential_body")
	schema := readFile(t, root, "docs/schema/administration-status.schema.json")
	if !json.Valid([]byte(schema)) {
		t.Fatal("administration status schema must be valid JSON")
	}
	var parsedSchema jsonschema.Schema
	if err := json.Unmarshal([]byte(schema), &parsedSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := parsedSchema.Resolve(nil); err != nil {
		t.Fatalf("administration status schema must resolve: %v", err)
	}
	docs := readFile(t, root, "docs/adr/0121-role-scoped-administration-status-projection.md") + schema
	requireText(t, "administration status docs", docs, "PQC-046B2A", "PQC-046B2B", "CONFIGURED", "HEALTHY",
		"UNKNOWN", "NOT_APPLICABLE", "Free-form", "no organization identifier", "production")
	tests := readFile(t, root, "internal/administration/status_test.go") + readFile(t, root, "internal/webbff/administration_test.go")
	requireText(t, "administration status tests", tests, "wrong tenant", "role confusion", "scope substitution",
		"chunked body status", "HTTP2StyleBodylessNavigation", "unknown-length request content was accepted",
		"evaluation reader selected in production", "secret-canary")
	harness := readFile(t, root, "internal/webbff/handler_test.go")
	requireText(t, "administration HTTP/2 harness", harness, "EnableHTTP2 = true")
}

func TestReusableLocalWebLauncherBoundary(t *testing.T) {
	root := repositoryRoot(t)
	launcher := readFile(t, root, "scripts/start-local-web.sh")
	requireText(t, "local web launcher", launcher,
		"set -Eeuo pipefail", "umask 077", ".local/manual-web", "PQC_LOCAL_WEB_API_PORT:-18080",
		"local_password_evaluation_v1", "PQC_WEB_CONTROL_PLANE_BEARER", "owned_process_running",
		"did not stop; no forced kill was used", "secp384r1", "browser-tls13-x509-v1", "clear-activation", "pbcopy <",
		"provision-local-platform-operator", "platform-activation", "clear-platform-activation", `"roles":["platform-operator"]`)
	forbidText(t, "local web launcher", launcher, "set -x", "rm -rf", "kill -KILL", "docker compose down",
		"echo $CONTROL_PLANE_TOKEN", "cat \"$ACTIVATION_FILE\"", "cat \"$PLATFORM_ACTIVATION_FILE\"")
	docs := readFile(t, root, "docs/LOCAL_WEB_DASHBOARD.md") + readFile(t, root, "docs/THREAT_MODEL.md") +
		readFile(t, root, "docs/TRACEABILITY.md")
	requireText(t, "local web launcher docs", docs, "./scripts/start-local-web.sh", "PQC-049A1", "127.0.0.1:18080",
		"0700", "0600", "evaluation-only", "never forcibly kills", "not a production deployment profile")
	tests := readFile(t, root, "scripts/start_local_web_test.go")
	requireText(t, "local web launcher tests", tests, "bash", "-n", "set -x", "rm -rf", "kill -KILL")
	crypto := readFile(t, root, "internal/cryptoagility/catalog.go") + readFile(t, root, "docs/CRYPTO_AGILITY.md") +
		readFile(t, root, "docs/adr/0122-operational-cryptographic-source-registration.md")
	requireText(t, "local web launcher crypto agility", crypto, "SchemaVersion = \"1.1.0\"", "OperationalSources",
		"scripts/start-local-web.sh", "browser-transport", "browser-tls13-x509-v1", "non-user-selectable")
}

func TestAuthoritativeOrganizationAdministrationStatusBoundary(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/storage/postgres/administration.go") + readFile(t, root, "internal/controlplane/server.go") +
		readFile(t, root, "internal/webbff/control_plane_administration_reader.go") + readFile(t, root, "internal/administration/status.go")
	requireText(t, "authoritative organization status", code, "GetOrganizationAdministrationStatus", "LevelRepeatableRead",
		"GOVERNED_CONFIGURATION_PRESENT", "NO_GOVERNED_CONFIGURATION", "/v1/administration/status",
		"RoleOrganizationAdmin", "CheckRedirect", "DisallowUnknownFields", "ReasonConfigurationPresentCheckOpen")
	forbidText(t, "authoritative organization status", strings.ToLower(code), "secret_reference", "raw_error", "customer_evidence")
	tests := readFile(t, root, "internal/storage/postgres/administration_integration_test.go") +
		readFile(t, root, "internal/webbff/control_plane_administration_reader_test.go")
	requireText(t, "authoritative organization status tests", tests, "TenantIsolated", "wrong tenant", "ReasonNoGovernedConfiguration")
}

func TestLivePlatformDependencyHealthBoundary(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/administration/status.go") + readFile(t, root, "internal/webbff/control_plane_administration_reader.go")
	requireText(t, "platform dependency health", code, "BuildPlatformStatusSnapshot", "DEPENDENCY_CHECK_BLOCKED",
		"/livez", "/readyz", "Authorization", "CheckRedirect", "1024", "RolePlatformOperator")
	tests := readFile(t, root, "internal/administration/status_test.go") + readFile(t, root, "internal/webbff/control_plane_administration_reader_test.go")
	requireText(t, "platform dependency tests", tests, "SeparatesHealthyUnavailableAndBlocked", "ScopePlatform", "operator-context")
}

func TestAuthenticatedPlatformWorkloadFreshnessBoundary(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/platformhealth/freshness.go") + readFile(t, root, "internal/administration/status.go") + readFile(t, root, "internal/storage/postgres/platform_health.go") +
		readFile(t, root, "internal/controlplane/auth.go") + readFile(t, root, "internal/controlplane/server.go") +
		readFile(t, root, "internal/webbff/control_plane_administration_reader.go")
	requireText(t, "platform workload freshness", code, "AUTHENTICATED_HEARTBEAT_FRESH", "platform-health-reader",
		"/v1/platform/component-freshness", "maximumHeartbeatAttemptEntries", "context.WithTimeout", "DisallowUnknownFields", "2049")
	forbidText(t, "platform workload freshness", strings.ToLower(code), "customer_evidence", "private_key_body", "token_value")
	migration := readFile(t, root, "internal/storage/postgres/migrations/032_platform_component_freshness.sql")
	requireText(t, "platform workload freshness migration", migration, "FORCE ROW LEVEL SECURITY", "SECURITY DEFINER",
		"SET search_path = pg_catalog", "max(heartbeat.last_seen_at)", "REVOKE ALL ON FUNCTION")
	schema := readFile(t, root, "docs/schema/platform-component-freshness.schema.json")
	if !json.Valid([]byte(schema)) {
		t.Fatal("platform component freshness schema must be valid JSON")
	}
	requireText(t, "platform workload freshness schema", schema, "platform-component-freshness-1.0.0.json", "FRESH", "STALE", "UNKNOWN", "observed_at")
	forbidText(t, "platform workload freshness schema", strings.ToLower(schema), "organization_id", "component_id", "count", "job", "evidence")
	tests := readFile(t, root, "internal/storage/postgres/platform_health_integration_test.go") +
		readFile(t, root, "internal/controlplane/server_test.go") + readFile(t, root, "internal/webbff/control_plane_administration_reader_test.go")
	requireText(t, "platform workload freshness tests", tests, "TenantWrittenAndAggregateRead", "organization admin", "secret-canary",
		"unbounded repeated heartbeat writes", "ReasonDependencyCheckBlocked")
}

func TestExplicitAdministrationPersonaAndLocalPlatformOperatorBoundary(t *testing.T) {
	root := repositoryRoot(t)
	roles := readFile(t, root, "internal/webaccess/roles.go")
	requireText(t, "platform role boundary", roles, "ScopeDeployment", "RolePlatformOperator", "len(roles) != 1")
	shell := readFile(t, root, "internal/webbff/administration_shell.go")
	requireText(t, "administration persona shell", shell, "Active administration scope", "Signed-in role",
		"Organization administrator", "Platform operator", "Workers and Collectors are deployment-wide services",
		"does not grant access to customer organization assets")
	installer := readFile(t, root, "cmd/pqcscan-db/main.go") + readFile(t, root, "internal/storage/postgres/local_identity_status.go")
	requireText(t, "local platform installer", installer, "provision-local-platform-operator", "local-identity-status",
		"RolePlatformOperator", "LocalIdentityStatusSchemaVersion", "GetLocalIdentityStatus")
	statusSchema := readFile(t, root, "docs/schema/local-identity-status.schema.json")
	if !json.Valid([]byte(statusSchema)) {
		t.Fatal("local identity status schema must be valid JSON")
	}
	requireText(t, "local identity status schema", statusSchema, "local-identity-status-1.0.0.json", "platform-operator", "organization-admin", "RECOVERY_PENDING")
	forbidText(t, "local identity status schema", strings.ToLower(statusSchema), "password", "verifier", "activation_digest", "recovery_digest", "token")
	storage := readFile(t, root, "internal/storage/postgres/local_administration.go") + readFile(t, root, "internal/storage/postgres/local_password.go")
	requireText(t, "local platform role isolation", storage, `roles_json='["organization-admin"]'::jsonb`,
		"target.Roles[0] != webaccess.RoleOrganizationAdministrator", "principal.Roles[0] != webaccess.RoleOrganizationAdministrator")
	tests := readFile(t, root, "cmd/pqcscan-db/postgres_integration_test.go") + readFile(t, root, "cmd/pqcscan-web/postgres_integration_test.go") +
		readFile(t, root, "internal/webbff/administration_test.go") + readFile(t, root, "internal/webaccess/roles_test.go")
	requireText(t, "local platform persona tests", tests, "mixed platform/customer roles accepted", "platform operator received customer portfolio",
		"organization administrator list included platform operator", "Platform operations", "Workers and Collectors are deployment-wide services")
}

func TestProductionIdentityPrivilegedAccessBootstrapAndBreakGlassGovernance(t *testing.T) {
	root := repositoryRoot(t)
	design := readFile(t, root, "docs/PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md")
	requireText(t, "production identity and privileged access design", design,
		"local_evaluation", "production_user", "production_admin", "local_managed_v1", "oidc_v1", "saml_brokered_v1",
		"ldap_v1", "active_directory_v1", "identity_provider_mfa_v1", "identity_provider_phishing_resistant_v1",
		"baseline", "enhanced", "high_assurance", "INSTALLER_BOOTSTRAP", "IDENTITY_PROVEN", "PRODUCTION_ACTIVE",
		"EMERGENCY_ADMIN", "PENDING_APPROVAL", "RECOVERY_COMPLETED", "No production-to-evaluation fallback",
		"PQC-043C2A1", "PQC-043C4")
	forbidText(t, "production identity and privileged access design", strings.ToLower(design),
		"first browser becomes", "automatic fallback to local", "network location grants authority")
	adrs := readFile(t, root, "docs/adr/0127-network-enforced-privileged-administration-profiles.md") +
		readFile(t, root, "docs/adr/0128-installer-bootstrap-and-atomic-production-identity-activation.md") +
		readFile(t, root, "docs/adr/0129-optional-production-identity-and-assurance-profiles.md") +
		readFile(t, root, "docs/adr/0130-emergency-administrative-recovery-and-break-glass.md")
	requireText(t, "production identity governance ADRs", adrs, "privileged mutation handlers", "real identity proof",
		"External infrastructure is optional", "lower-assurance/non-phishing-resistant", "dual control", "No production emergency principal")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "production identity governance status", status, "installation bootstrap is private-administration-only and managed-local",
		"Approved managed-local bootstrap custody plus separated production user/admin listeners", "PQC-043C2A1", "evaluation password adapter remains separate")
}

func TestGroupFirstProductionAdministratorAuthorityGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/adminauthority/authority.go")
	requireText(t, "administrator group contract", contract,
		`BuiltInGroupID     = "organization-administrators"`, `LocalProviderID    = "local-managed"`,
		`SourceLocalMembership`, `SourceExternalProviderGroup`, `GroupStaged`, `GroupActive`,
		`MembershipActive`, `MembershipRemoved`, `ExpectedGroupVersion`, `ExpectedMembershipVersion`,
		`RoleOrganizationAdministrator`, `DefensiveCopy`, `request.Source.Kind != SourceLocalMembership`)
	store := readFile(t, root, "internal/storage/postgres/administrator_groups.go")
	requireText(t, "administrator group persistence", store,
		"StageAdministratorGroup", "ApplyAdministratorMembership", "ResolveAdministratorGroupPrincipal",
		"pg_advisory_xact_lock", "request.ActorKind != adminauthority.ActorInstaller",
		"request.ActorKind != adminauthority.ActorAdministrator", "revocation_version=revocation_version+1",
		"if active <= 1", "jsonEquivalent", "roles stored on the account")
	migrations := readFile(t, root, "internal/storage/postgres/migrations/044_administrator_group_authority.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/045_administrator_group_admin_cleanup.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/046_administrator_group_text_canonicalization.sql")
	requireText(t, "administrator group migrations", migrations,
		"FORCE ROW LEVEL SECURITY", "web_administrator_groups", "web_administrator_group_memberships",
		"web_administrator_group_receipts", "LOCAL_MEMBERSHIP", "EXTERNAL_PROVIDER_GROUP",
		"GRANT UPDATE (version,membership_version,updated_at)", "current_user = 'pqcscan_app'",
		"separately governed database administrator", "external_group_id = btrim(external_group_id)")
	forbidText(t, "administrator group migrations", strings.ToLower(migrations),
		"password_body", "plaintext_password", "activation_bearer", "private_key", "security definer")
	design := readFile(t, root, "docs/adr/0154-group-first-production-administrator-authority.md")
	requireText(t, "administrator group ADR", design, "installer", "Group-first", "display names", "final-member",
		"installer staging accepts only `LOCAL_MEMBERSHIP`", "Later external-provider enablement must use current administrator authority",
		"Break glass remains a separate actor")
}

func TestImmutableStagedIdentityProofGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/identityproof/proof.go")
	requireText(t, "identity proof contract", contract,
		"MaximumProofTTL", "PROVIDER_CONFIGURATION", "AUTHENTICATION", "ADMINISTRATOR_GROUP", "ASSURANCE",
		"RECOVERY_READINESS", "LOCAL_PEER_ADMINISTRATOR_V1", "StageConfigurationRequest", "LocalManagedRequest",
		"RecoveryAccountID", "RecoverySubject", "ProveStaged", "ValidateForActivation", "RevocationOperator")
	local := readFile(t, root, "internal/identityprovider/localmanaged/provider.go") +
		readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	requireText(t, "staged local authentication", local, "ProveStaged", "ProveStagedManagedAccount",
		"principal.State != localmanaged.AccountStaged", "staged_authentication_proven", `"session_issued": false`)
	store := readFile(t, root, "internal/storage/postgres/identity_proofs.go")
	requireText(t, "identity proof persistence", store, "StageIdentityConfiguration", "ResolveStagedIdentityConfiguration",
		"RecordIdentityProofSet", "ResolveStagedAdministratorProof", "LoadIdentityProofSet", "RevokeIdentityProofSet",
		"pg_advisory_xact_lock", "sql.LevelReadCommitted", "loadManagedPrincipalByAccount", "RecoveryAccountID",
		"RecoveryEligibleMembers", "proofSetsEqual")
	migrations := ""
	for _, version := range []string{"047_staged_identity_proof_receipts.sql", "048_identity_proof_database_authority.sql",
		"049_identity_proof_peer_control.sql", "050_staged_identity_configuration_authority.sql",
		"051_versioned_staged_identity_configurations.sql", "052_staged_configuration_monotonicity.sql",
		"053_identity_proof_request_schemas.sql", "054_portable_exact_json_object_keys.sql"} {
		migrations += readFile(t, root, "internal/storage/postgres/migrations/"+version)
	}
	requireText(t, "identity proof migrations", migrations, "FORCE ROW LEVEL SECURITY", "web_staged_identity_configurations",
		"web_identity_proof_sets", "web_identity_proof_receipts", "web_identity_proof_revocations",
		"DEFERRABLE INITIALLY DEFERRED", "identity proof recovery readiness is insufficient",
		"recovery_account_id", "recovery_application_subject", "pqcscan_require_staged_identity_configuration",
		"SELECT max(latest.provider_config_version)", "pqcscan_require_next_staged_identity_configuration",
		"pqcscan_jsonb_has_exact_keys", "rejects missing, extra and nested top-level authority fields",
		"REVOKE UPDATE, DELETE, TRUNCATE")
	forbidText(t, "identity proof schema", strings.ToLower(readFile(t, root,
		"internal/storage/postgres/migrations/047_staged_identity_proof_receipts.sql")),
		"password_body", "plaintext_password", "access_token", "id_token", "saml_assertion", "recovery_bearer", "private_key")
	adr := readFile(t, root, "docs/adr/0155-immutable-staged-identity-proof-receipts.md")
	requireText(t, "identity proof ADR", adr, "distinct recovery account", "issues no session", "maximum ten-minute expiry",
		"must not silently reuse this two-credential bootstrap requirement", "No production activation")
}

func TestAtomicManagedLocalProductionActivationGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/identityactivation/activation.go")
	requireText(t, "identity activation contract", contract, "MaximumBootstrapTTL", "BootstrapActive", "BootstrapConsumed",
		"PurposeLocalActivation", "ActivationRequest", "ValidateActivationExpectation", "ExpectedBootstrapVersion",
		"ValidateResult", "RecoveryAccountID")
	store := readFile(t, root, "internal/storage/postgres/identity_activation.go") +
		readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	requireText(t, "identity activation persistence", store, "ProvisionProductionBootstrap", "ActivateProductionIdentity",
		"ResolveProductionIdentityContract", "pg_advisory_xact_lock", "MatchCorrelation", "ValidateForActivation",
		"revalidateProofAuthority", "activateExactIdentityRows", "BootstrapConsumed", "production_identity.activated",
		"applyActiveManagedGroupAuthority")
	migrations := readFile(t, root, "internal/storage/postgres/migrations/055_atomic_production_identity_activation.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/056_activation_receipt_atomicity.sql")
	requireText(t, "identity activation migrations", migrations, "web_production_bootstrap_authorities",
		"web_production_identity_activations", "opaque-random-sha3-384-v1", "local-activation",
		"PRODUCTION_ACTIVE", "CONSUMED", "FORCE ROW LEVEL SECURITY", "pqcscan_validate_identity_activation_receipt",
		"DEFERRABLE INITIALLY DEFERRED", "production identity activation receipt is required",
		"active configuration or consumed bootstrap without one immutable activation receipt")
	forbidText(t, "identity activation schema", strings.ToLower(migrations),
		"bootstrap_bearer", "password_body", "access_token", "id_token", "private_key", "security definer")
	adr := readFile(t, root, "docs/adr/0156-atomic-managed-local-production-activation.md")
	requireText(t, "identity activation ADR", adr, "one lifetime installer bootstrap authority", "all-or-none",
		"Additional group members remain STAGED", "No production listener exists", "Restarts cannot reopen setup")
}

func TestPrivateBrowserProductionActivationGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/identityactivation/activation.go")
	requireText(t, "private activation authority", contract, "PrivateBrowserAuthority", "Bind",
		"The browser supplies only the installer", "ValidatePrivateBrowserAuthority")
	handler := readFile(t, root, "internal/webbff/production_identity_activation_handler.go")
	requireText(t, "private activation handler", handler, "ProductionIdentityActivationPath",
		`/setup/production-identity/activate`, `activation_token`, "application/x-www-form-urlencoded",
		"Sec-Fetch-Site", "same-origin", "maximumLocalFormBytes", "StatusNoContent", "result.Replayed")
	runtime := readFile(t, root, "internal/identityactivationruntime/composition.go")
	requireText(t, "private activation runtime", runtime, "requireSetupRoute", "RouteSetup", "Bind",
		"ActivateProductionIdentity", "process mutex", "PostgreSQL remains the cross-process")
	tests := readFile(t, root, "internal/identityactivationruntime/composition_integration_test.go") +
		readFile(t, root, "internal/webbff/production_identity_activation_browser_integration_test.go") +
		readFile(t, root, "web/tooling/qualify-production-activation.mjs")
	requireText(t, "private activation qualification", tests, "PrivateActivationRotationAndRecoveryLifecycle",
		"wrong bootstrap", "stale proof", "concurrent activation", "restart reopened", "installer became account",
		"rotate-primary-out", "remove-final-recovery", "recovery capability remained", "old primary password survived",
		`"activation":204`, `"replay":401`, "publicDenied")
	adr := readFile(t, root, "docs/adr/0157-private-browser-production-activation-qualification.md")
	requireText(t, "private activation ADR", adr, "only form field is `activation_token`", "never echoed",
		"Real Chrome", "installer is not an account/runtime dependency", "not production qualified")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "private activation gates", makefile, "test-production-activation-browser",
		"PrivateActivationRotationAndRecoveryLifecycle")
}

func TestClosedProductionIdentityProfileContract(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/identityprofile/contract.go")
	requireText(t, "production identity profile contract", code,
		"SchemaVersion", "MaximumContractBytes", "local_evaluation", "production_user", "production_admin",
		"local_password_evaluation_v1", "local_managed_v1", "oidc_v1", "saml_brokered_v1", "ldap_v1", "active_directory_v1",
		"identity_provider_mfa_v1", "identity_provider_phishing_resistant_v1", "baseline", "enhanced", "high_assurance",
		"EVALUATION_ACTIVE", "INSTALLER_BOOTSTRAP", "IDENTITY_STAGED", "IDENTITY_PROVEN", "PRODUCTION_ACTIVE",
		"DisallowUnknownFields", "ValidateTransition", "ValidateProductionProviderProfile", "AllowedRouteClasses",
		"bootstrap staging requires managed-local administration", "RouteAdminMutation", "RouteUserRead", "DefensiveCopy")
	forbidText(t, "production identity profile contract", strings.ToLower(code),
		"password string", "client_secret", "token_value", "organizationid", "network_cidr", "endpoint_url")
	schema := readFile(t, root, "docs/schema/production-identity-profile.schema.json")
	if !json.Valid([]byte(schema)) {
		t.Fatal("production identity profile schema must be valid JSON")
	}
	requireText(t, "production identity profile schema", schema, "production-identity-profile-1.1.0.json",
		"additionalProperties", "local_managed_v1", "identity_provider_mfa_v1",
		"identity_provider_phishing_resistant_v1", "high_assurance", "INSTALLER_BOOTSTRAP",
		`"activation_state": {"enum": ["IDENTITY_STAGED", "IDENTITY_PROVEN"]}`, `"deployment_profile": {"const": "production_admin"}`)
	tests := readFile(t, root, "internal/identityprofile/contract_test.go")
	requireText(t, "production identity profile tests", tests, "OptionalProductionIdentityAndAssuranceProfiles",
		"IdentityProviderOwnsMFAAndDirectProvidersRemainBaseline",
		"BootstrapIsManagedLocalAndExternalProvidersAreLaterOnly",
		"RejectsDowngradeMixedAndContradictoryProfiles", "BootstrapTransitionIsAdjacentImmutableAndIdempotent",
		"PublicProfileCannotRegisterAdminMutations", "StrictParserBoundsUnknownFieldsTrailingDataAndSecrets",
		"CatalogIsCanonicalAndDefensivelyCopied", "FuzzParseContract")
	adr := readFile(t, root, "docs/adr/0131-closed-production-identity-profile-contract.md")
	requireText(t, "ADR 0131", adr, "Accepted and implemented", "pure contract foundation", "No production external-provider listener")
	alignment := readFile(t, root, "docs/adr/0164-separate-install-bootstrap-from-provider-enablement.md")
	requireText(t, "ADR 0164", alignment,
		"Separate installation bootstrap from later identity-provider enablement",
		"Installation bootstrap is identity-provider-neutral", "One authenticated administrator is sufficient by default",
		"Atomic provider enablement or cutover is distinct from bootstrap activation",
		"not a universal provider-enablement requirement", "Provider management is API-first and UI-consumable",
		"The public user plane exposes no privileged provider mutation", "never accepted, returned or logged by the UI or generic administration API",
		"PQC-043C2B3")
}

func TestProductionManagedLocalPasswordFoundation(t *testing.T) {
	root := repositoryRoot(t)
	types := readFile(t, root, "internal/identityprovider/localmanaged/types.go")
	service := readFile(t, root, "internal/identityprovider/localmanaged/service.go")
	blocklist := readFile(t, root, "internal/identityprovider/localmanaged/blocklist.go")
	requireText(t, "production local password contract", types+service+blocklist,
		"argon2id-rfc9106-production-v1", "nist-sp800-63b-4-single-factor-v1", "normalized-exact-blocklist-v1",
		"MinimumPasswordRunes = 15", "MaximumPasswordRunes = 128", "VerifierMemoryKiB", "64 * 1024",
		"VerifierIterations", "VerifierParallelism", "MaximumConcurrentVerifications", "CanonicalBlocklistDigest",
		"SHA3_384", "NewBlocklistSnapshot", "NewService", "argon2.IDKey", "subtle.ConstantTimeCompare", "Destroy")
	forbidText(t, "production local password contract", strings.ToLower(types+service+blocklist),
		"local-password-evaluation", "password string", "default password", "automatic fallback")
	tests := readFile(t, root, "internal/identityprovider/localmanaged/service_test.go")
	requireText(t, "production local password tests", tests,
		"ProductionVerifierIsDistinctStrictAndRedacted", "PasswordPolicyUsesLengthUnicodeAndExactBlocklistWithoutCompositionRules",
		"BlocklistSnapshotIsCanonicalBoundedAndDefensive", "ConcurrencyCeilingAndCancellationCloseBeforeArgon2", "FuzzPasswordConstruction")
	adr := readFile(t, root, "docs/adr/0132-production-managed-local-password-foundation.md")
	requireText(t, "ADR 0132", adr, "Accepted and implemented", "does not import, wrap, rename or fall back",
		"not yet connected to production persistence", "PQC-043C2A2B")
}

func TestProductionLocalAccountPersistenceAndAuthenticationFoundation(t *testing.T) {
	root := repositoryRoot(t)
	provider := readFile(t, root, "internal/identityprovider/localmanaged/provider.go")
	store := readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/033_production_local_identity_foundation.sql")
	hardening := readFile(t, root, "internal/storage/postgres/migrations/034_production_local_identity_least_privilege.sql")
	requireText(t, "production local identity persistence", provider+store+migration+hardening,
		"StageManagedAccount", "AuthenticateManagedAccount", "ResolveManagedSession", "ValidateManagedSession",
		"web_production_local_accounts", "web_production_local_principals", "web_production_local_login_sources",
		"FORCE ROW LEVEL SECURITY", "argon2id-rfc9106-production-v1", "STAGED", "ACTIVE",
		"managedAccountFailureLimit = 5", "managedSourceFailureLimit  = 20", "production_local_identity.authenticated",
		"DROP CONSTRAINT IF EXISTS web_production_local_accounts_account_id_key", "REVOKE UPDATE", "GRANT UPDATE")
	forbidText(t, "production local identity persistence", strings.ToLower(provider+store+migration+hardening),
		"plaintext_password", "local-password-evaluation", "automatic fallback", "first browser becomes")
	integration := readFile(t, root, "internal/storage/postgres/production_local_identity_integration_test.go")
	requireText(t, "production local identity integration", integration,
		"PostgresProductionLocalIdentityFoundation", "staged account authenticated", "forced RLS without tenant",
		"production identity persisted password or evaluation verifier material", "blocked account authenticated", "ValidateSession")
	adr := readFile(t, root, "docs/adr/0133-production-local-account-persistence-and-authentication.md")
	requireText(t, "ADR 0133", adr, "Accepted and implemented", "no application transition to `ACTIVE`",
		"database administrator only", "PQC-043C2A2B2")
}

func TestProductionLocalLifecycleAndRevocation(t *testing.T) {
	root := repositoryRoot(t)
	types := readFile(t, root, "internal/identityprovider/localmanaged/types.go")
	provider := readFile(t, root, "internal/identityprovider/localmanaged/provider.go")
	store := readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/035_production_local_lifecycle.sql")
	requireText(t, "production local lifecycle", types+provider+store+migration,
		"LifecycleDisable", "LifecycleRemove", "ExpectedActorCredentialVersion", "ExpectedActorLifecycleVersion",
		"ExpectedActorRevocationVersion", "ExpectedTargetLifecycleVersion", "ApplyManagedLifecycle",
		"web_production_local_lifecycle_receipts", "pg_advisory_xact_lock", "lockActiveManagedAdministrators",
		"final active administrator", "credential_version=credential_version+1", "revocation_version=revocation_version+1",
		"verifier_profile=NULL", "production_local_identity.disabled", "production_local_identity.removed",
		"FORCE ROW LEVEL SECURITY", "REVOKE UPDATE, DELETE")
	forbidText(t, "production local lifecycle", strings.ToLower(types+provider+store+migration),
		"password_body", "recovery_bearer", "automatic re-enable", "browser supplied actor")
	integration := readFile(t, root, "internal/storage/postgres/production_local_identity_integration_test.go")
	requireText(t, "production local lifecycle integration", integration,
		"PostgresProductionLocalLifecycle", "changed request replay", "disabled session remained valid",
		"removed verifier erased", "concurrent final-admin protection", "lifecycle receipt contains password material")
	adr := readFile(t, root, "docs/adr/0134-production-local-lifecycle-and-revocation.md")
	requireText(t, "ADR 0134", adr, "Accepted and implemented", "Self-mutation is denied",
		"final active administrator", "PQC-043C2A2B2B")
}

func TestProductionLocalPasswordChange(t *testing.T) {
	root := repositoryRoot(t)
	types := readFile(t, root, "internal/identityprovider/localmanaged/types.go")
	provider := readFile(t, root, "internal/identityprovider/localmanaged/provider.go")
	store := readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/036_production_local_password_change.sql")
	requireText(t, "production local password change", types+provider+store+migration,
		"PasswordChangeRequest", "CurrentPassword", "NewPassword", `json:"-"`, "PurposeLocalForm",
		"LookupManagedPasswordChange", "ChangeManagedPassword", "ErrPasswordReused", "verifyCurrent", "verifyNew",
		"web_production_local_credential_receipts", "UNIQUE (organization_id,intent_digest)",
		"production_local_identity.password_changed", "credential_version=credential_version+1",
		"revocation_version=revocation_version+1", "FORCE ROW LEVEL SECURITY", "REVOKE UPDATE, DELETE")
	forbidText(t, "production local password change", strings.ToLower(types+provider+store+migration),
		"plaintext_password", "password_body text", "new_password text", "automatic fallback")
	integration := readFile(t, root, "internal/storage/postgres/production_local_identity_integration_test.go")
	requireText(t, "production local password-change integration", integration,
		"password change replay", "changed password request replay", "reused password intent",
		"reused current password", "old password-change session remained valid", "newThirdPassword")
	adr := readFile(t, root, "docs/adr/0135-production-local-password-change.md")
	requireText(t, "ADR 0135", adr, "Accepted and implemented", "before screening or hashing",
		"password bodies", "PQC-043C2A2B2B2")
}

func TestProductionLocalGovernedRecovery(t *testing.T) {
	root := repositoryRoot(t)
	types := readFile(t, root, "internal/identityprovider/localmanaged/types.go")
	provider := readFile(t, root, "internal/identityprovider/localmanaged/provider.go")
	store := readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/037_production_local_recovery.sql")
	requireText(t, "production local recovery", types+provider+store+migration,
		"AccountRecoveryPending", "RecoveryTTL", "RecoveryProvisionRequest", "RecoveryCompletionRequest",
		"PurposeLocalRecovery", `json:"-"`, "BeginManagedRecovery", "CompleteManagedRecovery",
		"LookupManagedRecoveryCompletion", "recovery_failures BETWEEN 0 AND 10", "recovery_return_state",
		"web_production_local_accounts_recovery_digest_key", "web_production_local_recovery_receipts",
		"RECOVERY_BEGIN", "RECOVERY_COMPLETE", "final active administrator", "production_local_identity.recovery_begun",
		"production_local_identity.recovery_completed", "FORCE ROW LEVEL SECURITY", "REVOKE UPDATE, DELETE")
	forbidText(t, "production local recovery", strings.ToLower(types+provider+store+migration),
		"recovery_bearer text", "password_body", "email recovery", "automatic break glass")
	integration := readFile(t, root, "internal/storage/postgres/production_local_identity_integration_test.go")
	requireText(t, "production local recovery integration", integration,
		"begin recovery replay", "changed recovery begin", "pre-recovery session remained valid",
		"wrong recovery capability", "complete recovery replay", "recoveredPassword", "recovery receipts")
	adr := readFile(t, root, "docs/adr/0136-production-local-governed-recovery.md")
	requireText(t, "ADR 0136", adr, "Accepted and implemented", "not self-service", "Single-administrator recovery",
		"PQC-043C2A2C")
}

func TestProductionLocalRuntimeComposition(t *testing.T) {
	root := repositoryRoot(t)
	runtimeCode := readFile(t, root, "internal/identityprovider/localmanaged/runtime.go")
	tests := readFile(t, root, "internal/identityprovider/localmanaged/runtime_test.go")
	requireText(t, "production local runtime composition", runtimeCode+tests,
		"RuntimeSchemaVersion", "MaximumRuntimeConfigBytes", "MaximumBlocklistFileBytes", "RuntimeConfig",
		"IdentityLocalManaged", "DeploymentProductionAdmin", "DeploymentProductionUser", "filepath.IsAbs",
		"DisallowUnknownFields", "loadBlocklistFile", "os.Lstat", "os.SameFile", "Mode().Perm()&0o022",
		"CanonicalBlocklistDigest", "ComposeRuntime", "AllowedRouteClasses", "ClassProduction",
		"evaluation deployment", "oidc substitution", "changed digest", "symlink blocklist", "group/world writable")
	forbidText(t, "production local runtime composition", strings.ToLower(runtimeCode),
		"local-password-evaluation", "default blocklist", "fallback", "client_secret", "database_password")
	adr := readFile(t, root, "docs/adr/0137-production-local-runtime-composition.md")
	requireText(t, "ADR 0137", adr, "Accepted and implemented", "register HTTP handlers",
		"Windows production blocklist loading fails closed", "PQC-043C2A2C2")
}

func TestAccessPlaneAndExplicitEvaluationIdentityProfiles(t *testing.T) {
	root := repositoryRoot(t)
	planes := readFile(t, root, "internal/identityprofile/planes.go")
	planeTests := readFile(t, root, "internal/identityprofile/planes_test.go")
	profileTests := readFile(t, root, "internal/identityprofile/contract_test.go")
	requireText(t, "access-plane identity contract", planes+planeTests+profileTests,
		"AccessPlaneSchemaVersion", "PlaneAdministration", "PlaneUser", "DeploymentBindings",
		"DeploymentProductionAdmin", "DeploymentProductionUser", "DeploymentLocalEvaluation",
		"IdentityOIDC", "IdentitySAMLBrokered", "IdentityLDAP", "IdentityActiveDirectory", "IdentityLocalManaged",
		"MFAIdentityProvider", "MFAIdentityProviderPhishingResistant", "TestDeploymentBindingsAllowDifferentExplicitProvidersAcrossPlanes",
		"TestDeploymentBindingsAllowManagedLocalBaselineOnBothSeparatedPlanes",
		"duplicate administration providers", "evaluation in production set", "browser selected plane",
		"DisallowUnknownFields", "DefensiveCopy")
	forbidText(t, "access-plane identity contract", strings.ToLower(planes),
		"browser chooses provider", "automatic fallback", "link subjects automatically")
	adr := readFile(t, root, "docs/adr/0138-access-plane-and-evaluation-identity-profiles.md")
	requireText(t, "ADR 0138", adr, "Accepted and implemented", "independent axes",
		"one primary application-facing provider", "multiple upstream methods behind", "PQC-043C2A2C2")
	defaults := readFile(t, root, "docs/adr/0158-production-identity-defaults-and-idp-owned-assurance.md")
	requireText(t, "ADR 0158", defaults, "schema 1.1.0", "Managed-local is a real password-only baseline",
		"no public self-registration", "exact configured-provider authentication plus governed group/role mapping",
		"future SCIM", "never link identities automatically", "MFA execution belongs exclusively to the configured IdP",
		"stores no MFA authenticator", "Managed-local and direct LDAP/AD are baseline-only", "Schema 1.0.0", "separate origins/listeners")
	currentContract := readFile(t, root, "internal/identityprofile/contract.go") +
		readFile(t, root, "docs/schema/production-identity-profile.schema.json")
	forbidText(t, "current identity assurance contract", currentContract,
		"webauthn_v1", "totp_v1", "identity_provider_aal2_v1")
	todos := readFile(t, root, "TODOS.md")
	requireText(t, "identity defaults queue", todos, "PQC-043C2A1B", "PQC-043C2A2D1",
		"no self-registration", "exact-group external JIT", "IdP assurance validation and step-up orchestration")
}

func TestManagedLocalOrdinaryUserLifecycleGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/manageduser/user.go")
	requireText(t, "managed ordinary-user contract", contract, "MaximumInvitationTTL", "PurposeLocalUserActivation",
		"ValidateOrdinaryRoles", "RoleOrganizationAdministrator", "RolePlatformOperator", "ProvisionRequest",
		"ActivationRequest", "RevokeRequest", `json:"-"`, "IssueCorrelation", "InvitationExpired", "InvitationRevoked")
	store := readFile(t, root, "internal/storage/postgres/managed_users.go") +
		readFile(t, root, "internal/storage/postgres/production_local_identity.go")
	requireText(t, "managed ordinary-user persistence", store, "LookupManagedUserProvision", "ProvisionManagedUser", "ActivateManagedUser",
		"RevokeManagedUserInvitation", "managed-user-provision", "pg_advisory_xact_lock", "LevelReadCommitted",
		"applyActiveManagedGroupAuthority", "web_production_local_user_activation_receipts",
		"production_local_user.activated", "production_local_user.invitation_revoked")
	migration := readFile(t, root, "internal/storage/postgres/migrations/057_managed_local_ordinary_user_invitations.sql")
	requireText(t, "managed ordinary-user migration", migration, "web_production_local_user_invitations",
		"web_production_local_user_activation_receipts", "web_production_local_user_invitation_receipts",
		"local-user-activation", "FORCE ROW LEVEL SECURITY", "roles_json <@", "DEFERRABLE INITIALLY DEFERRED",
		"ordinary user activation receipt is required", "ordinary user activation receipts are immutable",
		"separately governed database administrator retains controlled tenant cleanup authority")
	forbidText(t, "managed ordinary-user migration", strings.ToLower(migration),
		"password_body", "plaintext_password", "security_question_value", "email_address", "private_key", "security definer")
	tests := readFile(t, root, "internal/storage/postgres/managed_users_integration_test.go") +
		readFile(t, root, "internal/manageduser/user_test.go")
	requireText(t, "managed ordinary-user tests", tests, "PostgresManagedLocalOrdinaryUserLifecycle",
		"wrong invitation capability", "partial invitation consumption", "concurrent activation",
		"cross-tenant provision", "competing provision", "invitation revoke replay", "revoked invitation activation",
		"old user session survived reset", "old password survived reset", "ordinary-user persistence contains canary")
	adr := readFile(t, root, "docs/adr/0159-governed-managed-local-ordinary-user-lifecycle.md")
	requireText(t, "ADR 0159", adr, "no public self-registration", "No account or verifier exists before completion",
		"Concurrent exact activation yields one first result and one replay", "explicitly revoke",
		"stored ordinary roles only if it has an immutable ordinary-user activation receipt", "no new algorithm")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "managed ordinary-user PostgreSQL gate", makefile, "PostgresManagedLocalOrdinaryUserLifecycle")
}

func TestPublicManagedLocalOrdinaryUserBrowserGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/manageduserform/form.go")
	handler := readFile(t, root, "internal/webbff/production_managed_user_handler.go") +
		readFile(t, root, "internal/manageduserruntime/composition.go")
	store := readFile(t, root, "internal/storage/postgres/managed_user_forms.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/058_managed_local_user_browser_forms.sql")
	requireText(t, "managed user form contract", contract, "KindLogin", "KindActivation", "MaximumTTL",
		"PurposeLocalForm", "PurposeLoginBinding", "Consume(context.Context")
	requireText(t, "public managed user handler", handler, "ProductionManagedUserHandler", "PlaneUser",
		"DeploymentProductionUser", "managedUserFormCookieName", "managedUserSessionCookieName",
		"managedUserCSRFCookieName", "ValidateOrdinaryRoles", "NewPublicProductionManagedUserMux",
		"X-PQCScan-CSRF", "X-Organization-ID", "X-PQCScan-Identity")
	requireText(t, "managed user form persistence", store+migration, "ManagedUserFormStore",
		"web_production_local_user_forms", "FORCE ROW LEVEL SECURITY", "GRANT UPDATE(consumed_at)",
		"pqcscan_prevent_managed_user_form_reopen", "MaximumPending", "LevelSerializable")
	forbidText(t, "managed user form persistence", strings.ToLower(migration), "password_body", "plaintext_password",
		"activation_token", "cookie_value", "username text", "security definer")
	tests := readFile(t, root, "internal/webbff/production_managed_user_handler_test.go") +
		readFile(t, root, "internal/storage/postgres/managed_user_forms_integration_test.go") +
		readFile(t, root, "internal/webbff/production_managed_user_browser_integration_test.go")
	requireText(t, "managed user browser tests", tests, "administrator public login", "private cookie accepted",
		"wrong binding", "wrong kind", "concurrent consume", "form reopen", "RealBrowserAndPublicPlaneClosure")
	adr := readFile(t, root, "docs/adr/0160-public-managed-local-user-browser-composition.md")
	requireText(t, "ADR 0160", adr, "distinct host-only Secure", "Organization-administrator and platform-operator credentials",
		"no new cryptographic algorithm", "A released public listener", "PQC-043C2B1")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "public managed user gates", makefile, "PostgresManagedLocalUserBrowserForms",
		"PostgresManagedLocalUserBrowserLifecycle", "test-production-managed-user-browser")
}

func TestFederatedIdentityProofGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/federatedproof/proof.go")
	requireText(t, "federated proof contract", contract, "MaximumProofTTL", "ConfigurationExpectation",
		"IdentityOIDC", "IdentitySAMLBrokered", "AdapterClass", "ProviderConfigDigest", "ExternalGroupID",
		"RequiredACR", "RequiredAMR", "MaximumAuthAge", "Primary", "Recovery", `json:"-"`,
		"RecoveryExternalDistinctAdministrator", "ProofProviderConfiguration", "ProofAuthentication",
		"ProofAdministratorGroup", "ProofAssurance", "ProofRecoveryReadiness", "ProofClientID",
		"SourceExternalProviderGroup", "ModeProduction", "ClassProduction")
	forbidText(t, "federated proof authority fields", strings.ToLower(contract),
		`json:"email"`, `json:"username"`, `json:"display_name"`, "automatic fallback")
	oidc := readFile(t, root, "internal/identityprovider/oidc/provider.go")
	requireText(t, "OIDC proof projection", oidc, "CompleteProof", "validateUniqueJWTClaims",
		"consumeUniqueClaimValue", `json:"acr"`, `json:"amr"`, `json:"auth_time"`, "GroupClaimName",
		"ProofClientID", "AuthenticatedAt", "IdentityOIDC", "maximumJWTClaimDepth")
	samlBroker := readFile(t, root, "internal/identityprovider/samlbroker/broker.go")
	requireText(t, "SAML broker projection", samlBroker,
		"evaluation-saml2-oidc-broker", "ProtocolSAMLBrokered", "AcceptResponse", "CompleteProof",
		"AllowIDPInitiated: false", "ValidateAudienceRestriction", "ValidateRequestID",
		"maximumXMLDepth", "maximumXMLElements", "maximumXMLAttributes", "MaximumConcurrency",
		"PurposeSAMLBrokerCode", "PersistentNameID", "BearerConfirmation", "allowedSignatureMethod",
		"rsaSHA256", "ecdsaSHA256", "strongIDPCertificate", "IdentitySAMLBrokered")
	forbidText(t, "SAML broker persistence and secret boundary", strings.ToLower(samlBroker),
		`json:"saml_response"`, `json:"assertion"`, "privatekey", "allowidpinitiated: true")
	tests := readFile(t, root, "internal/federatedproof/proof_test.go") +
		readFile(t, root, "internal/identityprovider/oidc/provider_test.go") +
		readFile(t, root, "internal/identityprovider/oidc/fuzz_test.go") +
		readFile(t, root, "internal/identityprovider/samlbroker/broker_test.go") +
		readFile(t, root, "internal/identityprovider/samlbroker/fuzz_test.go")
	requireText(t, "federated proof tests", tests, "TwoExactGovernedIdentities", "ConcurrentExactRequest",
		"RejectsRecorderAuthoritySubstitution",
		"BrokeredSAMLContractWithoutDirectSAMLParser", "production mode accepted disposable OIDC authenticator",
		"duplicate ID-token claim accepted", "proof-client-secret-canary", "proof-access-token-canary",
		"proof-refresh-token-canary", "stale authentication", "same subject", "group absent", "client",
		"FuzzValidateUniqueJWTClaims", "ProjectsValidatedSAMLThroughOneUseOIDCCode",
		"ComposesTheExistingFiveFactFederatedProof", "RejectsAssertionAndAuthoritySubstitution",
		"RejectsMalformedDuplicateAndOversizedXML", "ReplayCapacityCancellationAndConcurrentIntake",
		"GroupAndAssuranceSubstitutionCannotProduceProof", "FuzzInspectSAMLXML")
	adr := readFile(t, root, "docs/adr/0161-federated-identity-proof-and-disposable-oidc-baseline.md")
	requireText(t, "ADR 0161", adr, "two independent authorization-code ceremonies", "Email, username, display name and domain are absent",
		"production composition accepts only a production descriptor", "no new product cryptographic algorithm",
		"no direct SAML parser", "PQC-043C2B3")
	samlADR := readFile(t, root, "docs/adr/0163-disposable-saml2-oidc-broker-baseline.md")
	requireText(t, "ADR 0163", samlADR, "Disposable SAML 2.0-to-OIDC broker baseline",
		"crewjam/saml", "exclusive canonicalization", "one 256-bit opaque broker code",
		"not a deployable OIDC authorization/token server", "evaluation-only", "PQC-043C2B3", "PQC-043C2B4")
	alignment := readFile(t, root, "docs/adr/0164-separate-install-bootstrap-from-provider-enablement.md")
	requireText(t, "federated lifecycle alignment", alignment,
		"one current administrator authorizing the mutation", "one successful test identity",
		"optional second-subject", "does not accept or consume installer authority", "Test login creates no role or session authority")
	providerManagement := readFile(t, root, "internal/providermanagement/contract.go") +
		readFile(t, root, "internal/providermanagement/contract_test.go")
	requireText(t, "provider-management domain contract", providerManagement,
		"SchemaVersion", "StateDraft", "StateTested", "StateActive", "ValidateAuthority",
		"ConfigurationDigest", "TestProof", "PolicyEvidence", "RequirementFreshAssurance",
		"CreateCandidate", "RecordTest", "EnableCandidate", "TestProvider",
		"TestServiceLifecycleUsesOneGovernedDomainPath", "RejectsSecretsUnknownTrailingAndOversizedBodies",
		"RejectsWrongAuthorityTenantAndTestProjection")
	forbidText(t, "provider-management secret/body boundary", strings.ToLower(providerManagement),
		`json:"client_secret"`, `json:"password"`, `json:"private_key"`, `json:"token"`, `json:"assertion"`)
	providerADR := readFile(t, root, "docs/adr/0165-provider-management-domain-contract.md")
	requireText(t, "ADR 0165", providerADR, "Secret-free provider-management domain contract",
		"one current organization-administrator role", "one-subject minimized test proof",
		"private React/Go-BFF path", "PQC-043C2B3B")
	providerMigrations := readFile(t, root, "internal/storage/postgres/migrations/059_identity_provider_management.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/060_identity_provider_url_constraints.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/061_identity_provider_admin_cleanup.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/062_identity_provider_transition_guards.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/063_identity_provider_atomic_receipts.sql")
	providerPersistence := readFile(t, root, "internal/storage/postgres/provider_management.go") +
		readFile(t, root, "internal/storage/postgres/provider_cutover.go") +
		readFile(t, root, "internal/storage/postgres/provider_management_integration_test.go") + providerMigrations +
		readFile(t, root, "internal/storage/postgres/migrations/064_identity_provider_atomic_cutover.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/065_external_provider_transition.sql")
	requireText(t, "provider-management persistence", providerPersistence,
		"web_identity_provider_candidates", "web_identity_provider_tests", "web_identity_provider_policy_evidence",
		"web_identity_provider_receipts", "FORCE ROW LEVEL SECURITY", "requireProviderManagementAdministrator",
		"LookupTestResult", "pqcscan_require_identity_provider_test_transition", "DEFERRABLE INITIALLY DEFERRED",
		"TestPostgresIdentityProviderManagementPersistence", "assertPartialProviderTestCannotCommit",
		"web_identity_provider_bindings", "EnableCandidate", "RollbackCandidate", "revokeProviderPlaneSessions")
	requireText(t, "external provider transition", providerPersistence, "previous_source", "ReplacedCandidate",
		"RestoredCandidate", "TestPostgresIdentityProviderExternalMigration", "migrate-a-to-b", "rollback-b-to-a")
	forbidText(t, "provider-management persistent secret boundary", strings.ToLower(providerMigrations),
		"client_secret", "password_body", "private_key", "access_token", "refresh_token", "id_token", "saml_assertion")
	persistenceADR := readFile(t, root, "docs/adr/0166-forced-rls-provider-management-persistence.md")
	requireText(t, "ADR 0166", persistenceADR, "Forced-RLS provider-management persistence",
		"Migrations 059-063", "retry wall-clock time", "Direct activation is denied", "PQC-043C2B3C")
	cutoverADR := readFile(t, root, "docs/adr/0167-atomic-managed-local-provider-cutover.md")
	requireText(t, "ADR 0167", cutoverADR, "Atomic managed-local to external-provider cutover",
		"maximum thirty-minute rollback", "never runs because of provider outage", "PQC-043C2B3C2")
	routeContract := readFile(t, root, "internal/providermanagement/route.go") +
		readFile(t, root, "internal/storage/postgres/provider_route.go") +
		readFile(t, root, "internal/providermanagement/route_test.go")
	requireText(t, "active provider route resolver", routeContract, "RouteSelection", "RouteResolver",
		"ResolveActiveProviderRoute", "RouteInstalledBaseline", "RouteExternalCandidate",
		"TestRouteResolverReturnsOnlyExactCurrentProvider", "ManagedLocalRouteContainsNoFallbackConfiguration")
	routeADR := readFile(t, root, "docs/adr/0168-strict-active-provider-route-resolution.md")
	requireText(t, "ADR 0168", routeADR, "Strict active-provider route resolution",
		"never returns previous-provider data as fallback", "PQC-043C2B3C2B")
	requireText(t, "federated provider-management authority", providerManagement+providerPersistence,
		"AuthorityFederatedSession", "ActorProviderID", "ActorSession", "SessionActive",
		"ActorSessionObjectID", "federatedProviderAuthority")
	federatedAuthorityADR := readFile(t, root, "docs/adr/0169-current-federated-administrator-authority.md")
	requireText(t, "ADR 0169", federatedAuthorityADR, "Current federated administrator authority",
		"without managed-local fallback", "safe truncated session object identifier", "PQC-043C2B3C2B2")
	externalTransitionADR := readFile(t, root, "docs/adr/0170-external-provider-atomic-transition.md")
	requireText(t, "ADR 0170", externalTransitionADR, "External-provider atomic transition and rollback",
		"new exact restorable version", "Provider outage never initiates", "PQC-043C2B3D")
	privateRead := readFile(t, root, "internal/webbff/provider_management_handler.go") +
		readFile(t, root, "internal/webbff/provider_management_handler_test.go") +
		readFile(t, root, "internal/storage/postgres/provider_browser_authority.go")
	requireText(t, "private provider read API", privateRead, "ProviderManagementHandler", "AuthorizeProviderRead",
		"NewPrivateProviderManagementMux", "same-origin", "no-store", "TestPrivateProviderManagementReadHandler")
	privateReadADR := readFile(t, root, "docs/adr/0171-private-provider-read-api.md")
	requireText(t, "ADR 0171", privateReadADR, "Private provider-management read API",
		"read handler", "public muxes do not register it", "B3D2")
	bindingRead := readFile(t, root, "internal/providermanagement/binding_state.go") +
		readFile(t, root, "internal/storage/postgres/provider_binding_state.go") +
		readFile(t, root, "internal/webbff/provider_management_handler.go") +
		readFile(t, root, "web/apps/provider-admin/src/api.ts") +
		readFile(t, root, "docs/openapi/provider-admin.openapi.json")
	requireText(t, "provider binding-state read", bindingRead,
		"BindingStateSchemaVersion", "ReadProviderBindingState", "sql.LevelRepeatableRead",
		"previousProviderIsRestorable", "/admin/api/identity-provider-binding", "parseBindingState",
		"validateBindingCandidates", "getIdentityProviderBinding")
	forbidText(t, "provider binding-state safe projection", strings.ToLower(
		readFile(t, root, "internal/providermanagement/binding_state.go")+
			readFile(t, root, "internal/storage/postgres/provider_binding_state.go")),
		"client_secret", "private_key", "access_token", "refresh_token", "assertion", "credential_reference")
	providerCreateUI := readFile(t, root, "web/apps/provider-admin/src/CreateProviderForm.tsx") +
		readFile(t, root, "web/apps/provider-admin/src/api.ts") +
		readFile(t, root, "web/apps/provider-admin/src/App.test.tsx") +
		readFile(t, root, "docs/adr/0174-private-provider-administration-ui.md")
	referenceMigration := readFile(t, root, "internal/storage/postgres/migrations/068_provider_reference_kinds.sql") +
		readFile(t, root, "docs/adr/0175-versioned-provider-reference-kinds.md") +
		readFile(t, root, "internal/storage/postgres/provider_management.go")
	requireText(t, "provider Create Candidate UI", providerCreateUI,
		"CreateProviderForm", "prepareCreate", "crypto.randomUUID", "Review candidate",
		"Create inactive candidate", "No credential body field", "confirmation value stays in memory",
		"state !== \"DRAFT\"", "status === 503")
	requireText(t, "provider reference quarantine", referenceMigration,
		"reference_status", "GENERATED ALWAYS AS", "QUARANTINED", "NOT VALID",
		"reference_status='VALID'", "trust:<stable-id>:v<positive>", "custody:<stable-id>:v<positive>")
	forbidText(t, "provider reference migration", readFile(t, root, "internal/storage/postgres/migrations/068_provider_reference_kinds.sql"),
		"UPDATE web_identity_provider_candidates", "DELETE FROM web_identity_provider_candidates", "DISABLE TRIGGER")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "federated identity gate", makefile, "test-federated-identity", "./internal/federatedproof",
		"./internal/identityprovider/oidc", "./internal/identityprovider/samlbroker", "./internal/providermanagement",
		"FuzzInspectSAMLXML")
	workflow := readFile(t, root, ".github/workflows/ci.yml")
	if count := strings.Count(workflow, `go-version: "1.26.6"`); count != 3 {
		t.Errorf("CI must provision Go 1.26.6 for test, native Python and scheduled fuzz jobs; found %d pins", count)
	}
	requireText(t, "scheduled SAML fuzz gate", workflow,
		"go test ./internal/identityprovider/samlbroker -run '^$' -fuzz FuzzInspectSAMLXML -fuzztime 30s")
	todos := readFile(t, root, "TODOS.md")
	requireText(t, "federated identity queue", todos, "PQC-043C2B1", "PQC-043C2B2", "Source 0.93.0",
		"PQC-043C2B3", "strict versioned domain/API contracts first", "private admin UI", "approved automation",
		"PQC-043C2B3A", "PQC-043C2B3B", "PQC-043C2B3C", "PQC-043C2B3D", "PQC-043C2B4")
}

func TestDirectoryIdentityFoundationGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/identityprovider/directory/contract.go")
	provider := readFile(t, root, "internal/identityprovider/directory/provider.go")
	password := readFile(t, root, "internal/identityprovider/directory/password.go")
	filter := readFile(t, root, "internal/identityprovider/directory/filter.go")
	transport := readFile(t, root, "internal/identityprovider/directory/ldap_transport.go")
	integration := readFile(t, root, "internal/identityprovider/directory/openldap_integration_test.go")
	script := readFile(t, root, "scripts/test-local-openldap.sh")
	docs := readFile(t, root, "docs/DIRECTORY_IDENTITY.md")
	adr := readFile(t, root, "docs/adr/0181-provider-neutral-direct-directory-contract.md")
	wireADR := readFile(t, root, "docs/adr/0182-disposable-openldap-wire-qualification.md")
	dependencyADR := readFile(t, root, "docs/adr/0186-simple-bind-only-internal-ldap-wire-fork.md")
	wireBind := readFile(t, root, "internal/thirdparty/go-ldap-v3/bind.go")
	wireNotice := readFile(t, root, "internal/thirdparty/go-ldap-v3/PQCSCAN_NOTICE.md")
	dependencyGate := readFile(t, root, "scripts/test-directory-dependency-profile.sh")
	symbolReader := readFile(t, root, "scripts/helpers/go-symbol-list/main.go")
	symbolReaderTests := readFile(t, root, "scripts/helpers/go-symbol-list/main_test.go")
	modules := readFile(t, root, "go.mod") + readFile(t, root, "go.sum")
	crypto := readFile(t, root, "internal/cryptoagility/catalog.go")
	makefile := readFile(t, root, "Makefile")
	workflow := readFile(t, root, ".github/workflows/ci.yml")
	todos := readFile(t, root, "TODOS.md")
	requireText(t, "directory identity contract", contract,
		"IdentityLDAP", "IdentityActiveDirectory", "TransportLDAPS", "TransportStartTLS",
		"TLSProfileVersion", "StableEntryUUID", "StableObjectGUID", "StableObjectSID",
		"json:\"-\"", "OperationTimeoutSeconds", "ServiceCredentialReference")
	requireText(t, "directory identity provider", provider,
		"AdmitDirectoryAuthentication", "ServiceBind", "SearchUser", "UserBind", "FollowReferrals: false",
		"ChannelBindingVerified", "ErrInvalidCredential", "connection.Close")
	if strings.Index(provider, "AdmitDirectoryAuthentication") > strings.Index(provider, "provider.transport.Connect") {
		t.Fatal("directory connection occurs before pre-bind admission")
	}
	requireText(t, "directory password/filter safety", password+filter,
		"[REDACTED]", "Destroy", "zero(copyValue)", "serialization is forbidden", `\%02x`, "validDN")
	forbidText(t, "directory contract secret fields", strings.ToLower(contract+provider),
		"bind_password", "service_password", "password_body", "private_key", "client_secret")
	requireText(t, "directory identity documentation", docs+adr+wireADR,
		"provider-neutral", "entryUUID", "objectGUID", "SIDs", "RFC 4515", "channel binding",
		"locally qualified OpenLDAP", "No login route")
	requireText(t, "generic LDAP wire adapter", transport+integration,
		"NewLDAPTransport", "KindLDAP", "ResolveDirectoryTrust", "UseDirectoryServiceCredential",
		"maximumTrustBundleBytes", "maximumTrustAnchors", "tls.VersionTLS12", "tls.VersionTLS13",
		"NeverDerefAliases", "EnforceSizeLimit", "LDAPResultInvalidCredentials", "pwdAccountLockedTime",
		"uniqueMember", "context.AfterFunc", "request.Filter != expectedFilter", "callbackResult",
		"TestOpenLDAPEncryptedAuthentication", "TestOpenLDAPOutageFailsClosed")
	forbidText(t, "generic LDAP downgrade paths", transport, "InsecureSkipVerify", "UnauthenticatedBind", "NTLMBind", "GSSAPIBind")
	requireText(t, "disposable OpenLDAP isolation", script,
		"bitnamilegacy/openldap@sha256:966fd39ed25813890e9bd57dac56def163bbcfe64967e0bae59ab018d505bd93",
		"--internal", "--network none", "--cap-drop ALL", "no-new-privileges:true", "GOOS=linux",
		"TestOpenLDAPOutageFailsClosed", "container_id", "network_id", "rm -rf \"$work_dir\"")
	forbidText(t, "OpenLDAP host exposure", script, "--publish", "InsecureSkipVerify", "LDAP_PASSWORDS=")
	requireText(t, "directory crypto and test gate", crypto+makefile,
		"directory-identity-protocol", "directory-tls-server-auth-v1", "TLS-1.2-OR-NEWER",
		"AD-LDAP-CHANNEL-BINDING", "ECDSA-P384-SHA-384", "SHA-512-CRYPT",
		"internal/identityprovider/directory/ldap_transport.go", "scripts/test-local-openldap.sh",
		"test-directory-dependency-profile", "test-directory-identity", "test-openldap-directory")
	requireText(t, "OpenLDAP CI gate", workflow, "make test-directory-dependency-profile", "make test-openldap-directory",
		"go test ./internal/identityprovider/directory -run '^$' -fuzz FuzzTrustBundleParsing -fuzztime 30s")
	requireText(t, "simple-bind-only internal LDAP fork", wireBind+wireNotice+dependencyADR,
		"SimpleBind", "empty password not allowed", "internal/", "v3.4.14",
		"h1:D6PYdEgsaVzsXyr6w/yDC06Ria4uUhWm+Rb+er8lfAs=", "MIT license",
		"NTLM", "MD4", "GSSAPI", "no browser, tenant, target")
	forbidText(t, "internal LDAP fork forbidden implementation", wireBind,
		`"crypto/md5"`, `"golang.org/x/crypto/md4"`, `"github.com/Azure/go-ntlmssp"`,
		"func (connection *Conn) UnauthenticatedBind", "func (connection *Conn) NTLMBind",
		"func (connection *Conn) GSSAPIBind", "func (connection *Conn) DigestMD5Bind")
	forbidText(t, "removed LDAP compatibility modules", modules,
		"github.com/go-ldap/ldap/v3", "github.com/Azure/go-ntlmssp")
	requireText(t, "directory dependency release gate", dependencyGate,
		"go.mod go.sum", "go list -deps", "internal/thirdparty/go-ldap-v3",
		"linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64", "symbol_inspector")
	requireText(t, "portable directory symbol reader", symbolReader+symbolReaderTests,
		`"debug/elf"`, `"debug/pe"`, "normalizeNames", "empty symbol table",
		"unsupported executable", "go-symbol-list <binary>")
	requireText(t, "directory dependency completion records", dependencyADR+docs+todos,
		"simple-bind-only", "NTLM/MD4", "Linux", "Windows", "Samba")
}

func TestPrivateLDAPProviderCandidateGovernance(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/providermanagement/contract.go")
	persistence := readFile(t, root, "internal/storage/postgres/provider_management.go")
	migration071 := readFile(t, root, "internal/storage/postgres/migrations/071_ldap_provider_candidates.sql")
	migration072 := readFile(t, root, "internal/storage/postgres/migrations/072_directory_provider_schema_version.sql")
	openAPI := readFile(t, root, "docs/openapi/provider-admin.openapi.json")
	form := readFile(t, root, "web/apps/provider-admin/src/CreateProviderForm.tsx")
	client := readFile(t, root, "web/apps/provider-admin/src/api.ts")
	testControl := readFile(t, root, "web/apps/provider-admin/src/TestProviderButton.tsx")
	webPackage := readFile(t, root, "web/package.json")
	webLock := readFile(t, root, "web/package-lock.json")
	adr := readFile(t, root, "docs/adr/0183-private-directory-provider-candidate-ui.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "LDAP candidate domain", contract,
		"DirectoryConfiguration", "directoryidentity.SchemaVersion", "IdentityLDAP",
		"CredentialReference == \"\"", "ValidateStableIdentifier", "IdentityProfile != identityprofile.IdentityLDAP")
	requireText(t, "LDAP candidate persistence", persistence+migration071+migration072,
		"directory_schema_version", "directory_endpoint", "directory_transport_mode", "directory_tls_profile",
		"directory_stable_id_kind", "web_identity_provider_candidates")
	requireText(t, "LDAP candidate database closure", migration071+migration072,
		"web_identity_provider_candidates_profile_shape_check", "identity_profile='ldap_v1'",
		"directory_schema_version='1.0.0'", "Active Directory remains unavailable")
	requireText(t, "LDAP candidate private UI", openAPI+form+client+testControl,
		"DirectoryConfiguration", "ldap_v1", "LDAP over LDAPS / StartTLS",
		"Active Directory — adapter qualification pending", "disabled", "No credential body field",
		"credential_reference", "directory-tls-server-auth-v1", "Test LDAP connection")
	forbidText(t, "LDAP candidate credential bodies", contract+persistence+migration071+migration072+openAPI,
		"bind_password", "user_password", "password_body", "private_key_body")
	requireText(t, "LDAP candidate status", adr+status,
		"inactive-candidate", "migrations 071/072", "Active Directory", "separate evaluation user/private-administrator LDAP form/session/logout muxes")
	requireText(t, "patched OpenAPI YAML parser", webPackage+webLock,
		`"js-yaml": "4.3.2"`, `"node_modules/js-yaml"`, `"version": "4.3.2"`)
}

func TestPrivateLDAPCandidateTestGovernance(t *testing.T) {
	root := repositoryRoot(t)
	flow := readFile(t, root, "internal/directorytestflow/flow.go")
	form := readFile(t, root, "internal/directorytestflow/form.go")
	handler := readFile(t, root, "internal/webbff/directory_provider_test_handler.go")
	store := readFile(t, root, "internal/storage/postgres/directory_provider_test.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/073_directory_provider_test_proofs.sql")
	claimGuard := readFile(t, root, "internal/storage/postgres/migrations/074_directory_provider_test_claim_guards.sql")
	providerStore := readFile(t, root, "internal/storage/postgres/provider_browser_mutations.go")
	ui := readFile(t, root, "web/apps/provider-admin/src/TestProviderButton.tsx") + readFile(t, root, "web/apps/provider-admin/src/api.ts") +
		readFile(t, root, "web/apps/provider-admin/src/ProviderTransitionControls.tsx")
	adr := readFile(t, root, "docs/adr/0184-private-ldap-candidate-test-ceremony.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "directory test memory boundary", flow+form+handler,
		"MaximumFormBytes = 4096", "directory.NewPassword", "submission.Destroy", "defer clear(body)",
		"DigestAuthenticationSource", "PurposeProviderMutation", "ClaimDirectoryProviderTest", "CompleteDirectoryProviderTest",
		"ErrAuthenticationFailed", "DirectoryStableIDKind", "DirectoryGroupIDKind")
	requireText(t, "directory test persistence", store+migration+claimGuard,
		"web_directory_provider_test_attempts", "FORCE ROW LEVEL SECURITY", "identity_profile='ldap_v1'",
		"amr_json='[\"pwd\"]'::jsonb", "pqcscan_require_directory_provider_test_completion",
		"pqcscan_require_directory_provider_test_claim", "REVOKE INSERT ON web_directory_provider_test_attempts",
		"DEFERRABLE INITIALLY DEFERRED", "identity_provider.directory_test_claimed")
	requireText(t, "directory test bypass and activation closure", providerStore+ui+adr+status,
		"candidate.Configuration.IdentityProfile == identityprofile.IdentityLDAP", "Test LDAP connection",
		"exact provider version cannot be enabled", "Generic TEST execution", "provider-route-resolved LDAP login/session")
	forbidText(t, "directory test durable credential fields", strings.ToLower(migration+claimGuard+store),
		"login text", "password text", "password_body", "raw_peer_address", "directory_response_json")
}

func TestDirectoryLoginSessionFoundationGovernance(t *testing.T) {
	root := repositoryRoot(t)
	runtime := readFile(t, root, "internal/directorylogin/runtime.go")
	form := readFile(t, root, "internal/directorylogin/form.go")
	handler := readFile(t, root, "internal/webbff/directory_login_handler.go")
	route := readFile(t, root, "internal/providermanagement/route.go")
	store := readFile(t, root, "internal/storage/postgres/store.go") + readFile(t, root, "internal/storage/postgres/provider_cutover.go")
	openAPI := readFile(t, root, "docs/openapi/directory-login.openapi.json")
	script := readFile(t, root, "scripts/test-local-openldap.sh")
	adr := readFile(t, root, "docs/adr/0185-provider-routed-ldap-login-session-foundation.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "directory login runtime", runtime,
		"DirectoryProviderConfigurationForRoute", "ResolveDirectoryAuthenticator", "ResolveDirectoryPrincipal",
		"ResolveDirectorySession", "SessionCustodyAdapter", "PurposeSession", "PurposeCSRF",
		"RoleOrganizationAdministrator", "RolePlatformOperator", "AuthenticateSession", "RevocationSecurity")
	requireText(t, "directory login plane and form boundary", form+handler+openAPI,
		"MaximumLoginFormBytes = 4096", "directory.NewPassword", "defer clear(body)",
		"/auth/ldap/login", "/admin/auth/ldap/login", "__Host-pqcscan-", "SameSiteStrictMode",
		"NewEvaluationDirectoryUserMux", "NewPrivateEvaluationDirectoryAdministrationMux",
		"ExpectedProviderVersion", "ExpectedBindingVersion", "ExpectedConfigurationDigest",
		"Origin", "Sec-Fetch-Site", "X-PQCScan-CSRF")
	requireText(t, "directory runtime capability", route+store,
		"RuntimeCapabilitySchemaVersion", "directory-login-session-v1", "MaximumRuntimeCapabilityAge",
		"RuntimeCapabilitySource", "NewWithProviderRuntimeCapabilities", "providerRuntimeCapabilities == nil",
		"ValidateRuntimeCapabilityForCandidate")
	requireText(t, "directory login local evidence", script+adr+status,
		"TestOpenLDAPRouteLoginCreatesAndRevalidatesMinimizedSession", "separate evaluation user/private-administrator LDAP form/session/logout muxes",
		"ordinary store", "React activation", "NTLM/MD4")
	forbidText(t, "directory login durable credential fields", strings.ToLower(runtime+route+store),
		`json:"password"`, "password_body", "login_name text", "directory_response_json", "fallbackprovider")
}

func TestUniversalProviderRuntimeCapabilityGovernance(t *testing.T) {
	root := repositoryRoot(t)
	runtime := readFile(t, root, "internal/providermanagement/route.go")
	runtimeTests := readFile(t, root, "internal/providermanagement/route_test.go")
	store := readFile(t, root, "internal/storage/postgres/store.go")
	cutover := readFile(t, root, "internal/storage/postgres/provider_cutover.go")
	integration := readFile(t, root, "internal/storage/postgres/provider_management_integration_test.go") +
		readFile(t, root, "internal/storage/postgres/provider_runtime_capability_integration_test.go")
	adr := readFile(t, root, "docs/adr/0190-universal-provider-runtime-capability-gate.md")
	status := readFile(t, root, "docs/STATUS.md")
	todos := readFile(t, root, "TODOS.md")
	architecture := readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "universal runtime contract", runtime+runtimeTests,
		`RuntimeCapabilitySchemaVersion = "1.1.0"`, "OIDCRuntimeProfile", "oidc-login-session-v1",
		"SAMLRuntimeProfile", "saml-brokered-login-session-v1", "DirectoryRuntimeProfile",
		"RuntimeProfileForIdentityProfile", "ResolveRuntimeCapability", "MaximumRuntimeResolution",
		"context.WithTimeout", "candidate.DefensiveCopy", `value.SchemaVersion = "1.0.0"`,
		"IdentityLocalManaged", "IdentityActiveDirectory", "cancelled runtime resolution reached source")
	requireText(t, "universal cutover gate", store+cutover,
		"NewWithProviderRuntimeCapabilities", "every external", "ResolveRuntimeCapability",
		"runtime_capability_source", "runtime_profile", "runtime_observed_at", "previousToRestore",
		"s.providerRuntimeCapabilities == nil")
	forbidText(t, "profile-specific cutover bypass", cutover,
		"candidate.Configuration.IdentityProfile == identityprofile.IdentityLDAP")
	requireText(t, "universal runtime PostgreSQL evidence", integration,
		"OIDC activated without deployment runtime capability", "OIDC activated with substituted deployment runtime capability",
		"IdentitySAMLBrokered", "external rollback restored an unavailable runtime", "denied rollback altered route",
		"exact migration replay re-resolved runtime capability", "external rollback capability calls")
	requireText(t, "universal runtime records", adr+status+todos+architecture,
		"PQC-043C2B4A", "PQC-043C2B4B", "Universal external-provider runtime capability gate",
		"status is informational", "not a production source", "remains on its current provider")
}

func TestPrivateProviderRuntimeStatusGovernance(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/route.go")
	store := readFile(t, root, "internal/storage/postgres/provider_runtime_status.go")
	handler := readFile(t, root, "internal/webbff/provider_management_handler.go")
	client := readFile(t, root, "web/apps/provider-admin/src/api.ts")
	controls := readFile(t, root, "web/apps/provider-admin/src/ProviderTransitionControls.tsx")
	contracts := readFile(t, root, "docs/openapi/provider-admin.openapi.json") +
		readFile(t, root, "web/apps/provider-admin/src/generated/schema.ts")
	tests := readFile(t, root, "internal/providermanagement/route_test.go") +
		readFile(t, root, "internal/webbff/provider_management_handler_test.go") +
		readFile(t, root, "web/apps/provider-admin/src/api.test.ts") +
		readFile(t, root, "web/apps/provider-admin/src/transitions.test.tsx")
	records := readFile(t, root, "docs/adr/0191-private-provider-runtime-status.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "runtime status domain", domain,
		"RuntimeStatusSchemaVersion", `"1.0.0"`, "RuntimeCapabilityStatus", "RuntimeAvailable",
		"RuntimeUnavailable", "ReadRuntimeCapabilityStatus", "ValidateRuntimeCapabilityStatusForCandidate")
	requireText(t, "runtime status private path", store+handler,
		"ReadProviderRuntimeStatus", "GetCandidate", "sameRuntimeStatusCandidate",
		"/admin/api/identity-provider-runtime/", "AuthorizeProviderRead", "no-store")
	requireText(t, "runtime status client gate", client+controls,
		"parseRuntimeCapabilityStatus", "repository.runtimeStatus", "Deployment runtime:",
		"runtime.candidate.availability", "rollbackRuntimeAvailable", "Review enablement")
	requireText(t, "runtime status generated contract", contracts,
		"/admin/api/identity-provider-runtime/{provider_id}", "getIdentityProviderRuntimeStatus",
		"RuntimeCapabilityStatus", "oidc-login-session-v1", "directory-login-session-v1")
	requireText(t, "runtime status adversarial evidence", tests,
		"status for substituted candidate version accepted", "unavailable status retained capability timing",
		"must-not-cross-api", "exact provider version cannot be enabled", "runtime route registered without source")
	requireText(t, "runtime status records", records,
		"PQC-043C2B4B", "informational", "cannot authorize", "B4C")
	forbidText(t, "runtime status authority leakage", handler+client,
		`json:"source_id"`, `json:"configuration_digest"`, "raw_error")
}

func TestProductionBrowserGovernanceSourceAdmission(t *testing.T) {
	root := repositoryRoot(t)
	governance := readFile(t, root, "internal/providermanagement/browser_governance.go")
	governanceTests := readFile(t, root, "internal/providermanagement/browser_governance_test.go")
	workflow := readFile(t, root, "internal/storage/postgres/provider_browser_mutations.go")
	integration := readFile(t, root, "internal/storage/postgres/provider_browser_mutations_integration_test.go")
	records := readFile(t, root, "docs/adr/0192-production-browser-governance-source-admission.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "production browser governance source contract", governance,
		"BrowserGovernanceSource", "BrowserApprovalSource", "BrowserProviderTestSource", "NewProductionBrowserGovernance",
		"MaximumBrowserGovernanceResolution", "context.WithTimeout", "webaccess.ClassProduction",
		"webaccess.ClassEvaluation", "ValidateAdministratorGrant", "approval.ApproverSubject",
		"ValidateProviderTestSource")
	requireText(t, "production browser workflow mode gate", workflow+integration,
		"DeploymentMode", "NewProductionProviderBrowserStore", "governanceMode != mode",
		"evaluation governance entered production browser workflow")
	requireText(t, "production source adversarial evidence", governanceTests,
		"production sources entered evaluation constructor", "evaluation grant source entered production composition",
		"duplicate production source identity accepted", "missing approval source accepted",
		"typed-nil production source accepted",
		"provider-test source reused a governance source identity", "evaluation provider-test source entered production composition",
		"typed-nil provider-test source accepted",
		"approval from a no-longer-authorized administrator was accepted",
		"browser governance sources did not receive a bounded context")
	requireText(t, "production source records", records,
		"PQC-043C2B4C1", "PQC-043C2B4C2", "four distinct", "cloud-free", "No concrete production")
}

func TestProductionBrowserGrantAndCustodySources(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/browser_sources.go") +
		readFile(t, root, "internal/providermanagement/browser_governance.go")
	domainTests := readFile(t, root, "internal/providermanagement/browser_sources_test.go")
	postgres := readFile(t, root, "internal/storage/postgres/provider_browser_sources.go")
	integration := readFile(t, root, "internal/storage/postgres/provider_browser_sources_integration_test.go")
	makefile := readFile(t, root, "Makefile")
	records := readFile(t, root, "docs/adr/0193-production-administrator-grant-and-session-custody-sources.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "production grant and custody contracts", domain,
		"ExternalAdministratorGrantRequest", "ExternalAdministratorGrantResolver",
		"ValidateExternalAdministratorGrantRequest", "ProductionBrowserSessionCustody",
		"NewProductionBrowserSessionCustody", "ManagedBrowserSessionSource", "SelectTokenCustody",
		"ModeProduction", "InstalledManagedLocalProviderID")
	requireText(t, "production PostgreSQL grant and custody", postgres,
		"ProductionAdministratorGrantSource", "NewProductionAdministratorGrantSource",
		"PostgresManagedBrowserSessionSource", "web_administrator_groups",
		"web_administrator_group_memberships", "web_production_local_accounts",
		"web_identity_provider_bindings", "loadCurrentExternalAdministratorCandidate",
		"ConfigurationDigest", "ValidateAdministratorGrant", "ValidateManagedSession")
	requireText(t, "production source adversarial evidence", domainTests+integration,
		"missing external custody fell back to managed-local", "external custody failure fell back to managed-local",
		"typed-nil external custody accepted", "unsafe external grant request accepted",
		"managed-local group remained current after external administration cutover",
		"missing external resolver granted administrator authority", "substituted external group received administrator authority",
		"external resolver request was not exact", "changed managed credential version retained custody",
		"cross-tenant group lookup succeeded")
	requireText(t, "production source permanent gate", makefile,
		"TestPostgresProductionBrowserGrantAndManagedCustodySources")
	requireText(t, "production source records", records,
		"PQC-043C2B4C2", "ADR 0193", "no fallback", "B4C2", "B4C3")
	forbidText(t, "production source secret fields", strings.ToLower(domain+postgres),
		`json:"password`, `json:"token`, "private_key", "fallbackadapter")
}

func TestProductionProviderTestResolverAndCeremonyAdmission(t *testing.T) {
	root := repositoryRoot(t)
	source := readFile(t, root, "internal/providertestsource/source.go")
	federated := readFile(t, root, "internal/providertestflow/flow.go")
	directory := readFile(t, root, "internal/directorytestflow/flow.go")
	handlers := readFile(t, root, "internal/webbff/provider_test_handler.go") +
		readFile(t, root, "internal/webbff/directory_provider_test_handler.go")
	tests := readFile(t, root, "internal/providertestsource/source_test.go") +
		readFile(t, root, "internal/providertestflow/flow_test.go") +
		readFile(t, root, "internal/directorytestflow/flow_test.go") +
		readFile(t, root, "internal/webbff/provider_test_handler_test.go") +
		readFile(t, root, "internal/webbff/directory_provider_test_handler_test.go")
	records := readFile(t, root, "docs/adr/0197-production-provider-test-resolver-and-ceremony-admission.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "production provider-test resolver", source,
		"ProductionResolverName", "Binding", "ClientPublicPKCE", "ClientCustodyReference",
		"FederatedSource", "DirectorySource", "ResolutionAuthority", "MaximumResolutionDuration",
		"MaximumResolutionFreshness", "ResolveTestAuthenticator", "ResolveDirectoryTestAuthenticator",
		"webaccess.ClassProduction", "providermanagement.BrowserProviderTestSource")
	requireText(t, "production provider-test ceremony modes", federated+directory+handlers,
		"NewProduction", "ProviderTestDescriptor", "DeploymentMode", "NewProductionProviderTestHandler",
		"NewProductionDirectoryProviderTestHandler", "VerifyTestCeremony(ctx, flow.mode")
	requireText(t, "production provider-test adversarial evidence", tests,
		"callback substitution was accepted", "changed source identity was accepted",
		"typed nil authenticator was accepted", "expired resolution was accepted",
		"cancelled resolution was accepted", "directory configuration substitution was accepted",
		"evaluation source entered production resolver", "duplicate source identity entered production resolver",
		"resolver without the admitted source contract", "exchanges != 1")
	requireText(t, "production provider-test records", records,
		"PQC-043C2B4C4", "built cloud-free", "browser", "never reopens", "B4C5")
	forbidText(t, "production provider-test binding secret fields", source,
		"SensitiveValue", ".Reveal()", `json:"client_secret"`, `json:"password"`, `json:"access_token"`, `json:"private_key"`)
}

func TestProviderOperationsRetentionRateDeadlineAndBrowserPolicy(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/operations.go")
	store := readFile(t, root, "internal/storage/postgres/provider_operations.go") +
		readFile(t, root, "internal/storage/postgres/provider_policy_authoring.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/080_provider_operations_retention_and_rate.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/081_provider_retention_comment_clarification.sql")
	boundary := readFile(t, root, "internal/webbff/provider_operations.go")
	command := readFile(t, root, "cmd/pqcscan-db/main.go")
	browser := readFile(t, root, "web/playwright.supported.config.ts") +
		readFile(t, root, "scripts/test-frontend-browser-container.sh") + readFile(t, root, ".github/workflows/ci.yml")
	tests := readFile(t, root, "internal/providermanagement/operations_test.go") +
		readFile(t, root, "internal/storage/postgres/provider_operations_integration_test.go") +
		readFile(t, root, "internal/storage/postgres/migrations_test.go") +
		readFile(t, root, "internal/webbff/provider_operations_test.go")
	records := readFile(t, root, "docs/adr/0198-provider-operation-retention-rate-deadline-and-browser-policy.md") +
		readFile(t, root, "docs/SUPPORTED_BROWSERS.md") + readFile(t, root, "docs/STATUS.md") +
		readFile(t, root, "TODOS.md") + readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "provider ingress and retention domain", domain,
		"IngressProviderTestStart", "IngressPolicyMutation", "ProviderIngressAdmission",
		"MinimumOperationalRetentionDays", "MaximumProposalRetentionDays", "RetentionRequest", "RetentionResult")
	requireText(t, "provider distributed rate and retention", store+migration+command,
		"ProductionProviderIngressAdmission", "web_provider_ingress_rate_windows", "AuthorizeProviderRead",
		"web_provider_history_retention_receipts", "RetainProviderHistory", "retain-provider-history",
		"currentUser == \"pqcscan_app\"", "maximumRetainedProviderPolicyProposals", "identity_provider.history_retained")
	requireText(t, "provider production deadline wrapper", boundary,
		"ProductionProviderBoundary", "MinimumProductionProviderRequestTimeout", "context.WithTimeout",
		"SetReadDeadline", "SetWriteDeadline", "Retry-After", "classifyProductionProviderRequest",
		"webaccess.ClassProduction")
	requireText(t, "three-engine provider browser gate", browser,
		"chromium-supported", "firefox-supported", "webkit-supported", "--network none",
		"test:admin:supported-browsers", "HOME: /root", "--env HOME=/root")
	requireText(t, "provider operations adversarial evidence", tests,
		"unknown provider ingress operation accepted", "changed retention replay accepted",
		"one operation incorrectly exhausted another operation window", "application retention error",
		"current policies", "evaluation ingress source entered production boundary",
		"unsafe origin consumed distributed admission", "changed admission source identity was accepted")
	requireText(t, "provider operations records", records,
		"PQC-043C2B4C5", "built/local", "application", "Chromium", "Firefox", "WebKit", "B4D")
	forbidText(t, "provider operations secret persistence", strings.ToLower(migration+store+boundary),
		"cookie_value", "password_body", "access_token_body", "client_secret_body", "private_key_body")
}

func TestSeparatedWebListenerFoundation(t *testing.T) {
	root := repositoryRoot(t)
	delivery := readFile(t, root, "internal/webdelivery/delivery.go")
	provider := readFile(t, root, "internal/webbff/provider_operations.go")
	tests := readFile(t, root, "internal/webdelivery/delivery_test.go") +
		readFile(t, root, "internal/webbff/provider_operations_test.go")
	records := readFile(t, root, "docs/adr/0199-separated-web-listener-foundation.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "separated web delivery", delivery,
		"package webdelivery", "ListenAndServe", "PlaneUser", "PlaneAdministration",
		"tls.VersionTLS13", "public listener unavailable", "private listener unavailable",
		"crossPlaneCookie", "hasAuthorityHeaders", "ReadTimeout", "ShutdownTimeout")
	requireText(t, "provider listener composition", provider,
		"IsProductionProviderPath", "MatchesPrivateAuthority", "ClassProduction")
	requireText(t, "separated listener evidence", tests,
		"TestSeparatedTLSListenersCloseCrossPlaneRoutesCookiesAndHeaders",
		"TestPrivateListenerFailureStopsPublicListener", "TLS 1.2 reached public listener",
		"private provider authority comparison was not exact")
	requireText(t, "separated listener records", records,
		"PQC-043C2B4D1", "built/local", "D2", "D3", "D4",
		"approved", "intent custody")
	requireText(t, "separated listener validation target", makefile, "test-web-delivery", "./internal/webdelivery ./internal/webbff")
	forbidText(t, "web delivery unsafe authority", strings.ToLower(delivery),
		"x-organization-id\")", "x-user-id\")", "insecure_skip_verify", "tls.versiontls12,")
}

func TestProductionAuthenticationIntentCustody(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/webaccess/authentication_intent_custody.go") +
		readFile(t, root, "internal/webaccess/identity.go")
	orchestration := readFile(t, root, "internal/authintent/production/production.go")
	postgres := readFile(t, root, "internal/storage/postgres/authentication_intents.go")
	migrations := readFile(t, root, "internal/storage/postgres/migrations/082_production_authentication_intent_custody.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/083_authentication_intent_reference_constraint.sql")
	tests := readFile(t, root, "internal/authintent/production/production_test.go") +
		readFile(t, root, "internal/storage/postgres/authentication_intents_integration_test.go") +
		readFile(t, root, "internal/webbff/handler_test.go")
	records := readFile(t, root, "docs/adr/0200-production-authentication-intent-custody.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html") +
		readFile(t, root, "docs/CRYPTO_AGILITY.md")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "production authentication-intent contract", contract,
		"AuthenticationIntentScope", "ScopedAuthenticationIntentStore", "AuthenticationIntentMaterialAuthority",
		"AuthenticationIntentMaterialCustody", "RestoreAuthenticationIntent", "[REDACTED]",
		"ClassProduction", "AuthenticationPlaneUser", "AuthenticationPlaneAdministration")
	requireText(t, "production authentication-intent orchestration", orchestration,
		"production-authentication-intents", "StateAuthorized", "StateReady", "StateClaimed",
		"StateCleanupRequired", "StateClosed", "custody.Put", "custody.Take", "custody.Delete",
		"ReconcileExpired", "context.WithoutCancel", "MaximumPendingIntents")
	requireText(t, "PostgreSQL authentication-intent ledger", postgres+migrations,
		"ProductionAuthenticationIntentLedger", "FORCE ROW LEVEL SECURITY", "pg_advisory_xact_lock",
		"web_authentication_intent.authorized", "web_authentication_intent.closed",
		"GRANT UPDATE(state,closure_code", "REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER",
		"authentication intent authority is immutable", "custody_reference_bounded")
	requireText(t, "authentication-intent adversarial evidence", tests,
		"TestProductionIntentStoreSurvivesReconstructionAndConsumesOnce",
		"TestProductionIntentStoreHasOneConcurrentClaimWinner",
		"TestProductionIntentStoreReconcilesPreviouslyFailedCleanup",
		"TestProductionIntentStoreConcurrentReconciliationIsExactAndIdempotent",
		"TestPostgresProductionAuthenticationIntentCustody",
		"TestPostgresProductionAuthenticationIntentFreshInstall",
		"TestBFFProductionModeRequiresExactAuthenticationIntentScope",
		"concurrent PostgreSQL callback winners", "cross-tenant consume", "forbidden column")
	requireText(t, "authentication-intent records", records,
		"PQC-043C2B4D2", "ADR 0200", "built/local", "auth-intent-custody-v1",
		"D3", "D4", "no fallback")
	requireText(t, "authentication-intent validation target", makefile,
		"test-authentication-intent-custody", "TestPostgresProductionAuthenticationIntent(Custody|FreshInstall)")
	forbidText(t, "authentication-intent SQL secret fields", strings.ToLower(migrations),
		"authorization_code text", "saml_response text", "nonce_body text", "pkce_verifier text",
		"access_token text", "refresh_token text", "id_token text", "password text", "private_key text")
}

func TestProductionExternalSessionTokenCustody(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "internal/webaccess/session_token_custody.go") +
		readFile(t, root, "internal/webaccess/session.go")
	orchestration := readFile(t, root, "internal/sessioncustody/production/production.go")
	postgres := readFile(t, root, "internal/storage/postgres/session_token_custody.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/084_production_session_token_custody.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/085_session_token_custody_reconciliation_index.sql")
	bff := readFile(t, root, "internal/webbff/handler.go") + readFile(t, root, "internal/providermanagement/browser_sources.go")
	tests := readFile(t, root, "internal/sessioncustody/production/production_test.go") +
		readFile(t, root, "internal/storage/postgres/session_token_custody_integration_test.go") +
		readFile(t, root, "internal/webbff/handler_test.go") + readFile(t, root, "internal/providermanagement/browser_sources_test.go")
	records := readFile(t, root, "docs/adr/0201-production-external-session-token-custody.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html") + readFile(t, root, "docs/CRYPTO_AGILITY.md")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "production session-token contract", contract,
		"SessionTokenCustodyScope", "SessionTokenMaterialAuthority", "SessionTokenMaterialReference",
		"SessionTokenMaterialCustody", "BoundTokenCustody", "ValidateTokenBundleForMaterialAuthority",
		"ClassProduction", "AuthenticationPlaneUser", "AuthenticationPlaneAdministration")
	requireText(t, "production session-token orchestration", orchestration,
		"production-session-token-custody", "StateAuthorized", "StateReady", "StateBound",
		"StateCleanupRequired", "StateClosed", "material.Put", "material.Validate", "material.Load", "material.Delete",
		"ReconcileExpired", "Rotate", "PreviousCleanupPending", "context.WithoutCancel", "MaximumPendingRecords")
	requireText(t, "PostgreSQL session-token ledger", postgres+migration,
		"ProductionSessionTokenCustodyLedger", "FORCE ROW LEVEL SECURITY", "pg_advisory_xact_lock",
		"exactActiveWebSessionExists", "web_session_token_custody.authorized", "web_session_token_custody.bound",
		"GRANT UPDATE(state,closure_code", "REVOKE DELETE,TRUNCATE,REFERENCES,TRIGGER",
		"session token custody authority is immutable", "sorted and unique", "web_session_token_custody_reconciliation")
	requireText(t, "production BFF session binding", bff,
		"BoundTokenCustody", "bound.Bind", "custody-bind-", "AuthenticationPlaneAdministration")
	requireText(t, "session-token adversarial evidence", tests,
		"TestProductionSessionCustodyBindsLoadsAndRevokesAcrossReconstruction",
		"TestProductionSessionCustodyConcurrentBindAndExpiryCleanupAreIdempotent",
		"TestProductionSessionCustodyReconcilesUnboundMaterialAfterFixedDelay",
		"TestProductionSessionCustodyDependencyOutageFailsClosedWithoutMisclassifyingMaterial",
		"TestProductionSessionCustodyRotatesSessionWithoutRestoringOldAuthority",
		"TestBFFProductionCallbackBindsCustodyBeforeIssuingCookiesAndRevokesOnBindingFailure",
		"TestPostgresProductionSessionTokenCustody", "TestPostgresProductionSessionTokenCustodyFreshInstall",
		"concurrent reconciliation failures", "cross-tenant validation", "forbidden column")
	requireText(t, "session-token records", records,
		"PQC-043C2B4D3", "ADR 0201", "built/local", "session-token-custody-v1",
		"bind-before-cookie", "D4", "no fallback")
	requireText(t, "session-token validation target", makefile,
		"test-session-token-custody", "TestPostgresProductionSessionTokenCustody(FreshInstall)?")
	forbidText(t, "session-token SQL secret fields", strings.ToLower(migration),
		"access_token text", "refresh_token text", "id_token text", "token_body text", "cookie_value text",
		"authorization_code text", "saml_response text", "client_secret text", "password text", "private_key text")
}

func TestVaultMaterialCustodyAndSupervisorGovernance(t *testing.T) {
	root := repositoryRoot(t)
	adapter := readFile(t, root, "internal/materialcustody/vaulttransitkv/store.go")
	supervisor := readFile(t, root, "internal/webcustody/reconciler.go") +
		readFile(t, root, "internal/webcustody/supervisor.go")
	tests := readFile(t, root, "internal/materialcustody/vaulttransitkv/store_test.go") +
		readFile(t, root, "internal/webcustody/reconciler_test.go") +
		readFile(t, root, "internal/webcustody/supervisor_test.go")
	records := readFile(t, root, "docs/adr/0202-vault-transit-kv-web-material-custody.md") +
		readFile(t, root, "docs/adr/0203-supervised-web-custody-readiness.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "Vault web material adapter", adapter,
		"vault-transit-kv-web-custody", "vault-transit-aes256-gcm96-kvv2-v1", "ExpectedTokenPolicies",
		"MaximumPreflightAge", "Preflight", "MaximumPreflightAge()", "Ready()", "aes256-gcm96",
		"associated_data", "cas", "kvMetadataEndpoint", "AuthenticationIntentMaterialCustody",
		"SessionTokenMaterialCustody", "Destroy", "X-Vault-Token")
	forbidText(t, "Vault web material adapter prohibited surface", adapter,
		"AllowPlaintextLoopback", "StaticToken", "ListSecrets", "ExportKey", "plaintext_fallback")
	requireText(t, "web custody supervisor", supervisor,
		"ProfileValidator", "AuthenticationIntentReconciler", "SessionTokenReconciler", "MaximumProfileAge",
		"ProfileReady", "RunOnce", "Preflight", "ReconcileExpired", "ErrCycleUnavailable",
		"custody_cycle_succeeded", "custody_cycle_failed", "ErrSupervisorRunning", "ErrShutdownTimeout",
		"ConsecutiveFailures", "LastAttemptAt", "LastSuccessAt")
	requireText(t, "web custody adversarial tests", tests,
		"TestPreflightRetainsFreshAuthorityWhileCheckingAndClosesOnFailure",
		"TestReconcilerDoesNotStarveSessionCleanupAfterIntentFailure",
		"TestReconcilerRejectsInvalidResultsAndConfiguration",
		"TestSupervisorRunsImmediatelyClosesOnFailureAndRecovers",
		"TestSupervisorSerializesCyclesAndBoundsJitter",
		"TestSupervisorReadinessRepeatsCurrentProfileAndFreezesMaximumAge",
		"TestSupervisorBoundsCancellationOfUnresponsiveCycle",
		"SECRET-SUPERVISOR-CANARY", "SECRET-LEDGER-ERROR-CANARY")
	requireText(t, "Vault custody governance records", records,
		"PQC-043C2B4D4A", "ADR 0202", "PQC-043C2B4D4B", "ADR 0203",
		"built/cloud-free tested", "D4C", "B4E", "no fallback")
	requireText(t, "Vault custody validation targets", makefile,
		"test-web-material-custody", "test-web-custody-supervisor")
}

func TestJoinedDirectWebRuntimeGovernance(t *testing.T) {
	root := repositoryRoot(t)
	runtime := readFile(t, root, "internal/webdirectruntime/runtime.go")
	bff := readFile(t, root, "internal/webbff/handler.go")
	tests := readFile(t, root, "internal/webdirectruntime/runtime_test.go") +
		readFile(t, root, "internal/webdirectruntime/runtime_postgres_integration_test.go") +
		readFile(t, root, "internal/webbff/handler_test.go")
	records := readFile(t, root, "docs/adr/0204-joined-direct-web-runtime.md") +
		readFile(t, root, "docs/DIRECT_WEB_RUNTIME.md") + readFile(t, root, "docs/STATUS.md") +
		readFile(t, root, "TODOS.md") + readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "joined direct runtime", runtime,
		"webdirectruntime", "ProductionAuthenticationIntentLedger", "ProductionSessionTokenCustodyLedger",
		"authintent.New", "sessioncustody.New", "vaulttransitkv.NewSessionStore", "webcustody.NewReconciler",
		"webcustody.NewSupervisor", "webdelivery.NewPair", "GatewayDirectTLS", "AuthenticationPlaneUser",
		"AuthenticationPlaneAdministration", "validateRuntimeDatabase", "current_user", "pqcscan_app",
		"row_security", "rolsuper", "rolbypassrls", "rolinherit", "has_table_privilege",
		"/livez", "/readyz", "ErrAlreadyServed", "material.Destroy")
	forbidText(t, "joined direct runtime prohibited authority", runtime,
		"development_file", "AllowPlaintextLoopback", "PQC_POSTGRES_ADMIN_DSN")
	requireText(t, "plane-separated external cookies", bff,
		"__Host-pqcscan-user-login", "__Host-pqcscan-user-session", "__Host-pqcscan-user-csrf",
		"handler.loginCookieName()", "handler.sessionCookieName()", "handler.csrfCookieName()", "bindAt")
	requireText(t, "joined direct runtime tests", tests,
		"TestDirectRuntimeConstructionJoinsExactProductionPlanes",
		"TestDirectRuntimeRejectsPlaneAuthorityAndAdapterSubstitution",
		"TestFrozenProviderAndReadersCloseDescriptorMutation", "TestProbeHandlerProjectsOnlyCurrentJoinedReadiness",
		"TestJoinedDirectRuntimePostgresTLSLoginCustodyAndOutage", "restricted application database authority rejected",
		"administrative database authority accepted", "Vault KV received confidential material",
		"access-token-direct-runtime-canary", "refresh-token-direct-runtime-canary")
	requireText(t, "joined direct runtime records", records,
		"PQC-043C2B4D4C", "ADR 0204", "locally qualified with synthetic external providers",
		"D4D", "B4E", "not production")
	requireText(t, "joined direct runtime validation target", makefile,
		"test-web-direct-runtime", "TestJoinedDirectRuntimePostgresTLSLoginCustodyAndOutage")
}

func TestAuthenticatedGatewayAndMatchedWebPackagingGovernance(t *testing.T) {
	root := repositoryRoot(t)
	gateway := readFile(t, root, "internal/webaccess/gateway.go")
	delivery := readFile(t, root, "internal/webdelivery/delivery.go")
	runtime := readFile(t, root, "internal/webdirectruntime/runtime.go")
	bff := readFile(t, root, "internal/webbff/handler.go")
	tests := readFile(t, root, "internal/webaccess/gateway_test.go") +
		readFile(t, root, "internal/webdelivery/delivery_test.go") +
		readFile(t, root, "internal/webdirectruntime/runtime_test.go") +
		readFile(t, root, "internal/webbff/handler_test.go")
	runtimePackaging := readFile(t, root, "deploy/web/Dockerfile") +
		readFile(t, root, ".github/workflows/release-web-image.yml") + readFile(t, root, "deploy/release/verify-web-image.sh")
	packaging := runtimePackaging + readFile(t, root, "deploy/web/contract_test.go") +
		readFile(t, root, "deploy/release/web_contract_test.go")
	records := readFile(t, root, "docs/adr/0205-authenticated-gateway-and-matched-web-packaging.md") +
		readFile(t, root, "docs/AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md") + readFile(t, root, "docs/STATUS.md") +
		readFile(t, root, "docs/TRACEABILITY.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	makefile := readFile(t, root, "Makefile")
	requireText(t, "authenticated gateway transport", gateway,
		"AuthenticatedGatewayTransport", "WithAuthenticatedGatewayTransport", "CertificateSHA384Hex", "spiffe")
	requireText(t, "authenticated gateway delivery", delivery,
		"NewAuthenticatedGatewayPair", "RequireAndVerifyClientCert", "GatewayPeerConfig", "sha512.Sum384",
		"X-Forwarded-Host", "X-Forwarded-Proto", "gatewayClientUsage", "hasGatewayForbiddenHeaders")
	requireText(t, "authenticated gateway runtime and BFF", runtime+bff,
		"NewAuthenticatedGateway", "GatewayTrustedProxy", "AuthenticatedGatewayTransportFromContext",
		"TrustedProxyIDs", "webdelivery.NewPair", "webdelivery.NewAuthenticatedGatewayPair")
	requireText(t, "authenticated gateway adversarial evidence", tests,
		"TestAuthenticatedGatewayTransportIsStrictAndContextBound",
		"TestTrustedGatewayRequiresAuthenticatedTransportContext",
		"TestAuthenticatedGatewayTransportBindsPeerBeforeForwardedAuthority",
		"TestAuthenticatedGatewayPairRequiresDisjointPinnedPeersAndMutualTLS",
		"TestAuthenticatedGatewayRuntimeUsesSameJoinedAuthorityWithoutDirectFallback",
		"gateway listener accepted a client without mTLS identity",
		"public gateway listener accepted the private-plane identity")
	requireText(t, "matched web packaging", packaging,
		"node:24.19.0-bookworm-slim@sha256:", "golang:1.26.6-bookworm@sha256:",
		"USER 65532:65532", "matched-web.json", "platforms: linux/amd64,linux/arm64",
		"sbom: true", "provenance: mode=max", "cosign sign --yes", "pqcscan.workload.role=web",
		"pqcscan.web.bundle=matched-v1", "release-web-image.yml@refs/tags")
	forbidText(t, "matched web packaging prohibited inputs", runtimePackaging,
		"COPY . .", "COPY .env", "COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD", "type=raw,value=latest")
	requireText(t, "D4D governance records", records,
		"PQC-043C2B4D4D", "ADR 0205", "built and locally exercised", "No signed image", "B4E", "PQC-050")
	requireText(t, "D4D validation targets", makefile,
		"test-web-gateway-runtime", "test-release-policy", "verify-web-image")
}

func TestProviderChangePolicyBaselineAndDurableSources(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/browser_governance.go")
	store := readFile(t, root, "internal/storage/postgres/store.go")
	sources := readFile(t, root, "internal/storage/postgres/provider_browser_policy_sources.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/075_provider_change_policy_baseline.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/076_provider_change_policy_controlled_cleanup.sql")
	tests := readFile(t, root, "internal/providermanagement/browser_governance_test.go") +
		readFile(t, root, "internal/storage/postgres/provider_browser_policy_sources_integration_test.go")
	makefile := readFile(t, root, "Makefile")
	records := readFile(t, root, "docs/adr/0194-provider-change-policy-baseline-and-durable-sources.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "provider change baseline domain", domain,
		"BaselineBrowserChangePolicy", "BaselineMaximumAuthenticationAgeSeconds", "900",
		"ProviderChangePolicyProvisioningActorSubject", "CurrentBrowserPolicy", "CurrentBrowserApproval")
	requireText(t, "provider change baseline initialization", store,
		"BaselineBrowserChangePolicy", "web_provider_change_policies", "ON CONFLICT(organization_id,access_plane,version) DO NOTHING",
		"identity_provider.change_policy_initialized", "policy_digest")
	requireText(t, "provider change governance migration", migration,
		"web_provider_change_policies", "web_provider_change_approvals", "FORCE ROW LEVEL SECURITY",
		"version = 1", "minimum_strength = 'AAL1'", "maximum_authentication_age_seconds = 900",
		"require_approval = false", "DEFERRABLE INITIALLY DEFERRED", "requires matching audit",
		"GRANT SELECT ON web_provider_change_approvals", "provider change governance records are immutable",
		"web_provider_change_approvals_policy_fkey", "ON DELETE CASCADE",
		"application DELETE remains prohibited")
	requireText(t, "provider change durable readers", sources,
		"ProductionBrowserPolicySource", "ProductionBrowserApprovalSource", "ValidateBrowserChangePolicy",
		"web_provider_change_policies", "web_provider_change_approvals", "actorSubject",
		"approved_at<=$5 AND a.expires_at>$5")
	requireText(t, "provider change policy evidence", tests+makefile,
		"baseline accepted invalid organization", "baseline accepted unknown plane",
		"TestPostgresProviderChangePolicyBaselineAndApprovalSources", "policy was visible before initialization",
		"cross-tenant policy lookup succeeded", "missing approval was accepted", "approval crossed actor authority",
		"expired approval was accepted", "application role inserted approval without guarded authoring",
		"immutable baseline policy was updated", "application role deleted immutable approval")
	requireText(t, "provider change policy records", records,
		"PQC-043C2B4C3A", "ADR 0194", "15 minutes", "C3B", "cannot set RED")
	forbidText(t, "provider change governance private fields", strings.ToLower(migration+sources),
		"password_body", "access_token", "refresh_token", "private_key_body", "cookie_value")
}

func TestGuardedProviderChangePolicyAuthoring(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/policy_authoring.go") +
		readFile(t, root, "internal/providermanagement/browser_governance.go")
	store := readFile(t, root, "internal/storage/postgres/provider_policy_authoring.go") +
		readFile(t, root, "internal/storage/postgres/provider_browser_policy_sources.go")
	handler := readFile(t, root, "internal/webbff/provider_policy_handler.go")
	migrations := readFile(t, root, "internal/storage/postgres/migrations/077_provider_change_policy_authoring.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/078_provider_change_policy_exact_proposal_binding.sql")
	frontend := readFile(t, root, "web/apps/provider-admin/src/ProviderPolicyControls.tsx") +
		readFile(t, root, "web/apps/provider-admin/src/api.ts")
	contracts := readFile(t, root, "docs/openapi/provider-policy.openapi.json") + readFile(t, root, "web/package.json")
	tests := readFile(t, root, "internal/providermanagement/policy_authoring_test.go") +
		readFile(t, root, "internal/storage/postgres/provider_policy_authoring_integration_test.go") +
		readFile(t, root, "internal/webbff/provider_policy_handler_test.go") +
		readFile(t, root, "web/apps/provider-admin/src/ProviderPolicyControls.test.tsx") +
		readFile(t, root, "web/apps/provider-admin/src/policy_api.test.ts") +
		readFile(t, root, "internal/storage/postgres/provider_full_flow_integration_test.go") +
		readFile(t, root, "web/tooling/qualify-provider-full-flow.mjs")
	records := readFile(t, root, "docs/adr/0195-guarded-provider-change-policy-authoring.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "provider policy authoring domain", domain,
		"PolicyProposalRequest", "BuildPolicyProposal", "PolicyImpactTightening", "PolicyImpactRelaxing",
		"MaximumPolicyProposalAge", "MaximumPolicyApprovalAge", "VerifyPolicyReplacement",
		"ValidatePolicySessionRequirements", "current policy")
	requireText(t, "provider policy authoring store", store,
		"ProposeProviderChangePolicy", "ApproveProviderChangePolicy", "ApplyProviderChangePolicy",
		"InitializeProviderChangePolicies", "pg_advisory_xact_lock", "requireOptInApproval",
		"web_provider_change_policy_apply_receipts", "web_provider_change_policy_initializations")
	requireText(t, "provider policy authoring migrations", migrations,
		"web_provider_change_policy_proposals", "FORCE ROW LEVEL SECURITY", "DEFERRABLE INITIALLY DEFERRED",
		"change_policy_proposed", "change_policy_approved", "change_policy_applied",
		"GRANT INSERT ON web_provider_change_approvals", "exact_proposal_fkey",
		"web_provider_change_policy_apply_receipts_immutable")
	requireText(t, "provider policy private handler", handler,
		"NewProviderPolicyHandler", "NewPrivateProviderPolicyMux", "identity-provider-change-policy",
		"X-CSRF-Token", "same-origin", "no-store", "MaximumRequestBytes")
	requireText(t, "provider policy frontend and generated contract", frontend+contracts,
		"Authentication change policy", "Review policy change", "Approve for five minutes", "Activate policy version",
		"never determines cryptographic RED", "provider-policy.openapi.json", "api:admin:policy:check")
	requireText(t, "provider policy adversarial evidence", tests,
		"duplicate JSON accepted", "two-administrator policy enabled without opt-in approval",
		"self approval accepted", "current session cannot satisfy", "expired proposal was accepted",
		"concurrent exact apply replays", "stale concurrent proposal applied", "cancelled policy proposal",
		"composite proposal authority accepted a substituted approval actor",
		"public policy mutation route was registered", "browser policy authoring did not activate")
	requireText(t, "provider policy authoring records", records,
		"PQC-043C2B4C3B", "ADR 0195", "current policy", "cannot set cryptographic posture", "C4")
	forbidText(t, "provider policy authoring private fields", strings.ToLower(domain+store+migrations+handler+contracts),
		"password_body", "access_token", "refresh_token", "private_key_body", "cookie_value", "client_secret_body")
}

func TestNonDestructiveProviderPolicyProposalLifecycle(t *testing.T) {
	root := repositoryRoot(t)
	domain := readFile(t, root, "internal/providermanagement/policy_authoring.go")
	store := readFile(t, root, "internal/storage/postgres/provider_policy_authoring.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/079_provider_change_policy_proposal_withdrawal.sql")
	handler := readFile(t, root, "internal/webbff/provider_policy_handler.go")
	contract := readFile(t, root, "docs/openapi/provider-policy.openapi.json")
	frontend := readFile(t, root, "web/apps/provider-admin/src/ProviderPolicyControls.tsx") +
		readFile(t, root, "web/apps/provider-admin/src/api.ts")
	tests := readFile(t, root, "internal/storage/postgres/provider_policy_authoring_integration_test.go") +
		readFile(t, root, "internal/webbff/provider_policy_handler_test.go") +
		readFile(t, root, "web/apps/provider-admin/src/ProviderPolicyControls.test.tsx") +
		readFile(t, root, "web/apps/provider-admin/src/policy_api.test.ts") +
		readFile(t, root, "web/apps/provider-admin/e2e/preview.spec.ts")
	records := readFile(t, root, "docs/adr/0196-nondestructive-provider-policy-proposal-lifecycle.md") +
		readFile(t, root, "docs/STATUS.md") + readFile(t, root, "TODOS.md") +
		readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "provider policy proposal lifecycle domain", domain,
		"PolicyProposalAwaitingApproval", "PolicyProposalReadyToActivate", "PolicyProposalApplied",
		"PolicyProposalWithdrawn", "PolicyProposalSuperseded", "PolicyProposalExpired",
		"PolicyWithdrawalRequest", "ValidatePolicyWithdrawalResult")
	requireText(t, "provider policy proposal lifecycle store", store,
		"ListProviderChangePolicyProposalHistory", "WithdrawProviderChangePolicyProposal",
		"loadEquivalentActiveProviderPolicyProposal", "current_policy_version=$4", "current_policy_digest=$5",
		"web_provider_change_policy_proposal_withdrawals", "providerPolicyProposalStatus")
	requireText(t, "provider policy withdrawal migration", migration,
		"web_provider_change_policy_proposal_withdrawals", "FORCE ROW LEVEL SECURITY",
		"exact_proposal_fkey", "change_policy_proposal_withdrawn",
		"DEFERRABLE INITIALLY DEFERRED", "GRANT SELECT,INSERT", "immutable")
	requireText(t, "provider policy lifecycle private API", handler+contract,
		"proposal-history", "withdraw", "PolicyWithdrawalRequest", "WithdrawalResult",
		"X-CSRF-Token", "same-origin")
	requireText(t, "provider policy lifecycle UX", frontend,
		"Edit policy", "Reset to baseline", "Activate policy version", "Withdraw proposal",
		"Policy versions cannot be deleted", "Proposal history")
	requireText(t, "provider policy lifecycle evidence", tests,
		"equivalent active proposal was duplicated", "withdrawal replay",
		"withdrawn proposal was applied", "remained active", "status=",
		"moves the proposal into history", "Delete policy")
	requireText(t, "provider policy lifecycle records", records,
		"PQC-043C2B4C3C", "ADR 0196", "non-deletable", "C4")
	forbidText(t, "provider policy destructive runtime", strings.ToLower(store+handler+frontend),
		"delete from web_provider_change_policies", "delete from web_provider_change_policy_proposals",
		"/delete-policy", "/delete-proposal")
}

func TestSambaADCompatibilityGovernance(t *testing.T) {
	root := repositoryRoot(t)
	implementation := readFile(t, root, "internal/identityprovider/directory/active_directory.go")
	unit := readFile(t, root, "internal/identityprovider/directory/active_directory_test.go")
	live := readFile(t, root, "internal/identityprovider/directory/samba_integration_test.go")
	harness := readFile(t, root, "scripts/test-local-samba-ad.sh")
	wrapper := readFile(t, root, "scripts/fixtures/samba-test-entrypoint.sh")
	constructor := readFile(t, root, "internal/identityprovider/directory/ldap_transport.go")
	constructorTest := readFile(t, root, "internal/identityprovider/directory/ldap_transport_test.go")
	adr := readFile(t, root, "docs/adr/0189-samba-ad-compatible-binary-identity-and-groups.md")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "AD binary compatibility", implementation+unit,
		"canonicalObjectGUID", "binary.LittleEndian", "canonicalObjectSID", "userAccountControl",
		"msDS-User-Account-Control-Computed", "adAccountDisabled", "adAccountLocked", "adNormalAccount",
		"adAccountPasswordExpired", "canonicalTokenGroupSIDs", "tokenGroups", "ScopeBaseObject",
		"parsedMember.EqualFold", "MaximumGroups")
	requireText(t, "Samba compatibility live gate", live+harness+adr,
		"TestSambaADBinaryIdentifiersUPNAndNestedGroups", "userPrincipalName", "sAMAccountName",
		"portfolio-viewers", "crypto-reviewers", "security-analysts", "PQC_SAMBA_EXPECT_OUTAGE",
		"sha256:ec2b06365a249a6ccc44272ca710d15dd3ee035f7612bce0885fd4d4a0cadc8b",
		"sha256:9790814d2b6121f2afa1574be8fb286aea5eb3ef5f062b757948eaa691570aa9",
		"sha256:9e790e80d36e9fd57df9d49a27e0fe108f775383835f4e8bc1e74e74b9ba2b68",
		"9dd2c3e29383fcd90b4cf32733a8990afa33e39e", "--internal", "--network-alias", "--cap-drop ALL",
		".NetworkSettings.Networks", "PQC_SAMBA_DIAL_HOST=$container_address",
		"PQCScan Samba Test CA", "ec_paramgen_curve:P-384", "chmod 0600 \"$server_key\"", "public Samba client trust material contains a private key",
		"simple bind incorrectly claimed AD channel binding")
	requireText(t, "Samba credential handoff", wrapper+harness,
		"/run/pqcscan/admin-password", "service-password", "user-password", "ADMINPASS=\"$(read_secret",
		"samba-tool domain provision", "source-tls/key.pem", "chown root:root", "chmod 0600",
		"tls cafile = /var/lib/samba/private/tls/ca.pem", "tls keyfile = /var/lib/samba/private/tls/key.pem")
	forbidText(t, "Samba Docker configuration secret values", harness,
		"--env ADMINPASS=", "--env 'ADMINPASS=", "--publish", "--privileged", "InsecureSkipVerify")
	requireText(t, "AD authentication remains closed", constructor+constructorTest+adr+status,
		"config.Kind != KindLDAP", "active directory", "ChannelBindingVerified=false", "Active Directory remains disabled",
		"not a production Active Directory transport")
}

func TestProductionLocalPrivateRouteContract(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/webbff/production_local_routes.go")
	tests := readFile(t, root, "internal/webbff/production_local_routes_test.go")
	requireText(t, "production local private routes", code+tests,
		"ProductionLocalRouteSchemaVersion", "RouteManagedUserActivate", "RouteManagedLogin", "RouteManagedPasswordChange",
		"RouteManagedRecoveryComplete", "RouteManagedRecoveryBegin", "RouteManagedDisable", "RouteManagedRemove",
		"HandoffPrivateOneTimeFile", "PrivateOnly", "SessionRequired", "CSRFRequired", "FormIntentRequired",
		"CurrentPasswordStepUp", "MaximumBodyBytes", "http.MethodPost", "maximumLocalFormBytes",
		"ProductionLocalUserPlaneCannotRegisterAdministrationRoutes", "public recovery capability route")
	adr := readFile(t, root, "docs/adr/0139-production-local-private-route-contract.md")
	requireText(t, "ADR 0139", adr, "Accepted and implemented", "registers no handler", "ADR 0160",
		"Released separated listeners")
}

func TestPrivateRecoveryCapabilityFileHandoff(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/capabilityhandoff/file.go")
	tests := readFile(t, root, "internal/capabilityhandoff/file_test.go")
	requireText(t, "private capability handoff", code+tests, "private-one-time-file-v1", "os.O_EXCL", "0o700", "0o600",
		"recovery-", "exclusive create failed", "unsafe file", "capability overwrite accepted", "symlink deletion accepted",
		"error exposed bearer")
	adr := readFile(t, root, "docs/adr/0140-private-recovery-capability-file-handoff.md")
	requireText(t, "ADR 0140", adr, "Accepted and implemented", "never returns its bearer to a browser", "PQC-043C2A2C2B2")
}

func TestRecoveryIssuanceLedger(t *testing.T) {
	root := repositoryRoot(t)
	code := readFile(t, root, "internal/recoveryissuance/state.go") + readFile(t, root, "internal/storage/postgres/recovery_issuance.go")
	code += readFile(t, root, "internal/recoveryissuance/coordinator.go")
	code += readFile(t, root, "internal/recoveryissuance/localmanaged_activator.go") + readFile(t, root, "internal/recoveryissuance/reconciler.go")
	migration := readFile(t, root, "internal/storage/postgres/migrations/038_recovery_issuance_lifecycle.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/040_recovery_issuance_capability_digest.sql") +
		readFile(t, root, "internal/storage/postgres/migrations/041_recovery_issuance_cleanup_outcome.sql")
	requireText(t, "recovery issuance ledger", code+migration, "AUTHORIZED", "FILE_PUBLISHED", "RECOVERY_ACTIVATED",
		"RETRIEVED", "DELETED", "CLOSED", "OutcomeExpired", "ValidateTransition", "recovery_issuance_events",
		"FORCE ROW LEVEL SECURITY", "Bearer-free", "ActivationExact", "ActivationConflict", "ManagedLocalActivator", "CancelRecovery", "ListOpenRecoveryIssuances", "RunOnce")
	forbidText(t, "recovery issuance ledger", strings.ToLower(migration), "bearer_value", "capability_body", "file_path")
}

func TestAdministrationTaskAndAgentGovernanceContract(t *testing.T) {
	root := repositoryRoot(t)
	catalog := readFile(t, root, "docs/ADMIN_UX_TASK_CATALOG.md")
	requireText(t, "admin task catalog", catalog,
		"canonical task inventory", "Required task contract", "Risk and agent eligibility",
		"ADM-IAM-004", "ADM-IDP-005", "ADM-SCN-002", "ADM-POL-004", "ADM-AUD-001",
		"OBSERVE", "PROPOSE", "EXECUTE", "HUMAN_ONLY", "Agent administration contract",
		"HUMAN", "WORKLOAD", "AUTOMATION", "AI_AGENT", "Separate ingress, shared domain operation",
		"Prompt, tool-output and evidence injection cannot create authority", "No autonomous administrative agent is built or production qualified",
	)
	adr := readFile(t, root, "docs/adr/0117-sponsored-agent-administration.md")
	requireText(t, "ADR 0117", adr,
		"Sponsored non-human administration and bounded delegation", "Agents are distinct principals",
		"Authority is delegated, not inherited", "Separate ingress, common domain operations",
		"Risk-tiered autonomy", "Deterministic authority remains separate from AI",
		"Prompt and tool output are untrusted", "Human accountability and audit",
	)
	administration := readFile(t, root, "docs/ADMINISTRATION_ARCHITECTURE.md")
	requireText(t, "administration architecture", administration,
		"Administration UX Task Catalog", "Sponsored administrative agent", "short-lived server-side grant",
		"separate workload-authenticated ingress", "cannot present human passwords",
	)
	threats := readFile(t, root, "docs/THREAT_MODEL.md")
	requireText(t, "threat model", threats,
		"Administrative agent impersonates a human", "prompt or tool output instructs an administrative agent",
		"Agent loops, races or fan-out", "AI agent changes posture",
	)
	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V83.html")
	requireText(t, "Current Architecture V83", architecture,
		"Architecture status legend", "Green border", "Yellow border", "Gray border",
		"Legend colors describe implementation status, not RED/YELLOW/GREEN cryptographic posture",
		"agent design is documentation only",
	)
	forbidText(t, "agent governance", strings.ToLower(catalog+adr),
		"agent may assign green", "agent can assign green", "universal agent administrator", "reuse the human password",
	)
}

func TestVaultWebhookCustodyDocumentationContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0088-vault-kv-v2-webhook-secret-custody.md")
	requireText(t, "docs/adr/0088-vault-kv-v2-webhook-secret-custody.md", adr,
		"Vault KV v2 webhook secret custody with certificate authentication",
		"short-lived memory-only token",
		"no development fallback",
		"Authenticated append-only activation",
		"Live Vault and production qualification remain open",
	)
	operations := readFile(t, root, "deploy/vault-webhook/README.md")
	requireText(t, "deploy/vault-webhook/README.md", operations,
		"PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER=vault_kv_v2_cert",
		"must never contain a Vault token",
		"one exact KV version",
		"Live Vault policy",
	)
	example := readFile(t, root, "deploy/vault-webhook/config.example.json")
	requireText(t, "deploy/vault-webhook/config.example.json", example,
		`"schema_version": "1.0.0"`,
		`"auth_mount": "pqcscan-cert"`,
		`"expected_spiffe_id"`,
		`"version": 7`,
	)
	forbidText(t, "deploy/vault-webhook/config.example.json", "client_token", `"secret_base64":`)
}

func TestWebhookSecretGovernanceDocumentationContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0089-authenticated-webhook-secret-governance.md")
	requireText(t, "docs/adr/0089-authenticated-webhook-secret-governance.md", adr,
		"Authenticated append-only webhook-secret governance",
		"expected_current_version",
		"Migration 023",
		"never receive webhook secret values",
		"GitHub discovery configuration schema 3.0.0",
		"Live Vault and GitHub qualification remain open",
	)
	api := readFile(t, root, "docs/CONTROL_PLANE_API.md")
	requireText(t, "docs/CONTROL_PLANE_API.md", api,
		"webhook-secret-activations",
		"webhook-secret-revocations",
		"webhook-secret-governance",
		"schema-3.0.0",
		"expected_current_version",
		"Historical reference/version reuse",
	)
	migration := readFile(t, root, "internal/storage/postgres/migrations/023_webhook_secret_governance.sql")
	requireText(t, "internal/storage/postgres/migrations/023_webhook_secret_governance.sql", migration,
		"webhook_secret_governance_events",
		"FORCE ROW LEVEL SECURITY",
		"GRANT SELECT, INSERT",
		"REVOKE UPDATE, DELETE",
	)
	forbidText(t, "internal/storage/postgres/migrations/023_webhook_secret_governance.sql", migration,
		"secret_value", "secret_base64", "webhook_body", "provider_response", "token_value",
	)
	route := readFile(t, root, "deploy/vault-webhook/github-discovery.example.json")
	requireText(t, "deploy/vault-webhook/github-discovery.example.json", route,
		`"schema_version": "3.0.0"`, `"integration_id"`, `"repositories"`,
	)
	forbidText(t, "deploy/vault-webhook/github-discovery.example.json", route,
		"secret_references", "secret_base64", "client_token",
	)
}

func TestAWSKMSGitHubAppSigningDocumentationContract(t *testing.T) {
	root := repositoryRoot(t)
	adr := readFile(t, root, "docs/adr/0090-aws-kms-imported-github-app-signing.md")
	requireText(t, "docs/adr/0090-aws-kms-imported-github-app-signing.md", adr,
		"AWS KMS imported GitHub App RSA signing",
		"GitHub does not document registration of an arbitrary KMS-generated public key",
		"Origin: EXTERNAL",
		"ExpectedPublicKeySHA256",
		"PQCScan never handles that body",
		"Managed result keys, crash uncertainty handling, rotation/reimport, egress, outage/recovery, independent custody approval and production qualification remain open",
	)
	template := readFile(t, root, "deploy/aws-kms-github-app/cloudformation.yaml")
	requireText(t, "deploy/aws-kms-github-app/cloudformation.yaml", template,
		"Origin: EXTERNAL",
		"KeyUsage: SIGN_VERIFY",
		"kms:MessageType: DIGEST",
		"kms:SigningAlgorithm: RSASSA_PKCS1_V1_5_SHA_256",
		"kms:WrappingAlgorithm: RSA_AES_KEY_WRAP_SHA_256",
		"kms:ExpirationModel: KEY_MATERIAL_DOES_NOT_EXPIRE",
		"AllowExactCustodianMetadata",
		"AllowExactCustodianNonExpiringImport",
		"DeletionPolicy: Retain",
		"SeparateCustodianAndRuntimeRoles",
	)
	forbidText(t, "deploy/aws-kms-github-app/cloudformation.yaml", template,
		"AWS::IAM::User", "AWS::IAM::AccessKey", "AWS::KMS::Alias", "kms:Decrypt",
		"kms:DeleteImportedKeyMaterial", "private_key", "SecretAccessKey",
	)
	for _, name := range []string{"config/credential-broker.mtls.example.json", "config/collector-broker.mtls.example.json"} {
		config := readFile(t, root, name)
		requireText(t, name, config,
			`"adapter": "aws_kms_imported_rsa"`, `"public_key_sha256"`, `"key_arn"`,
		)
		forbidText(t, name, config, "development_key_file", "access_key", "secret_key", "session_token")
	}
	qualification := readFile(t, root, "docs/AWS_KMS_GITHUB_APP_QUALIFICATION.md")
	requireText(t, "docs/AWS_KMS_GITHUB_APP_QUALIFICATION.md", qualification,
		"Permanent cloud-free gate",
		"External import ceremony",
		"Explicit KMS live gate",
		"Mandatory negative and lifecycle tests",
		"Passing it qualifies only the KMS adapter path",
		"make test-github-app-live", "make test-github-worker-live",
	)
	revocationADR := readFile(t, root, "docs/adr/0091-immediate-github-collector-token-revocation.md")
	requireText(t, "docs/adr/0091-immediate-github-collector-token-revocation.md", revocationADR,
		"Immediate GitHub collector token revocation", "independent of caller cancellation", "HTTP 204", "FAILED coverage",
		"ADR 0094", "fingerprint authorization", "ADR 0092 now applies equivalent immediate cleanup",
	)
	workerRevocationADR := readFile(t, root, "docs/adr/0092-immediate-github-worker-token-revocation.md")
	requireText(t, "docs/adr/0092-immediate-github-worker-token-revocation.md", workerRevocationADR,
		"Immediate GitHub worker token revocation", "at most four distinct", "every issued token", "HTTP 204, 401, or 403",
		"cannot actively revoke", "encrypted broker-custody",
	)
	ledgerADR := readFile(t, root, "docs/adr/0093-secret-free-worker-credential-revocation-ledger.md")
	requireText(t, "docs/adr/0093-secret-free-worker-credential-revocation-ledger.md", ledgerADR,
		"Secret-free worker credential revocation ledger", "AUTHORIZED", "ISSUED", "CLEANUP_CONFIRMED",
		"constant-time match", "at most four unresolved", "cannot actively revoke", "ADR 0094",
	)
	collectorLedgerADR := readFile(t, root, "docs/adr/0094-secret-free-collector-credential-revocation-ledger.md")
	requireText(t, "docs/adr/0094-secret-free-collector-credential-revocation-ledger.md", collectorLedgerADR,
		"Secret-free collector credential revocation ledger", "AUTHORIZED", "ISSUED", "CLEANUP_CONFIRMED",
		"constant-time match", "at most four unresolved", "cannot actively revoke", "Migration 025",
	)
	custodyProfilesADR := readFile(t, root, "docs/adr/0095-explicit-dual-credential-recovery-custody-profiles.md")
	requireText(t, "docs/adr/0095-explicit-dual-credential-recovery-custody-profiles.md", custodyProfilesADR,
		"Explicit dual credential-recovery custody profiles",
		"secret_free_expiry_quarantine_v1", "encrypted_revocation_custody_v1",
		"only currently implemented profile", "There is no blended issuance state and no automatic fallback",
		"logically separate custody store", "pre-seal provider-issuance crash window",
		"adds no provider-token persistence", "reserved future profile",
	)
	workerBrokerReleaseADR := readFile(t, root, "docs/adr/0096-worker-credential-broker-release-and-admission.md")
	requireText(t, "docs/adr/0096-worker-credential-broker-release-and-admission.md", workerBrokerReleaseADR,
		"Worker credential-broker OCI release and exact admission",
		"ghcr.io/fkadusei/pqcscan-credential-broker", "release-worker-broker-image.yml",
		"pqcscan.workload.role=credential-broker", "v0.39.0", "Protected v0.41.0", "Current chart 0.5.1",
		"sha256:1b7b4bbaa42b47d8463cb60fc2aa0e07d174db9eda4f1ab07e6d4080eb88da3f",
		"Image admission proves only release provenance", "separate worker and broker UIDs",
		"does not place the broker beside the worker",
	)
	workerBrokerMTLSADR := readFile(t, root, "docs/adr/0097-separate-worker-broker-mtls-transport.md")
	requireText(t, "docs/adr/0097-separate-worker-broker-mtls-transport.md", workerBrokerMTLSADR,
		"Separate-workload worker credential-broker mTLS transport",
		"NetworkPolicy selects Pods rather than individual containers",
		"accepts only one `runner` principal", "before reading request content",
		"compares the certificate-derived organization and runner",
		"no automatic transport selection", "Worker configuration schema 2.0.0", "Broker schema 5.0.0",
		"NewSPIFFELifecycleHTTPTransport", "locally qualified",
	)
	workerBrokerHelmADR := readFile(t, root, "docs/adr/0098-separate-worker-broker-helm-packaging.md")
	requireText(t, "docs/adr/0098-separate-worker-broker-helm-packaging.md", workerBrokerHelmADR,
		"Separate worker credential-broker Helm packaging", "separate Deployments and ServiceAccounts",
		"ClusterIP-only broker Service", "three pairwise-distinct", "no default GitHub, KMS, metadata or public IP egress",
		"locally render/provenance-admission qualified", "Chart 0.3.1", "sha256:8eb06113", "sha256:3d2461f6", "No application workload",
	)
	workerIdentityADR := readFile(t, root, "docs/adr/0099-worker-node-generated-certificate-packaging.md")
	requireText(t, "docs/adr/0099-worker-node-generated-certificate-packaging.md", workerIdentityADR,
		"Worker node-generated certificate packaging", "chart 0.4.0", "certManagerCSI",
		"secretsStore", "distinct client and broker-server issuer names", "creates no Issuer",
		"Current chart 0.5.1", "exact v0.41.0 pair", "no-remount enrollment/CRL updates",
	)
	workerExecutionADR := readFile(t, root, "docs/adr/0100-controlled-released-worker-pair-execution.md")
	requireText(t, "docs/adr/0100-controlled-released-worker-pair-execution.md", workerExecutionADR,
		"Controlled released worker pair execution", "locally qualified and evaluation only",
		"sha256:8eb06113", "sha256:3d2461f6", "request count must remain zero",
		"wrong tenant", "HTTP 401", "complete broker outage", "worker restart",
		"ConfigMap `subPath` files", "continuous public-trust projection", "not managed-provider",
	)
	runtimeTrustADR := readFile(t, root, "docs/adr/0101-runtime-preparation-and-continuous-broker-trust-projection.md")
	requireText(t, "docs/adr/0101-runtime-preparation-and-continuous-broker-trust-projection.md", runtimeTrustADR,
		"Runtime preparation and continuous broker trust projection", "built and cloud-free tested in source",
		"init-runtime", "project-broker-trust", "mode `0700`", "minimum accepted generation",
		"CRL before enrollment", "SHA3-384 digests", "staleness bound", "withdraws enrollment/CRL authority",
		"not present in the published v0.40.0 images", "must not invoke", "No new algorithm profile",
	)
	runtimeReleaseADR := readFile(t, root, "docs/adr/0102-matching-runtime-release-and-atomic-public-trust-mount.md")
	requireText(t, "docs/adr/0102-matching-runtime-release-and-atomic-public-trust-mount.md", runtimeReleaseADR,
		"Matching runtime release and atomic public-trust mount", "built and locally qualified",
		"same non-root identity", "digest defaults are empty", "..data/<same filename>",
		"arbitrary, renamed, absolute and escaping links fail", "CRL-number and same-number-content rollback checks",
		"does not provide a monotonic bundle-generation floor", "No new product cryptographic algorithm",
	)
	dashboardADR := readFile(t, root, "docs/adr/0103-bounded-dashboard-read-projections.md")
	requireText(t, "docs/adr/0103-bounded-dashboard-read-projections.md", dashboardADR,
		"Bounded dashboard read projections", "GET /v1/dashboard/assets", "defaults to 50", "cannot exceed 100",
		"stale_snapshot", "grants no authority", "owner email", "No new cryptographic profile",
	)
	frontendADR := readFile(t, root, "docs/adr/0104-portable-frontend-and-server-session-architecture.md")
	requireText(t, "docs/adr/0104-portable-frontend-and-server-session-architecture.md", frontendADR,
		"Portable frontend and server-session architecture", "React 19.2", "TypeScript 6.0", "Vite 8.1",
		"Node.js is absent from the production runtime", "pqcscan-web", "SessionTokenCustody",
		"OIDC-native", "API-gateway compatible and gateway-neutral", "OpenAPI means the vendor-neutral",
		"no service worker", "Runtime remote modules", "WCAG 2.2 AA", "No production live-tenant frontend, signed BFF image",
	)
	frontendBFFADR := readFile(t, root, "docs/adr/0105-first-oidc-bff-and-evaluation-custody.md")
	requireText(t, "docs/adr/0105-first-oidc-bff-and-evaluation-custody.md", frontendBFFADR,
		"First OIDC BFF and evaluation token-custody path", "PKCE `S256`", "production mode rejects it",
		"__Host-pqcscan-session", "Session schema compatibility", "cannot support a production-qualified deployment",
	)
	frontendWorkspaceADR := readFile(t, root, "docs/adr/0106-locked-frontend-workspace-and-contract-generation.md")
	requireText(t, "docs/adr/0106-locked-frontend-workspace-and-contract-generation.md", frontendWorkspaceADR,
		"Locked frontend workspace and generated browser contract", "TypeScript 6.0.3", "TypeScript 5.9.3",
		"No peer override", "same-origin cookie client", "No new PQCScan product cryptographic algorithm",
	)
	frontendReadADR := readFile(t, root, "docs/adr/0107-authenticated-dashboard-read-bridge.md")
	requireText(t, "docs/adr/0107-authenticated-dashboard-read-bridge.md", frontendReadADR,
		"Authenticated same-origin dashboard read bridge", "Three-operation BFF allowlist", "evaluation-static-bearer-dashboard",
		"Production mode rejects this adapter", "No evidence is not a deterministic posture decision", "PQC-045C",
	)
	frontendContextADR := readFile(t, root, "docs/adr/0108-bounded-enterprise-context-and-algorithm-inventory.md")
	requireText(t, "docs/adr/0108-bounded-enterprise-context-and-algorithm-inventory.md", frontendContextADR,
		"Bounded enterprise context and cryptographic algorithm inventory", "Preserve the three-operation BFF boundary",
		"OBSERVED_FINDING", "CBOM_DECLARATION", "NOT_DIRECTORY_VERIFIED", "No database migration",
	)
	frontendParameterADR := readFile(t, root, "docs/adr/0109-typed-cryptographic-parameters-and-real-scan-dashboard-qualification.md")
	requireText(t, "docs/adr/0109-typed-cryptographic-parameters-and-real-scan-dashboard-qualification.md", frontendParameterADR,
		"Typed cryptographic parameters and real-scan dashboard qualification", "Additive report 1.4.0 parameter object",
		"Metadata-only transport retains types, not raw facts", "make test-real-scan-dashboard", "must not use an auth bypass",
	)
	frontendBrowserADR := readFile(t, root, "docs/adr/0110-pinned-browser-accessibility-and-visual-harness.md")
	requireText(t, "docs/adr/0110-pinned-browser-accessibility-and-visual-harness.md", frontendBrowserADR,
		"Pinned browser, accessibility and visual harness", "playwright-core` `1.60.0` as an explicit direct pin",
		"sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948",
		"--network none", "read-only repository mount", "not WCAG 2.2 AA conformance", "No report/API schema",
	)
	frontendCompositionADR := readFile(t, root, "docs/adr/0111-matched-evaluation-web-listener-and-local-composition.md")
	requireText(t, "docs/adr/0111-matched-evaluation-web-listener-and-local-composition.md", frontendCompositionADR,
		"Matched evaluation web listener and authenticated local composition", "mode: evaluation", "Secret bodies are never permitted in JSON",
		"Unknown `/auth` or `/v1` paths never fall through", "without an authentication bypass", "No database migration",
	)
	frontendRelationshipADR := readFile(t, root, "docs/adr/0112-separately-authorized-history-comparison-and-relationships.md")
	requireText(t, "docs/adr/0112-separately-authorized-history-comparison-and-relationships.md", frontendRelationshipADR,
		"Separately authorized history, comparison, and relationship views", "Six-operation closed BFF allowlist",
		"evidence-history-read", "relationship-read", "Auditors receive minimized history/comparison access but no relationship access",
		"does not decide equivalence", "No database migration", "No source path, snippet, semantic fact",
	)
	frontendAdministrationADR := readFile(t, root, "docs/adr/0113-governed-administration-and-identity-profiles.md")
	requireText(t, "docs/adr/0113-governed-administration-and-identity-profiles.md", frontendAdministrationADR,
		"Governed administration console and explicit identity profiles", "Two administration planes",
		"local_password_evaluation_v1", "ldap_directory_bind_v1", "No browser visitor may claim the first administrator",
		"failure never falls back to another profile", "PQCScan will not connect to arbitrary organization user tables through configurable SQL",
		"Secret-reference-only browser configuration", "Authentication directory and owner directory remain separate", "built documentation only",
	)
	administration := readFile(t, root, "docs/ADMINISTRATION_ARCHITECTURE.md")
	requireText(t, "docs/ADMINISTRATION_ARCHITECTURE.md", administration,
		"PQCScan administration architecture", "The current React dashboard remains read-only", "Configuration authority matrix",
		"Deployment administrator", "Organization administrator", "Developer workstation", "No unauthenticated `/setup` route",
		"PQC-043C1", "PQC-046B", "PQC-043C2", "PQC-046C", "PQC-047C1", "PQC-047C2",
		"The installer creates the organization", "never sees the referenced value", "cannot authenticate sessions or assign roles",
	)
	forbidText(t, "docs/ADMINISTRATION_ARCHITECTURE.md", administration,
		"local password is production-ready", "first user becomes admin", "fallback to local password", "arbitrary SQL query",
	)
	frontendArchitecture := readFile(t, root, "docs/PQCSCAN_FRONTEND_ARCHITECTURE.html")
	requireText(t, "docs/PQCSCAN_FRONTEND_ARCHITECTURE.html", frontendArchitecture,
		"PQCScan frontend architecture", "ADRs 0104–0119 accepted", "End-to-end browser data flow", "Governed administration architecture",
		"Architecture status legend", "Legend colors describe architecture implementation status, not RED/YELLOW/GREEN cryptographic posture",
		"Gateway-neutral deployment contract", "Identity, session and token custody", "Replaceable module structure",
		"One codebase, multiple deployment profiles", "PQC-047B locally qualified", "PQC-043C1A/B/C1/C2/C3 locally qualified", "No AI-provider dependency",
	)
	if strings.Contains(strings.ToLower(frontendArchitecture), "production ready") {
		t.Error("frontend architecture must not overclaim production readiness")
	}
	dashboardReference := readFile(t, root, "docs/DASHBOARD_REFERENCE_REVIEW.md")
	requireText(t, "docs/DASHBOARD_REFERENCE_REVIEW.md", dashboardReference,
		"product-design inspiration only", "Patterns worth retaining", "Patterns explicitly rejected",
		"Browser-side compliance scoring", "Loading, filtering, sorting or graphing an unbounded tenant portfolio",
		"browser never connects to PostgreSQL",
	)
	brokerDeployment := readFile(t, root, "deploy/helm/pqcscan-worker/templates/broker-deployment.yaml")
	requireText(t, "deploy/helm/pqcscan-worker/templates/broker-deployment.yaml", brokerDeployment,
		"pqcscan.io/workload-role: credential-broker", "brokerClientSecretProviderClass",
		"brokerServerSecretProviderClass", "automountServiceAccountToken: false", "topologySpreadConstraints:",
	)
	workerPeer := readFile(t, root, "internal/credentialbroker/worker_peer.go")
	requireText(t, "internal/credentialbroker/worker_peer.go", workerPeer,
		"PrincipalRunner", "RoleRunner", "AuthenticateWorker",
	)
	remoteClient := readFile(t, root, "internal/worker/http_credential_broker.go")
	requireText(t, "internal/worker/http_credential_broker.go", remoteClient,
		"HTTPS required except explicit loopback development", "CheckRedirect", "ValidateCredential",
		"ConfirmCredentialCleanup",
	)
	transportLifecycle := readFile(t, root, "internal/transporttls/lifecycle.go")
	requireText(t, "internal/transporttls/lifecycle.go", transportLifecycle,
		"NewSPIFFELifecycleHTTPTransport", "expectedServerSPIFFEID", "authenticate server identity",
	)
	collector := readFile(t, root, "internal/discovery/github_collector.go")
	requireText(t, "internal/discovery/github_collector.go", collector,
		"context.WithoutCancel", "CollectorCredentialCleanupSource", "ConfirmCredentialCleanup",
	)
	forbidText(t, "internal/discovery/github_collector.go", collector, "/installation/token")
	workerSource := readFile(t, root, "internal/worker/github_api_source.go")
	requireText(t, "internal/worker/github_api_source.go", workerSource,
		"maxGitHubCredentialsPerRun", "context.WithoutCancel", "ConfirmCredentialCleanup",
	)
	brokerSource := readFile(t, root, "internal/credentialbroker/github_issuer.go")
	requireText(t, "internal/credentialbroker/github_issuer.go", brokerSource,
		"RevokeCredential", `path.Join(source.baseURL.Path, "installation", "token")`,
		"http.StatusNoContent", "http.StatusUnauthorized", "http.StatusForbidden",
	)
	migration := readFile(t, root, "internal/storage/postgres/migrations/024_repository_credential_revocation_ledger.sql")
	requireText(t, "internal/storage/postgres/migrations/024_repository_credential_revocation_ledger.sql", migration,
		"repository_credential_revocation_events", "FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT",
		"fingerprints cannot authenticate provider revocation",
	)
	collectorMigration := readFile(t, root, "internal/storage/postgres/migrations/025_collector_credential_revocation_ledger.sql")
	requireText(t, "internal/storage/postgres/migrations/025_collector_credential_revocation_ledger.sql", collectorMigration,
		"collector_credential_revocation_events", "FORCE ROW LEVEL SECURITY", "GRANT SELECT, INSERT",
		"fingerprints cannot authenticate provider revocation",
	)
	forbidText(t, "internal/storage/postgres/migrations/025_collector_credential_revocation_ledger.sql", collectorMigration,
		"access_token", "token_value", "private_key", "provider_body", "raw_error",
	)
	makefile := readFile(t, root, "Makefile")
	requireText(t, "Makefile", makefile, "test-aws-kms-app-live:", "test-github-app-live:",
		"test-github-collector-live:", "test-github-worker-live:", "test-credential-revocation:")
	for _, name := range []string{
		"internal/providerauth/lifecycle.go",
		"cmd/pqcscan-credential-broker/main.go",
		"cmd/pqcscan-collector-broker/main.go",
		"internal/storage/postgres/migrations/024_repository_credential_revocation_ledger.sql",
		"internal/storage/postgres/migrations/025_collector_credential_revocation_ledger.sql",
	} {
		contents := readFile(t, root, name)
		forbidText(t, name, contents,
			"encrypted_revocation_custody_v1", "credential_ciphertext", "wrapped_credential", "sealed_token",
		)
	}
}

func TestCurrentArchitectureLegendContract(t *testing.T) {
	root := repositoryRoot(t)
	status := readFile(t, root, "docs/STATUS.md")
	currentPattern := regexp.MustCompile(`\[Current Architecture V[0-9]+\]\((CURRENT_ARCHITECTURE_V[0-9]+\.html)\)`)
	match := currentPattern.FindStringSubmatch(status)
	if len(match) != 2 {
		t.Fatal("docs/STATUS.md must link one versioned current architecture")
	}
	architecture := readFile(t, root, filepath.Join("docs", match[1]))
	requireText(t, match[1], architecture,
		"Architecture status legend",
		"Green border:",
		"built and repository-tested",
		"Yellow border:",
		"locally qualified or evaluation-only boundary",
		"Gray border:",
		"planned or next development work",
		"Legend colors describe implementation status, not RED/YELLOW/GREEN cryptographic posture",
	)
}

func TestPQC045CVisualReferenceIntegrity(t *testing.T) {
	root := repositoryRoot(t)
	manifest := readFile(t, root, "docs/visual-regression/pqc-045c/README.md")
	references := map[string]string{
		"asset-algorithm-detail-1440x1200.png":  "be1a57f6ae6edea88a2afe7b55cce1ecccafdd756142c9b693729594157d04f0",
		"dark-portfolio-1440x1200.png":          "db8aab96fb398df13066cc7f161a66a4fde7f6bfbaca1b117098b76e1d364131",
		"dark-portfolio-compact-520x900.png":    "00859264cda5c83f5ace50ceea8c02a7736746ca497547ca4df178bd14eaf160",
		"high-contrast-portfolio-1440x1200.png": "4dcc02b2b9c881039c84e34a8c09ddfb0bc14cd57b86aa8b0ea0cc890ed6d34a",
		"light-portfolio-1440x1200.png":         "205771d3e25b7b4a1c106c67e8ce5fcc8ca5a1eee476a7ec25f4ab65c723fdea",
	}
	for name, want := range references {
		path := filepath.Join(root, "docs", "visual-regression", "pqc-045c", name)
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read visual reference %s: %v", name, err)
		}
		sum := sha256.Sum256(contents)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("visual reference %s digest=%s want=%s", name, got, want)
		}
		requireText(t, "docs/visual-regression/pqc-045c/README.md", manifest, name, want)
	}
	stories := readFile(t, root, "web/apps/dashboard/src/App.stories.tsx")
	requireText(t, "web/apps/dashboard/src/App.stories.tsx", stories,
		"DarkPortfolio", "LightPortfolio", "HighContrastPortfolio", "AssetAlgorithmDetail",
		"EmptyPortfolio", "DashboardUnavailable", "SessionUnavailable",
	)
}

func TestPQC049ABrowserSnapshotContract(t *testing.T) {
	root := repositoryRoot(t)
	names := []string{
		"asset-algorithm-detail.png",
		"portfolio-dark.png",
		"portfolio-high-contrast.png",
		"portfolio-light.png",
		"portfolio-phone-390x844.png",
	}
	for _, name := range names {
		contents, err := os.ReadFile(filepath.Join(root, "web", "e2e", "__screenshots__", "chromium-pinned", name))
		if err != nil {
			t.Fatalf("read browser snapshot %s: %v", name, err)
		}
		if len(contents) < 1024 || string(contents[:8]) != "\x89PNG\r\n\x1a\n" {
			t.Errorf("browser snapshot %s is not a non-empty PNG", name)
		}
	}
	tests := readFile(t, root, "web/e2e/dashboard.spec.ts")
	for _, name := range names {
		requireText(t, "web/e2e/dashboard.spec.ts", tests, name)
	}
}

func TestRepositorySkillsAreCompleteAndBounded(t *testing.T) {
	root := repositoryRoot(t)
	skills := map[string][]string{
		".agents/skills/pqc-change-governance/SKILL.md": {
			"name: pqc-change-governance",
			"## Establish authority",
			"## Preserve invariants",
			"CURRENT_ARCHITECTURE_VXX.html",
			"visible legend",
			"internal/cryptoagility",
			"$pqc-release-validation",
		},
		".agents/skills/pqc-release-validation/SKILL.md": {
			"name: pqc-release-validation",
			"## Always run",
			"make test-governance",
			"## Select focused gates",
		},
	}
	for name, required := range skills {
		contents := readFile(t, root, name)
		requireText(t, name, contents, required...)
		if strings.Contains(contents, "[TODO") {
			t.Errorf("%s still contains scaffold TODO text", name)
		}
		if lines := strings.Count(contents, "\n") + 1; lines > 500 {
			t.Errorf("%s has %d lines; skills must remain under 500 lines", name, lines)
		}
	}
}

func TestProductDocumentationFoundation(t *testing.T) {
	root := repositoryRoot(t)
	guides := []string{
		"docs/DOCUMENTATION_HOME.md",
		"docs/DOCUMENTATION_STANDARDS.md",
		"docs/admin/ADMINISTRATOR_GUIDE.md",
		"docs/admin/AUTHENTICATION_CONFIGURATION.md",
		"docs/admin/DATABASE_OPERATIONS.md",
		"docs/admin/KEY_MANAGEMENT_AND_KMS.md",
		"docs/operator/OPERATIONS_GUIDE.md",
		"docs/developer/DEVELOPER_GUIDE.md",
		"docs/reference/CONFIGURATION_REFERENCE.md",
	}
	linkPattern := regexp.MustCompile(`\[[^]]+\]\(([^)]+)\)`)
	for _, name := range guides {
		contents := readFile(t, root, name)
		requireText(t, name, contents,
			"**Audience:**",
			"**Applies to:**",
			"**Status:**",
			"**Last reviewed:**",
		)
		forbidText(t, name, contents,
			"-----BEGIN PRIVATE KEY-----",
			"gho_",
			"sk-proj-",
		)
		for _, match := range linkPattern.FindAllStringSubmatch(contents, -1) {
			target := match[1]
			if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") ||
				strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "#") {
				continue
			}
			if index := strings.IndexByte(target, '#'); index >= 0 {
				target = target[:index]
			}
			if target == "" {
				continue
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(filepath.Join(root, filepath.FromSlash(name))), filepath.FromSlash(target)))
			if !strings.HasPrefix(resolved, root+string(filepath.Separator)) && resolved != root {
				t.Errorf("%s link escapes repository: %s", name, match[1])
				continue
			}
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s has unresolved relative link %s: %v", name, match[1], err)
			}
		}
	}

	home := readFile(t, root, "docs/DOCUMENTATION_HOME.md")
	requireText(t, "docs/DOCUMENTATION_HOME.md", home,
		"Administrator guide", "Authentication configuration", "Database operations",
		"Key management and KMS", "Operator guide", "Developer guide", "Configuration reference",
		"Production qualification plan", "Never place passwords, bearer tokens", "Current Architecture V136",
	)
	standards := readFile(t, root, "docs/DOCUMENTATION_STANDARDS.md")
	requireText(t, "docs/DOCUMENTATION_STANDARDS.md", standards,
		"Audience guides summarize and link; they do not silently redefine contracts",
		"PQCScan documentation is part of the product contract",
		"production qualification is not inferred from local validation",
		"User and administrator guidance", "Developer guidance", "Operator guidance",
	)
	administrator := readFile(t, root, "docs/admin/ADMINISTRATOR_GUIDE.md")
	requireText(t, "administrator provider-management guidance", administrator,
		"Provider-management status in source 0.100.0", "The new provider list/detail preview is separate from the existing manual Go web environment",
		"Provider testing grants no login session or role")
	developer := readFile(t, root, "docs/developer/DEVELOPER_GUIDE.md")
	requireText(t, "developer provider-management guidance", developer,
		"**Applies to:** source `0.100.0`", "Identity-provider management contract",
		"internal/providermanagement", "clients submit only its opaque safe identifier",
		"make test-federated-identity", "make postgres-test")
	operator := readFile(t, root, "docs/operator/OPERATIONS_GUIDE.md")
	requireText(t, "operator provider-management guidance", operator,
		"Identity-provider lifecycle operations", "no-listener private read handler",
		"partial success is an incident")
	adr := readFile(t, root, "docs/adr/0162-product-documentation-information-architecture.md")
	requireText(t, "ADR 0162", adr,
		"Product documentation information architecture", "PQC-051A",
		"adds no runtime", "Audience guides summarize but do not redefine contracts",
	)
	readme := readFile(t, root, "README.md")
	requireText(t, "README.md", readme, "[PQCScan documentation home](docs/DOCUMENTATION_HOME.md)")
	status := readFile(t, root, "docs/STATUS.md")
	requireText(t, "docs/STATUS.md", status, "ADR 0162 establishes a role-based product documentation system")
	traceability := readFile(t, root, "docs/TRACEABILITY.md")
	requireText(t, "docs/TRACEABILITY.md", traceability, "Role-based product documentation and upkeep")
}

func TestCryptoAgilityDocumentationContract(t *testing.T) {
	root := repositoryRoot(t)
	contract := readFile(t, root, "docs/CRYPTO_AGILITY.md")
	requireText(t, "docs/CRYPTO_AGILITY.md", contract,
		"PQCScan cryptographic agility contract",
		"Tenant-selected algorithms and silent fallback are forbidden",
		"Current registered use cases",
		"Known migration debt",
		"PQC-041",
		"No algorithm migration is complete merely because a library supports the new primitive",
	)
	adr := readFile(t, root, "docs/adr/0087-enforced-product-crypto-agility.md")
	requireText(t, "docs/adr/0087-enforced-product-crypto-agility.md", adr,
		"Enforced product cryptographic agility",
		"not a generic cryptographic execution layer",
		"tenant selection",
		"source-import gate",
	)
	catalog := readFile(t, root, "internal/cryptoagility/catalog.go")
	requireText(t, "internal/cryptoagility/catalog.go", catalog,
		"SchemaVersion = \"1.1.0\"",
		"TenantSelectable",
		"ReplacementBoundary",
		"MigrationPlan",
		"CryptoImports",
		"OperationalSources",
		"UnknownBehavior",
		"Fallback",
		"browser-session-correlation",
		"browser-identity-protocol",
		"browser-authentication-intent-custody",
		"browser-session-token-custody",
	)
	cryptoDoc := readFile(t, root, "docs/CRYPTO_AGILITY.md")
	requireText(t, "docs/CRYPTO_AGILITY.md", cryptoDoc,
		"Browser session correlation", "opaque-random-sha3-384-v1",
		"Browser identity protocol", "OIDC authorization code plus 256-bit PKCE S256",
		"Browser identity-token custody", "Production cannot select them or fall back",
	)
	webAccess := readFile(t, root, "internal/webaccess/session.go") + readFile(t, root, "internal/webaccess/session_token_custody.go") +
		readFile(t, root, "internal/webaccess/identity.go") + readFile(t, root, "internal/webaccess/pkce.go") +
		readFile(t, root, "internal/webaccess/gateway.go") + readFile(t, root, "internal/webaccess/roles.go")
	requireText(t, "internal/webaccess contracts", webAccess,
		"type SessionStore interface", "type TokenCustody interface", "SelectTokenCustody",
		"type SessionTokenMaterialCustody interface", "type BoundTokenCustody interface",
		"type IdentityProvider interface", "type GovernanceResolver interface", "SelectIdentityProvider",
		"type AuthenticationIntentStore interface", "SelectAuthenticationIntentStore", "SessionSchemaVersion = \"1.1.0\"",
		"type GatewayVerifier interface", "VerifyGatewayRequest", "RoleOrganizationAdministrator",
	)
	forbidText(t, "internal/webaccess contracts", webAccess,
		`json:"access_token"`, `json:"refresh_token"`, "RoleSuperuser", "FallbackTokenCustody",
	)
	webSessionMigration := readFile(t, root, "internal/storage/postgres/migrations/026_web_sessions.sql")
	webSessionCSRFMigration := readFile(t, root, "internal/storage/postgres/migrations/028_web_session_csrf_binding.sql")
	requireText(t, "internal/storage/postgres/migrations/026_web_sessions.sql", webSessionMigration,
		"FORCE ROW LEVEL SECURITY", "SECURITY DEFINER", "SET search_path = pg_catalog",
		"REVOKE ALL ON FUNCTION", "bearer cookies and identity-provider token bodies are forbidden",
	)
	forbidText(t, "internal/storage/postgres/migrations/026_web_sessions.sql", strings.ToLower(webSessionMigration),
		"access_token", "refresh_token", "id_token", "cookie_value", "authorization_code", "saml_response",
	)
	requireText(t, "internal/storage/postgres/migrations/028_web_session_csrf_binding.sql", webSessionCSRFMigration,
		"schema_version IN ('1.0.0','1.1.0')", "csrf_purpose = 'csrf'", "browser CSRF bearer value is never stored",
	)
}
