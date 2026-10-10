.PHONY: build build-db build-api build-web build-worker build-controller build-collector build-credential-broker build-collector-broker build-enrollment-projector frontend-install install-frontend-browser build-frontend test-frontend test-frontend-browser test-frontend-browser-local test-web-composition test-web-delivery test-authentication-intent-custody test-session-token-custody test-web-material-custody test-web-custody-supervisor test-web-direct-runtime test-web-gateway-runtime test-local-web-browser local-web-start local-web-stop local-web-status test test-local test-governance test-discovery test-federated-identity test-directory-identity test-openldap-directory test-samba-directory test-platform-builds test-workload-identity test-certificate-lifecycle test-authenticated-service-traffic test-authorized-signer-recovery test-webhook-secret-custody test-signing-custody test-deployment-policy install-helm install-local-csi test-local-csi-live test-local-csi-contract install-local-cert-manager-csi test-local-cert-manager-csi-live install-local-approver-policy test-local-approver-policy-live test-local-approver-policy-denial-live test-local-vault-pki-live test-local-released-worker-pair-live test-helm-package test-kubernetes-signature-admission-live test-discovery-kubernetes-signature-admission-live test-release-policy verify-worker-image verify-worker-broker-image verify-discovery-image verify-web-image test-aws-kms-live test-aws-kms-app-live test-github-app-live test-github-collector-live test-github-worker-live test-google-cloud-kms-live test-credential-flow test-credential-revocation fuzz demo portfolio-test postgres-config postgres-up postgres-stop postgres-migrate postgres-test test-real-scan-dashboard test-production-activation-browser test-production-managed-user-browser

FRONTEND_PATH ?= /opt/homebrew/opt/node@24/bin:$(PATH)
.DEFAULT_GOAL := build
.PHONY: test-scanner-quality scanner-quality-report test-report17-parity
.PHONY: scanner-campaign-report scanner-campaign-review-packet scanner-negative-wave-report test-scanner-campaign
.PHONY: scanner-c5-context-packet
.PHONY: test-scanner-markupsafe-holdout scanner-markupsafe-holdout-report
test-scanner-markupsafe-holdout:
	python3 -m unittest discover -s scripts -p test_acquire_scanner_markupsafe_holdout.py
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/scanquality -run '^TestPinnedMarkupSafeVersionHoldouts$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 go test -count=1 ./internal/scanquality -run '^TestPinnedMarkupSafeVersionHoldouts$$' -v
scanner-markupsafe-holdout-report:
	env GOCACHE=$(CURDIR)/.cache/go-build PQCSCAN_MARKUPSAFE_OUTPUT=$(CURDIR)/pqcscan-output/markupsafe-holdout go test -count=1 ./internal/scanquality -run '^TestPinnedMarkupSafeVersionHoldouts$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 PQCSCAN_MARKUPSAFE_OUTPUT=$(CURDIR)/pqcscan-output/markupsafe-holdout go test -count=1 ./internal/scanquality -run '^TestPinnedMarkupSafeVersionHoldouts$$' -v
test-scanner-campaign:
	python3 -m unittest discover -s scripts -p test_acquire_scanner_campaign.py
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/scanquality -run TestScannerBroadCampaign -v
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 go test -count=1 ./internal/scanquality -run TestScannerBroadCampaign -v
scanner-campaign-report:
	env GOCACHE=$(CURDIR)/.cache/go-build PQCSCAN_CAMPAIGN_OUTPUT=$(CURDIR)/pqcscan-output/scanner-campaign go test -count=1 ./internal/scanquality -run TestScannerBroadCampaign -v
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 PQCSCAN_CAMPAIGN_OUTPUT=$(CURDIR)/pqcscan-output/scanner-campaign go test -count=1 ./internal/scanquality -run TestScannerBroadCampaign -v
scanner-campaign-review-packet:
	env GOCACHE=$(CURDIR)/.cache/go-build PQCSCAN_REVIEW_PACKET_OUTPUT=$(CURDIR)/pqcscan-output/scanner-review go test -count=1 ./internal/scanquality -run '^TestScannerBlindReviewPacket$$' -v
scanner-c5-context-packet:
	env GOCACHE=$(CURDIR)/.cache/go-build PQCSCAN_C5_PACKET_OUTPUT=$(CURDIR)/pqcscan-output/c5-context-review go test -count=1 ./internal/scanquality -run '^TestResticC5SourceOnlyPacket$$' -v
scanner-negative-wave-report:
	env GOCACHE=$(CURDIR)/.cache/go-build PQCSCAN_NEGATIVE_WAVE_OUTPUT=$(CURDIR)/pqcscan-output/scanner-negative-wave go test -count=1 ./internal/scanquality -run '^TestRepositoryShapedGroundTruth$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 PQCSCAN_NEGATIVE_WAVE_OUTPUT=$(CURDIR)/pqcscan-output/scanner-negative-wave go test -count=1 ./internal/scanquality -run '^TestRepositoryShapedGroundTruth$$' -v
test-scanner-quality:
	python3 -m unittest discover -s scripts -p test_acquire_scanner_markupsafe_holdout.py
	python3 -m unittest discover -s scripts -p test_admit_scanner_restic_source.py
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/scanquality ./cmd/pqcscan-quality
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 go test -count=1 ./internal/scanquality ./cmd/pqcscan-quality
restic-acceptance:
	bash scripts/test-restic-scanner-1.sh
test-report17-parity:
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=1 go test -count=1 ./internal/app ./internal/scanquality ./internal/sourcecontext ./internal/actionproposal ./internal/report ./internal/execution
	env GOCACHE=$(CURDIR)/.cache/go-build CGO_ENABLED=0 go test -count=1 ./internal/app ./internal/scanquality ./internal/sourcecontext ./internal/actionproposal ./internal/report ./internal/execution
scanner-quality-report:
	env GOCACHE=$(CURDIR)/.cache/go-build go run ./cmd/pqcscan-quality

FRONTEND_NPM = env PATH="$(FRONTEND_PATH)" npm
build:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan ./cmd/pqcscan
build-db:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-db ./cmd/pqcscan-db
build-api:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-api ./cmd/pqcscan-api
build-web: build-frontend
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-web ./cmd/pqcscan-web
build-worker:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-worker ./cmd/pqcscan-worker
build-controller:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-controller ./cmd/pqcscan-controller
build-collector:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-collector ./cmd/pqcscan-collector
build-credential-broker:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-credential-broker ./cmd/pqcscan-credential-broker
build-collector-broker:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-collector-broker ./cmd/pqcscan-collector-broker
build-enrollment-projector:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan-enrollment-projector ./cmd/pqcscan-enrollment-projector
frontend-install:
	cd web && $(FRONTEND_NPM) ci --cache $(CURDIR)/.cache/npm
install-frontend-browser: frontend-install
	cd web && $(FRONTEND_NPM) run playwright:install
build-frontend: frontend-install
	cd web && $(FRONTEND_NPM) run build
test-frontend: frontend-install
	cd web && $(FRONTEND_NPM) run check
	cd web && $(FRONTEND_NPM) run storybook:build
	cd web && $(FRONTEND_NPM) audit --omit=dev --audit-level=high
test-frontend-browser: frontend-install
	cd web && $(FRONTEND_NPM) run test:browser
test-frontend-browser-local:
	./scripts/test-frontend-browser-container.sh

test-production-recovery-browser:
	env GOCACHE=$(CURDIR)/.cache/go-build PQC_RECOVERY_BROWSER_BINARY="$${PQC_RECOVERY_BROWSER_BINARY:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}" go test -tags=browser_integration ./internal/webbff -run TestProductionRecoveryRealBrowserAndPublicDenial -count=1 -v

test-production-activation-browser:
	env GOCACHE=$(CURDIR)/.cache/go-build PQC_ACTIVATION_BROWSER_BINARY="$${PQC_ACTIVATION_BROWSER_BINARY:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}" go test -tags=browser_integration ./internal/webbff -run TestProductionIdentityActivationRealBrowserAndPublicDenial -count=1 -v

test-production-managed-user-browser:
	env GOCACHE=$(CURDIR)/.cache/go-build PQC_MANAGED_USER_BROWSER_BINARY="$${PQC_MANAGED_USER_BROWSER_BINARY:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}" go test -tags=browser_integration ./internal/webbff -run TestProductionManagedUserRealBrowserAndPublicPlaneClosure -count=1 -v

test-production-recovery-restart:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -tags=postgres_integration ./internal/recoveryruntime -run TestExactRecoveryCompositionSurvivesRestartAndDeletesHandoff -count=1 -v
test-web-composition: build-frontend
	env GOCACHE=$(CURDIR)/.cache/go-build PQC_WEB_STATIC_TEST_DIR=$(CURDIR)/web/dist/dashboard go test ./internal/webapp ./internal/webgovernance ./cmd/pqcscan-web -run 'Test(BuiltDashboardBundle|Static|Composition|Readiness|Web)' -v
test-web-delivery:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/webdelivery ./internal/webbff
test-authentication-intent-custody:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/authintent/production ./internal/webaccess ./internal/webbff ./internal/storage/postgres
test-session-token-custody:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/sessioncustody/production ./internal/webaccess ./internal/webbff ./internal/providermanagement ./internal/storage/postgres
test-web-material-custody:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/materialcustody/vaulttransitkv ./internal/authintent/production ./internal/sessioncustody/production ./internal/webaccess
test-web-custody-supervisor:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/webcustody ./internal/materialcustody/vaulttransitkv ./internal/authintent/production ./internal/sessioncustody/production ./internal/webaccess
test-web-direct-runtime:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/webdirectruntime ./internal/webdelivery ./internal/webcustody ./internal/materialcustody/vaulttransitkv ./internal/webbff
test-web-gateway-runtime:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/webaccess ./internal/webbff ./internal/webdelivery ./internal/webdirectruntime
test-local-web-browser: build-frontend
	test -n "$(PQC_WEB_BROWSER_BINARY)"
	env GOCACHE=$(CURDIR)/.cache/go-build PQC_WEB_STATIC_TEST_DIR=$(CURDIR)/web/dist/dashboard PQC_WEB_BROWSER_BINARY="$(PQC_WEB_BROWSER_BINARY)" go test -p 1 -tags=postgres_integration ./cmd/pqcscan-web -run 'TestPostgres(PQCScanWebLifecycle|LocalPQCScanWebLifecycle)' -v
local-web-start:
	./scripts/start-local-web.sh start
local-web-stop:
	./scripts/start-local-web.sh stop
local-web-status:
	./scripts/start-local-web.sh status
test:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./...
test-local: test-frontend
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./...
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/providerauth ./internal/credentialbroker ./internal/worker ./cmd/pqcscan-credential-broker -run 'Test(Credential|HTTPLease|Broker|GitHub|Unix|RunOnce)' -v
test-governance:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/governance ./internal/cryptoagility -count=1
test-discovery:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -race ./internal/discovery -v
test-federated-identity:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race ./internal/federatedproof ./internal/identityprovider/oidc ./internal/identityprovider/samlbroker ./internal/providermanagement -count=1
test-directory-dependency-profile:
	./scripts/test-directory-dependency-profile.sh
test-directory-identity: test-directory-dependency-profile
	env GOCACHE=$(CURDIR)/.cache/go-build go test -race -count=1 ./internal/identityprovider/directory ./internal/directorytestflow ./internal/directorylogin ./internal/providermanagement
test-openldap-directory: test-directory-dependency-profile
	./scripts/test-local-openldap.sh
test-samba-directory: test-directory-dependency-profile
	./scripts/test-local-samba-ad.sh
test-platform-builds:
	env GOCACHE=$(CURDIR)/.cache/go-build GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -exec=true ./...
	env GOCACHE=$(CURDIR)/.cache/go-build GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go test -exec=true ./...
test-workload-identity:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/transporttls ./internal/controlplane ./internal/controller ./internal/collector ./internal/worker ./internal/credentialbroker ./internal/enrollment ./cmd/pqcscan-api ./cmd/pqcscan-controller ./cmd/pqcscan-collector ./cmd/pqcscan-collector-broker ./cmd/pqcscan-worker ./cmd/pqcscan-credential-broker ./cmd/pqcscan-enrollment-projector -run 'Test(MTLS|GeneratedLocalCertificates|HTTPControlPlaneMTLS|HTTPLeaseAuthorizerMTLS|LoadWorkload|ServerRequiresMTLS|WorkerMTLS|CredentialBrokerMTLS|CollectorBroker|Render|Command|.*Lifecycle)' -v
test-certificate-lifecycle:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/transporttls ./internal/controlplane ./internal/controller ./cmd/pqcscan-api ./cmd/pqcscan-controller ./cmd/pqcscan-worker ./cmd/pqcscan-credential-broker -run 'Test(.*Lifecycle|LoadWorkloadIdentitySnapshot)' -v
test-authenticated-service-traffic:
	./scripts/test-local-authenticated-service-traffic.sh
test-authorized-signer-recovery: test-authenticated-service-traffic
test-webhook-secret-custody:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/secretprovider/vaultkvv2 ./cmd/pqcscan-api -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/discovery -run 'Test(GitHubAdapter|HTTPIngress)' -v
test-signing-custody:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/execution ./internal/worker ./internal/keyprovider/awskms ./internal/keyprovider/awskmsapp ./internal/keyprovider/gcpkms ./internal/keyprovider/fips204 ./internal/appsigning ./internal/credentialbroker ./internal/transporttls -run 'Test(HybridResultSigningPlan|CustodyHybridSigner|AWSKMS|Signer|Build|GoogleCloudKMS|ExternalMu|GitHubAppJWTSource|ClientLifecycleAcceptsOpaque)' -v
test-deployment-policy:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./deploy/worker ./deploy/worker/kubernetes ./deploy/controller ./deploy/collector ./deploy/web ./deploy/helm -v
install-helm:
	./scripts/install-helm.sh
install-local-csi: install-helm
	./scripts/install-local-secrets-store-csi.sh
test-local-csi-live: install-helm
	./scripts/test-local-secrets-store-csi.sh
test-local-csi-contract:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./deploy/workload-identity
install-local-cert-manager-csi: install-helm
	./scripts/install-local-cert-manager-csi.sh
test-local-cert-manager-csi-live: install-helm
	./scripts/test-local-cert-manager-csi.sh
install-local-approver-policy: install-helm
	./scripts/install-local-approver-policy.sh
test-local-approver-policy-live: install-helm
	./scripts/test-local-approver-policy.sh
test-local-approver-policy-denial-live: install-helm
	./scripts/test-local-approver-policy-denial.sh
test-local-vault-pki-live: install-helm
	./scripts/test-local-vault-pki.sh
test-local-released-worker-pair-live: install-helm
	PQC_LOCAL_VAULT_SCOPE=released-worker-pair ./scripts/test-local-vault-pki.sh
test-helm-package:
	./scripts/test-helm-package.sh
test-kubernetes-signature-admission-live:
	./scripts/test-kubernetes-signature-admission.sh
test-discovery-kubernetes-signature-admission-live:
	@test -n "$(PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF)" || (echo "PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF is required" >&2; exit 1)
	@test -n "$(PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF)" || (echo "PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF is required" >&2; exit 1)
	./scripts/test-kubernetes-signature-admission.sh
test-release-policy:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./deploy/release ./deploy/worker-broker -v
verify-worker-image:
	./deploy/release/verify-worker-image.sh
verify-worker-broker-image:
	./deploy/release/verify-worker-broker-image.sh
verify-discovery-image:
	./deploy/release/verify-discovery-image.sh
verify-web-image:
	./deploy/release/verify-web-image.sh
test-aws-kms-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=aws_kms_integration ./internal/keyprovider/awskms -run '^TestLiveAWSKMSHybridResultSigning$$' -v
test-aws-kms-app-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=aws_kms_app_integration ./internal/keyprovider/awskmsapp -run '^TestLiveAWSKMSGitHubAppSigning$$' -v
test-github-app-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=github_app_integration ./internal/credentialbroker -run '^TestLiveGitHubAppInstallationToken$$' -v
test-github-collector-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags='postgres_integration github_collector_integration' ./internal/controlplane -run '^TestLiveGovernedGitHubCollectorRun$$' -v
test-github-worker-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags='postgres_integration github_collector_integration github_worker_integration' ./internal/controlplane -run '^TestLiveGovernedGitHubWorkerRun$$' -v
test-google-cloud-kms-live:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=google_cloud_kms_integration ./internal/keyprovider/gcpkms -run '^TestLiveGoogleCloudKMSHybridResultSigning$$' -v
test-credential-flow:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/providerauth ./internal/appsigning ./internal/keyprovider/awskmsapp ./internal/credentialbroker ./internal/worker ./cmd/pqcscan-credential-broker ./cmd/pqcscan-collector-broker -run 'Test(Credential|HTTPLease|Broker|GitHub|Unix|RunOnce|Signer|Build)' -v
test-credential-revocation:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 ./internal/providerauth ./internal/credentialbroker ./internal/discovery ./internal/worker
fuzz:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/detector -run '^$$' -fuzz FuzzPythonAnalyzer -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/detector -run '^$$' -fuzz FuzzCStyleAnalyzers -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/repository -run '^$$' -fuzz FuzzPrivateKeyBodyNeverReported -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/certificate -run '^$$' -fuzz FuzzPublicPEMParser -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/manifest -run '^$$' -fuzz FuzzManifestParsers -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/report -run '^$$' -fuzz FuzzLocalSourceRolesJSON -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/report -run '^$$' -fuzz FuzzReport17SourceContextJSON -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/execution -run '^$$' -fuzz FuzzSignedResultJSON -fuzztime 10s -parallel 2
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/discovery -run '^$$' -fuzz FuzzParseRepositoryObservationEvent -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/dashboard -run '^$$' -fuzz FuzzBuildAlgorithmInventory -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/classical -run '^$$' -fuzz FuzzTypedCryptographicParameterExtraction -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/identityprovider/samlbroker -run '^$$' -fuzz FuzzInspectSAMLXML -fuzztime 10s
demo: build
	./bin/pqcscan scan --overwrite --output examples/output testdata/repositories
portfolio-test: build
	./scripts/test-portfolio.sh $(PORTFOLIO)
postgres-config:
	docker compose config --quiet

.PHONY: test-provider-full-browser
test-provider-full-browser:
	./scripts/test-local-provider-flow.sh
postgres-up:
	docker compose up -d postgres
postgres-stop:
	docker compose stop postgres
postgres-migrate: build-db
	./bin/pqcscan-db migrate
postgres-test:
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgres(CreationAuthority|CurrentManagedJobSelection|ManagedAcceptedReview)$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -p 1 -tags=postgres_integration ./internal/storage/postgres ./internal/controlplane ./internal/webbff ./internal/recoveryruntime ./internal/identityactivationruntime ./cmd/pqcscan-db ./cmd/pqcscan-web -run 'Test(PostgresControlPlaneLifecycle|PostgresGovernedDispatch|PostgresScheduledDiscoveryLifecycle|PostgresAuthenticatedCollectorLifecycle|PostgresWebhookSecretGovernance|PostgresDashboardAssetPaginationAndStaleSnapshot|PostgresOrganizationAdministrationStatus|PostgresPlatformComponentFreshness|PostgresWebSessionLifecycle|PostgresLocalEvaluationIdentityLifecycle|PostgresLocalAccountLifecycleCore|PostgresGovernedLocalAdministratorMutations|PostgresProductionLocalIdentityFoundation|PostgresProductionLocalLifecycle|PostgresManagedLocalOrdinaryUserLifecycle|PostgresManagedLocalUserBrowserForms|PostgresManagedLocalUserBrowserLifecycle|PostgresAdministratorGroupAuthority|PostgresStagedIdentityProofLifecycle|PostgresAtomicIdentityActivation|PrivateActivationRotationAndRecoveryLifecycle|PostgresProductionRecoveryHandlerAdapters|PostgresRecoveryIssuanceLifecycle|PostgresIdentityProviderManagementPersistence|PostgresIdentityProviderExternalMigration|ExactRecoveryCompositionSurvivesRestartAndDeletesHandoff|PostgresOIDCBFFLifecycle|PostgresLocalAdminProvisioningCLI|PostgresPQCScanWebLifecycle|PostgresLocalPQCScanWebLifecycle|AuthenticatedPostgresLifecycle|AuthenticatedLeasedPolicyRead|HostedPolicyDecisionSignedAndAccepted)' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProvider(Migration065Upgrade|ReferenceMigrationQuarantinesLegacy)$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProviderBrowserMutations$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresDirectoryProviderTestProofLifecycle$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresDirectoryLoginSessionLifecycle$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProductionBrowserGrantAndManagedCustodySources$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProviderChangePolicyBaselineAndApprovalSources$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProviderChangePolicyAuthoring$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProviderOperationsRateAndRetention$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProductionAuthenticationIntent(Custody|FreshInstall)$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProductionSessionTokenCustody(FreshInstall)?$$' -v
	env GOCACHE=$(CURDIR)/.cache/go-build go test -count=1 -tags=postgres_integration ./internal/webdirectruntime -run '^TestJoinedDirectRuntimePostgresTLSLoginCustodyAndOutage$$' -v
test-real-scan-dashboard:
	./scripts/test-real-scan-dashboard.sh
