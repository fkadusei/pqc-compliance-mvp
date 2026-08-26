package workloadidentity_test

import (
	"os"
	"strings"
	"testing"
)

func TestLocalSecretsStoreCSIContract(t *testing.T) {
	install := read(t, "../../scripts/install-local-secrets-store-csi.sh")
	verify := read(t, "../../scripts/test-local-secrets-store-csi.sh")
	for _, required := range []string{`chart_version="1.6.0"`, `chart_sha256="63a35e803d78a07df990411fc2df66d1f9426ed4508cc5794b5b4f125bb50744"`, `"docker-desktop"`, `syncSecret.enabled=false`, `enableSecretRotation=true`, `rotationPollInterval=30s`, `providerHealthCheck=false`, `tokenRequests=[]`} {
		if !strings.Contains(install, required) {
			t.Fatalf("installer missing closed local contract %q", required)
		}
	}
	for _, required := range []string{`"docker-desktop"`, `secretprovidersyncing-role`, `secrets-store.csi.k8s.io`, `secretproviderclasses.secrets-store.csi.x-k8s.io`} {
		if !strings.Contains(verify, required) {
			t.Fatalf("verification missing %q", required)
		}
	}
	if strings.Contains(install, "syncSecret.enabled=true") {
		t.Fatal("local profile must not synchronize material into Kubernetes Secrets")
	}
}

func TestLocalCertManagerCSIContract(t *testing.T) {
	install := read(t, "../../scripts/install-local-cert-manager-csi.sh")
	verify := read(t, "../../scripts/test-local-cert-manager-csi.sh")
	for _, required := range []string{`cert_manager_version="v1.20.3"`, `cert_manager_chart_sha256="ef5d707f5afbb2c3ce9892f5ff3fca0dec6864db8830a1c454b3d4822c485843"`, `csi_driver_version="v0.16.0"`, `csi_driver_chart_sha256="22e7d4fc5204e66ab8721ec552d814d48ab26935461647047e0c4f706b078a4d"`, `"docker-desktop"`, `disableAutoApproval=true`, `prometheus.enabled=false`, `app.driver.useTokenRequest=true`, `node-role.kubernetes.io/control-plane`} {
		if !strings.Contains(install, required) {
			t.Fatalf("cert-manager installer missing %q", required)
		}
	}
	for _, required := range []string{`csi.cert-manager.io`, `issuer,clusterissuer,certificate,certificaterequest`, `disableAutoApproval`, `app.driver.useTokenRequest`, `--use-token-request=true`, `expirationSeconds`} {
		if !strings.Contains(verify, required) {
			t.Fatalf("cert-manager verifier missing %q", required)
		}
	}
	for _, forbidden := range []string{"kind: Secret", "SelfSigned"} {
		if strings.Contains(install, forbidden) {
			t.Fatalf("provider-only installer contains forbidden issuer material %q", forbidden)
		}
	}
}

func TestLocalApproverPolicyContract(t *testing.T) {
	install := read(t, "../../scripts/install-local-approver-policy.sh")
	verify := read(t, "../../scripts/test-local-approver-policy.sh")
	denial := read(t, "../../scripts/test-local-approver-policy-denial.sh")
	for _, required := range []string{
		`approver_version="v0.27.0"`,
		`approver_chart_sha256="2bdcda62fe695559e340d11bc39530f19951cc625f2fdc749e20e2f71b3736aa"`,
		`"docker-desktop"`, `replicaCount=2`, `crds.keep=true`, `app.logFormat=json`,
		`app.approveSignerNames[0]=issuers.cert-manager.io/*`,
		`app.approveSignerNames[1]=clusterissuers.cert-manager.io/*`,
		`app.metrics.service.enabled=false`, `podDisruptionBudget.minAvailable=1`,
	} {
		if !strings.Contains(install, required) {
			t.Fatalf("approver installer missing %q", required)
		}
	}
	for _, required := range []string{`v0.27.0`, `readyReplicas`, `approveSignerNames`, `selector.issuerRef == {}`} {
		if !strings.Contains(verify, required) {
			t.Fatalf("approver verifier missing %q", required)
		}
	}
	for _, forbidden := range []string{`approveSignerNames=[]`, `system:authenticated`, `replicaCount=1`} {
		if strings.Contains(install, forbidden) {
			t.Fatalf("approver installer contains broad or unavailable setting %q", forbidden)
		}
	}
	for _, required := range []string{`--as="system:serviceaccount:`, `--for=condition=Approved`, `--for=condition=Denied`, `-keyout /dev/null`, `status.certificate`} {
		if !strings.Contains(denial, required) {
			t.Fatalf("approver denial drill missing %q", required)
		}
	}
	for _, forbidden := range []string{"PRIVATE KEY", "kind: Secret", "token="} {
		if strings.Contains(denial, forbidden) {
			t.Fatalf("approver denial drill contains forbidden material %q", forbidden)
		}
	}
}

func TestLocalVaultPKIContract(t *testing.T) {
	script := read(t, "../../scripts/test-local-vault-pki.sh")
	for _, required := range []string{
		`hashicorp/vault@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569`,
		`"docker-desktop"`, `--network kind`, `--tmpfs /vault/tls:`,
		`serviceaccounts/token`, `system:auth-delegator`, `disable_local_ca_jwt=true`,
		`serviceAccountRef:`, `audiences: ["$vault_audience"]`,
		`path: pki/sign/pqcscan-workload`, `allowed_uri_sans="spiffe://pqcscan.example/organizations/*"`,
		`policies=pqcscan-cert-sign`, `key_type=ec key_bits=384`, `require_cn=false`,
		`-keyout /dev/null`, `--for=condition=Ready`, `pki/revoke`, `-crl_check`,
		`unset reviewer_jwt`, `unset root_token`, `[REDACTED_JWT]`, `[REDACTED_VAULT_TOKEN]`,
		`signer outage unexpectedly produced a certificate`, `unexpectedly created a Kubernetes Secret`,
		`./scripts/test-local-csi-service-lifecycle.sh`, `csi.cert-manager.io/renew-before: 59m`,
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("Vault PKI drill missing %q", required)
		}
	}
	for _, forbidden := range []string{`kind: Secret`, `tls-skip-verify`, `VAULT_SKIP_VERIFY`, `allow_any_name=true`, `latest`} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("Vault PKI drill contains forbidden setting %q", forbidden)
		}
	}
}

func TestReleasedWorkerPairExecutionHarnessIsExactAndClosed(t *testing.T) {
	script := read(t, "../../scripts/test-local-released-worker-pair.sh")
	helper := read(t, "../../scripts/helpers/released-worker-pair/main.go")
	for _, required := range []string{
		"sha256:cf2ae750f496ddfdb7670e88d467844ec9768a3be4871c425f86e59232f40736",
		"sha256:1b7b4bbaa42b47d8463cb60fc2aa0e07d174db9eda4f1ab07e6d4080eb88da3f",
		"PQC_RELEASE_TEST_DOCKER_CONFIG", "one inline ghcr.io auth entry",
		"PQC_RELEASE_TEST_INITIAL_CRL", "PQC_RELEASE_TEST_ROTATED_CRL", "client_crl_file",
		"runtimeClassName", "pqcscan-release-evaluation-runc", "storage.className=standard",
		"identity.mode=certManagerCSI", "evaluation-material-setup", "init-development",
		"runtime-preparation", "/var/lib/pqcscan/workspaces/private", "/var/lib/pqcscan/outbox/private",
		"broker-material-setup", "emptyDir: {medium: Memory",
		"broker_probe_status_403", "broker_probe_status_401", "other-org",
		"broker-role-confusion-probe", "serviceAccountName: $broker_name", "pqcscan.io/workload-role: role-confusion-probe",
		"provider-request-count", "worker-lease-count", "broker-authorization-count",
		"broker-single-restart", "broker-outage", "broker-recovery", "worker-restart-and-enrollment",
		"crl-no-remount-update", "crl-rollback-denial", "broker-enrollment-no-remount", "broker_uids_before",
		"kubectl delete -f", "kubectl delete runtimeclass", "get certificaterequests",
		"BEGIN [A-Z ]*PRIVATE KEY", "seed_base64", "PQC_LOCAL_VAULT_SCOPE=released-worker-pair",
	} {
		if !strings.Contains(script+read(t, "../../Makefile"), required) {
			t.Fatalf("released worker pair harness missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"gh auth token", "--docker-password", "aws_kms", "api.github.com", "0.0.0.0/0",
		"kubectl cp /run/pqcscan-private/tls.key", "kind: Secret", "hostPath:", "set -x",
		"evaluation-filesystem-setup", "broker-enrollment-remount",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("released worker pair harness contains forbidden authority %q", forbidden)
		}
	}
	for _, required := range []string{
		"rsa.GenerateKey", "2048", "writeNewPrivate", "os.O_EXCL", "0o600",
		"NewSPIFFELifecycleHTTPTransport", "expectedServerSPIFFE", "expectedClientSPIFFE",
		"http.StatusNoContent", "http.StatusForbidden", "provider unavailable",
		"released worker pair helper failed: %s", "safeFailureCode", "operation_failed",
	} {
		if !strings.Contains(helper, required) {
			t.Fatalf("released worker pair helper missing %q", required)
		}
	}
}

func TestLocalCSIServiceLifecycleContract(t *testing.T) {
	script := read(t, "../../scripts/test-local-csi-service-lifecycle.sh")
	for _, required := range []string{
		`PQC_API_MTLS_IDENTITIES_FILE`, `PQC_API_TLS_CLIENT_CA_FILE`, `PQC_API_TLS_CLIENT_CRL_FILE`,
		`/identity/tls.crt`, `/identity/tls.key`, `host.docker.internal`,
		`(.identities | length) == 6`, `(.identities | length) == 3`,
		`controller did not reconnect after CSI rotation`,
		`broker did not use renewed server and control-plane client identities`,
		`/client/tls.key`, `/server/tls.key`,
		`running workloads did not continue after old enrollment removal`,
		`probe_identity_loaded`, `revocation_transport_denied`, `pki/revoke`,
		`API or broker accepted a freshly revoked in-memory client identity`,
		`BEGIN (RSA |EC |)PRIVATE KEY`,
	} {
		if !strings.Contains(script, required) {
			t.Fatalf("live CSI service lifecycle missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`kubectl create secret`, `kind: Secret`, `kubectl cp /identity/tls.key`,
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("live CSI service lifecycle contains forbidden key-custody operation %q", forbidden)
		}
	}
}

func TestCollectorBrokerProbeIsClosedAndSecretSafe(t *testing.T) {
	probe := read(t, "../../scripts/helpers/collector-broker-probe/main.go")
	for _, required := range []string{
		`MinVersion: tls.VersionTLS13`, `Proxy: nil`, `http.StatusForbidden`,
		`payload.Error != "not_authorized"`, `broker_mtls_authorization_denied`,
		`expect-transport-failure`, `revocation_transport_denied`, `probe_identity_loaded`,
		`fmt.Fprintln(os.Stderr, "collector broker probe failed")`,
	} {
		if !strings.Contains(probe, required) {
			t.Fatalf("collector broker probe missing %q", required)
		}
	}
	for _, forbidden := range []string{`fmt.Println(encoded)`, `InsecureSkipVerify`, `AccessToken`} {
		if strings.Contains(probe, forbidden) {
			t.Fatalf("collector broker probe contains unsafe output or TLS bypass %q", forbidden)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
