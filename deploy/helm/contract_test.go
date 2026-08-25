package helmdeploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerChartKeepsFailClosedDefaults(t *testing.T) {
	values := readHelmFile(t, "pqcscan-worker", "values.yaml")
	for _, required := range []string{
		"platformProfile: kubernetes",
		"repository: ghcr.io/fkadusei/pqcscan-worker",
		"digest: sha256:c054ba49dc11ca3943a7d885e49b9e4ce09d027310c63dcfb3e4d9c2f699d74e",
		"name: pqcscan-worker-registry",
		"existingConfigMap: pqcscan-worker-config",
		"runtimeClassName: pqcscan-sandbox",
		"className: pqcscan-encrypted",
	} {
		if !strings.Contains(values, required) {
			t.Errorf("worker chart defaults are missing %q", required)
		}
	}
	for _, forbidden := range []string{"tag:", ":latest", "password:", "token:", "privateKey:"} {
		if strings.Contains(values, forbidden) {
			t.Errorf("worker chart defaults contain forbidden authority %q", forbidden)
		}
	}
}

func TestWorkerChartDoesNotMakeSandboxControlsOptional(t *testing.T) {
	deployment := readHelmFile(t, "pqcscan-worker", "templates", "deployment.yaml")
	for _, required := range []string{
		"replicas: 1", "type: Recreate", "automountServiceAccountToken: false",
		"runtimeClassName:", "enableServiceLinks: false", "hostNetwork: false",
		"hostPID: false", "hostIPC: false", "shareProcessNamespace: false",
		"runAsNonRoot: true", "runAsUser: 65532", "seccompProfile:",
		"type: RuntimeDefault", "allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true", "- ALL", "medium: Memory",
		"persistentVolumeClaim:",
	} {
		if !strings.Contains(deployment, required) {
			t.Errorf("worker chart template is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"privileged: true", "hostNetwork: true", "hostPID: true", "hostIPC: true",
		"hostPath:", "secret:", "serviceAccountToken:",
	} {
		if strings.Contains(deployment, forbidden) {
			t.Errorf("worker chart template contains forbidden control %q", forbidden)
		}
	}
}

func TestWorkerChartSchemaClosesSecurityValues(t *testing.T) {
	schema := readHelmFile(t, "pqcscan-worker", "values.schema.json")
	for _, required := range []string{
		`"additionalProperties": false`,
		`"const": "ghcr.io/fkadusei/pqcscan-worker"`,
		`"pattern": "^sha256:[0-9a-f]{64}$"`,
		`"maxItems": 1`,
		`"enum": ["kubernetes", "openshift"]`,
	} {
		if !strings.Contains(schema, required) {
			t.Errorf("worker values schema is missing %q", required)
		}
	}
}

func TestAdmissionChartPinsClosedRoleSpecificReleaseAuthorities(t *testing.T) {
	policy := readHelmFile(t, "pqcscan-worker-admission", "templates", "cluster-image-policy.yaml")
	for _, required := range []string{
		"mode: enforce",
		`glob: "ghcr.io/fkadusei/pqcscan-worker**"`,
		`glob: "ghcr.io/fkadusei/pqcscan-credential-broker@sha256:**"`,
		`glob: "ghcr.io/fkadusei/pqcscan-controller@sha256:**"`,
		`glob: "ghcr.io/fkadusei/pqcscan-collector@sha256:**"`,
		`glob: "ghcr.io/fkadusei/pqcscan-collector-broker@sha256:**"`,
		"issuer: https://token.actions.githubusercontent.com",
		"release-worker-image\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$",
		"release-worker-broker-image\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$",
		"release-discovery-images\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$",
		"signatureFormat: bundle",
		"predicateType: https://sigstore.dev/cosign/sign/v1",
		"oci: ghcr.io/fkadusei/pqcscan-worker",
		"oci: ghcr.io/fkadusei/pqcscan-credential-broker",
		"oci: ghcr.io/fkadusei/pqcscan-controller",
		"oci: ghcr.io/fkadusei/pqcscan-collector",
		"oci: ghcr.io/fkadusei/pqcscan-collector-broker",
		"name: pqcscan-worker-registry",
		"name: pqcscan-discovery-registry",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("admission chart is missing %q", required)
		}
	}
	for _, forbidden := range []string{"mode: warn", "issuerRegExp:", "subjectRegExp: '.*'", "ignoreTlog", `glob: "**"`, `pqcscan-credential-broker**"`, `pqcscan-controller**"`, `pqcscan-collector**"`, `pqcscan-collector-broker**"`} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("admission chart contains unsafe authority %q", forbidden)
		}
	}
	if got := strings.Count(policy, "- name: github-actions-release-workflow"); got != 1 {
		t.Fatalf("admission chart must contain exactly one worker release authority, got %d", got)
	}
	if got := strings.Count(policy, "- name: github-actions-worker-broker-release-workflow"); got != 1 {
		t.Fatalf("admission chart must contain exactly one worker credential-broker release authority, got %d", got)
	}
	if got := strings.Count(policy, "- name: github-actions-discovery-release-workflow"); got != 3 {
		t.Fatalf("admission chart must contain one closed authority per discovery role, got %d", got)
	}
}

func TestDiscoveryWorkloadChartKeepsIndependentIdentityAndHA(t *testing.T) {
	values := readHelmFile(t, "pqcscan-discovery-workloads", "values.yaml")
	for _, required := range []string{
		"replicas: 2", "repository: ghcr.io/fkadusei/pqcscan-controller",
		"repository: ghcr.io/fkadusei/pqcscan-collector", "digest: \"\"",
		"repository: ghcr.io/fkadusei/pqcscan-collector-broker",
		"identitySecretProviderClass: pqcscan-controller-identity",
		"identitySecretProviderClass: pqcscan-collector-identity",
		"identitySecretProviderClass: pqcscan-collector-broker-identity",
		"mode: secretsStore", "brokerServerIssuerName: \"\"", "issuerKind: Issuer", "duration: 1h", "renewBefore: 20m",
	} {
		if !strings.Contains(values, required) {
			t.Errorf("discovery values missing %q", required)
		}
	}
	for _, forbidden := range []string{"token:", "password:", "privateKey:", ":latest"} {
		if strings.Contains(values, forbidden) {
			t.Errorf("discovery values contain forbidden %q", forbidden)
		}
	}

	deployment := readHelmFile(t, "pqcscan-discovery-workloads", "templates", "deployments.yaml")
	for _, required := range []string{
		"automountServiceAccountToken: false", "type: RollingUpdate", "maxUnavailable: 1",
		"topologySpreadConstraints:", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false",
		"driver: secrets-store.csi.k8s.io", "secretProviderClass:", "runAsNonRoot: true",
		"seccompProfile:", "capabilities: {drop: [\"ALL\"]}", "/livez", "/readyz",
	} {
		if !strings.Contains(deployment, required) {
			t.Errorf("discovery deployment missing %q", required)
		}
	}
	for _, forbidden := range []string{"privileged: true", "hostNetwork: true", "hostPID: true", "hostPath:", "secret:", "serviceAccountToken:"} {
		if strings.Contains(deployment, forbidden) {
			t.Errorf("discovery deployment contains forbidden %q", forbidden)
		}
	}

	budgets := readHelmFile(t, "pqcscan-discovery-workloads", "templates", "disruption-budgets.yaml")
	if strings.Count(budgets, "kind: PodDisruptionBudget") != 3 || strings.Count(budgets, "minAvailable: 1") != 3 {
		t.Fatal("discovery workloads require three separate disruption budgets")
	}
	policy := readHelmFile(t, "pqcscan-discovery-workloads", "templates", "network-policies.yaml")
	for _, forbidden := range []string{"0.0.0.0/0", "::/0", "namespaceSelector: {}", "podSelector: {}"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("discovery network policy contains forbidden %q", forbidden)
		}
	}
}

func TestDiscoveryCertManagerIdentityModeIsRoleBound(t *testing.T) {
	deployment := readHelmFile(t, "pqcscan-discovery-workloads", "templates", "deployments.yaml")
	policy := readHelmFile(t, "pqcscan-discovery-workloads", "templates", "certificate-request-policies.yaml")
	for _, required := range []string{
		"driver: csi.cert-manager.io", "csi.cert-manager.io/key-algorithm: ECDSA",
		"csi.cert-manager.io/key-size: \"384\"", "csi.cert-manager.io/key-usages: \"client auth\"",
		"csi.cert-manager.io/reuse-private-key: \"false\"", "discovery-controllers", "repository-collectors",
		"credential-brokers", "csi.cert-manager.io/key-usages: \"server auth\"", "csi.cert-manager.io/dns-names:",
		"identity.certManager.brokerServerIssuerName", "client and broker server issuers must be distinct",
	} {
		if !strings.Contains(deployment, required) {
			t.Errorf("cert-manager deployment contract missing %q", required)
		}
	}
	for _, required := range []string{
		"kind: CertificateRequestPolicy", "resources: [\"certificaterequests\"]", "verbs: [\"create\"]",
		"resources: [\"certificaterequestpolicies\"]", "verbs: [\"use\"]", "cr.username",
		"isCA: false", "usages: [\"client auth\"]", "minDuration:", "maxDuration:",
		"usages: [\"server auth\"]", "$brokerServerIssuerName", "dnsNames:", "$brokerDNSName",
		"privateKey: {algorithm: ECDSA, minSize: 384, maxSize: 384}",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("certificate approval contract missing %q", required)
		}
	}
	for _, forbidden := range []string{"kind: Secret", "cert sign", "isCA: true", "system:authenticated"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("certificate approval contract contains forbidden %q", forbidden)
		}
	}
}

func readHelmFile(t *testing.T, parts ...string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
