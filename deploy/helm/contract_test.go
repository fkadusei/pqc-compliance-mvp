package helmdeploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerChartKeepsFailClosedDefaults(t *testing.T) {
	chart := readHelmFile(t, "pqcscan-worker", "Chart.yaml")
	for _, required := range []string{"version: 0.4.1", `appVersion: "0.40.0"`, `artifacthub.io/containsSecurityUpdates: "true"`} {
		if !strings.Contains(chart, required) {
			t.Errorf("worker chart metadata is missing %q", required)
		}
	}
	values := readHelmFile(t, "pqcscan-worker", "values.yaml")
	for _, required := range []string{
		"platformProfile: kubernetes",
		"repository: ghcr.io/fkadusei/pqcscan-worker",
		"digest: sha256:8eb06113d45159034d290f4dcbd4e4c99f8a133d58b6435fd2fdb21eed96147b",
		"repository: ghcr.io/fkadusei/pqcscan-credential-broker",
		"digest: sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2",
		"replicas: 2",
		"name: pqcscan-worker-registry",
		"existingConfigMap: pqcscan-worker-config",
		"existingConfigMap: pqcscan-worker-credential-broker-config",
		"existingConfigMap: pqcscan-worker-credential-broker-public-trust",
		"workloadIdentitiesKey: workload-identities.json", "enabled: false", "key: client-ca.crl.pem",
		"workerClientSecretProviderClass: pqcscan-worker-client-identity",
		"brokerClientSecretProviderClass: pqcscan-worker-broker-client-identity",
		"brokerServerSecretProviderClass: pqcscan-worker-broker-server-identity",
		"mode: secretsStore",
		"workerSubject: worker-001",
		"brokerSubject: credential-broker-001",
		"brokerServerIssuerName: \"\"",
		"duration: 1h",
		"renewBefore: 20m",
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
		"persistentVolumeClaim:", "driver: secrets-store.csi.k8s.io",
		"secretProviderClass: {{ .Values.identity.workerClientSecretProviderClass | quote }}",
		"mountPath: /etc/pqcscan/worker.json", "subPath: worker.json",
		"pqcscan.io/workload-role: worker",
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
		`"const": "ghcr.io/fkadusei/pqcscan-credential-broker"`,
		`"pattern": "^sha256:[0-9a-f]{64}$"`,
		`"maxItems": 1`,
		`"enum": ["kubernetes", "openshift"]`,
		`"minimum": 2`, `"const": 8445`,
		`"enum": ["secretsStore", "certManagerCSI"]`,
		`"const": "cert-manager.io"`,
	} {
		if !strings.Contains(schema, required) {
			t.Errorf("worker values schema is missing %q", required)
		}
	}
}

func TestWorkerCertManagerIdentityModeIsRoleBound(t *testing.T) {
	worker := readHelmFile(t, "pqcscan-worker", "templates", "deployment.yaml")
	broker := readHelmFile(t, "pqcscan-worker", "templates", "broker-deployment.yaml")
	policy := readHelmFile(t, "pqcscan-worker", "templates", "certificate-request-policies.yaml")
	helper := readHelmFile(t, "pqcscan-worker", "templates", "_helpers.tpl")
	for _, content := range []string{worker, broker} {
		for _, required := range []string{
			"driver: csi.cert-manager.io", "csi.cert-manager.io/key-algorithm: ECDSA",
			"csi.cert-manager.io/key-size: \"384\"", "csi.cert-manager.io/reuse-private-key: \"false\"",
			"csi.cert-manager.io/certificate-file: tls.crt", "csi.cert-manager.io/privatekey-file: tls.key",
			"csi.cert-manager.io/ca-file: ca.crt", "csi.cert-manager.io/fs-group: \"65532\"",
		} {
			if !strings.Contains(content, required) {
				t.Errorf("worker cert-manager CSI contract missing %q", required)
			}
		}
	}
	for _, required := range []string{
		"/runners/", "/credential-brokers/", "csi.cert-manager.io/key-usages: \"client auth\"",
		"csi.cert-manager.io/key-usages: \"server auth\"", "csi.cert-manager.io/dns-names:",
	} {
		if !strings.Contains(worker+broker, required) {
			t.Errorf("worker role identity contract missing %q", required)
		}
	}
	for _, required := range []string{
		"kind: CertificateRequestPolicy", "resources: [\"certificaterequests\"]", "verbs: [\"create\"]",
		"resources: [\"certificaterequestpolicies\"]", "verbs: [\"use\"]", "cr.username",
		"isCA: false", "usages: [\"client auth\"]", "usages: [\"server auth\"]",
		"privateKey: {algorithm: ECDSA, minSize: 384, maxSize: 384}", "$brokerDNSName",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("worker certificate approval contract missing %q", required)
		}
	}
	for _, forbidden := range []string{"kind: Secret", "isCA: true", "system:authenticated"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("worker certificate approval contract contains forbidden %q", forbidden)
		}
	}
	for _, required := range []string{
		"identity.certManager.issuerName is required in certManagerCSI mode",
		"identity.certManager.brokerServerIssuerName is required in certManagerCSI mode",
		"client and broker server issuers must be distinct",
		"certManagerCSI mode is not qualified for the OpenShift profile",
	} {
		if !strings.Contains(helper, required) {
			t.Errorf("worker cert-manager validation missing %q", required)
		}
	}
}

func TestWorkerBrokerChartSeparatesWorkloadIdentityAndNetworkAuthority(t *testing.T) {
	worker := readHelmFile(t, "pqcscan-worker", "templates", "deployment.yaml")
	broker := readHelmFile(t, "pqcscan-worker", "templates", "broker-deployment.yaml")
	accounts := readHelmFile(t, "pqcscan-worker", "templates", "service-account.yaml")
	service := readHelmFile(t, "pqcscan-worker", "templates", "broker-service.yaml")
	budget := readHelmFile(t, "pqcscan-worker", "templates", "broker-disruption-budget.yaml")
	helper := readHelmFile(t, "pqcscan-worker", "templates", "_helpers.tpl")
	for _, required := range []string{
		"replicas: {{ .Values.broker.replicas }}", "type: RollingUpdate", "maxUnavailable: 1",
		"topologySpreadConstraints:", "automountServiceAccountToken: false", "runtimeClassName:",
		"pqcscan.io/workload-role: credential-broker", "readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false", "drop:", "- ALL", "tcpSocket:",
		"/etc/pqcscan/credential-broker.json", "/run/pqcscan-private/client", "/run/pqcscan-private/server",
		"subPath: credential-broker.json",
		"mountPath: /run/pqcscan-public/workload-identities.json", "subPath: {{ .Values.broker.publicTrust.workloadIdentitiesKey | quote }}",
		"mountPath: /run/pqcscan-public/client-ca.crl.pem", "subPath: {{ .Values.broker.publicTrust.clientCRL.key | quote }}",
		"/run/pqcscan-public", "driver: secrets-store.csi.k8s.io",
		"brokerClientSecretProviderClass", "brokerServerSecretProviderClass",
	} {
		if !strings.Contains(broker, required) {
			t.Errorf("broker Deployment is missing %q", required)
		}
	}
	for _, forbidden := range []string{"pqcscan-worker@", "hostPath:", "privileged: true", "serviceAccountToken:", "kind: Secret",
		"/var/lib/pqcscan/outbox", "persistentVolumeClaim:", "/var/lib/pqcscan/workspaces"} {
		if strings.Contains(broker, forbidden) {
			t.Errorf("broker Deployment contains forbidden authority %q", forbidden)
		}
	}
	if strings.Contains(worker, "pqcscan-credential-broker@") || strings.Contains(worker, "brokerServerSecretProviderClass") {
		t.Fatal("worker Deployment absorbed broker image or server identity")
	}
	for _, unsupportedByPinnedRelease := range []string{"init-runtime", "project-broker-trust"} {
		if strings.Contains(worker+broker, unsupportedByPinnedRelease) {
			t.Errorf("chart invoked unreleased command %q with pinned v0.40.0 images", unsupportedByPinnedRelease)
		}
	}
	if strings.Count(accounts, "kind: ServiceAccount") != 2 || !strings.Contains(accounts, "brokerFullname") ||
		strings.Count(accounts, "automountServiceAccountToken: false") != 2 {
		t.Fatal("worker and broker require two token-free ServiceAccounts")
	}
	for _, required := range []string{"kind: Service", "type: ClusterIP", "targetPort: mtls", "brokerSelectorLabels"} {
		if !strings.Contains(service, required) {
			t.Errorf("internal broker Service is missing %q", required)
		}
	}
	if !strings.Contains(budget, "kind: PodDisruptionBudget") || !strings.Contains(budget, "minAvailable: 1") {
		t.Fatal("broker requires a one-replica disruption budget")
	}
	for _, required := range []string{
		"worker client, broker client, and broker server identity provider classes must be distinct",
		"worker config, broker config, and broker public trust ConfigMaps must be distinct",
	} {
		if !strings.Contains(helper, required) {
			t.Errorf("chart validation is missing %q", required)
		}
	}
}

func TestWorkerBrokerNetworkPolicyAllowsOnlyInternalDependencies(t *testing.T) {
	policy := readHelmFile(t, "pqcscan-worker", "templates", "network-policy.yaml")
	for _, required := range []string{
		"worker-broker-default-deny", "values: [pqcscan-worker, pqcscan-credential-broker]",
		"pqcscan.io/control-plane: \"true\"", "app.kubernetes.io/name: pqcscan-api", "port: 8443",
		"brokerSelectorLabels", "worker-ingress", "port: {{ .Values.broker.service.port }}",
		"kubernetes.io/metadata.name: kube-system", "k8s-app: kube-dns",
		"kubernetes.io/metadata.name: openshift-dns", "dns.operator.openshift.io/daemonset-dns: default",
		"protocol: UDP, port: 53", "protocol: TCP, port: 53",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("worker/broker NetworkPolicy is missing %q", required)
		}
	}
	for _, forbidden := range []string{"0.0.0.0/0", "::/0", "namespaceSelector: {}", "podSelector: {}", "ipBlock:", "port: 443"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("worker/broker NetworkPolicy contains broad authority %q", forbidden)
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
