package kubernetesdeploy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestWorkerPodKeepsProductionSandboxControls(t *testing.T) {
	deployment := readFile(t, "deployment.yaml")
	for _, required := range []string{
		"automountServiceAccountToken: false",
		"imagePullSecrets:",
		"name: pqcscan-worker-registry",
		"runtimeClassName: pqcscan-sandbox",
		"enableServiceLinks: false",
		"hostNetwork: false",
		"hostPID: false",
		"hostIPC: false",
		"shareProcessNamespace: false",
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"seccompProfile:",
		"type: RuntimeDefault",
		"allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true",
		"drop:\n                - ALL",
		"cpu: \"2\"",
		"memory: 2Gi",
		"ephemeral-storage: 256Mi",
		"medium: Memory",
		"sizeLimit: 512Mi",
		"persistentVolumeClaim:",
		"@sha256:",
	} {
		if !strings.Contains(deployment, required) {
			t.Errorf("worker deployment is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"privileged: true",
		"allowPrivilegeEscalation: true",
		"hostNetwork: true",
		"hostPID: true",
		"hostIPC: true",
		"hostPath:",
		"docker.sock",
		"secret:",
		"image: latest",
		":latest",
	} {
		if strings.Contains(deployment, forbidden) {
			t.Errorf("worker deployment permits forbidden control %q", forbidden)
		}
	}
	immutableImage := regexp.MustCompile(`(?m)^\s*image:\s+[^\s]+@sha256:[0-9a-f]{64}$`)
	if !immutableImage.MatchString(deployment) {
		t.Fatal("worker image must use one lowercase 64-hex sha256 digest")
	}
	if !strings.Contains(deployment, "image: ghcr.io/fkadusei/pqcscan-worker@sha256:") {
		t.Fatal("worker deployment must use the same GHCR repository as the release workflow")
	}
}

func TestWorkerNetworkPolicyFailsClosed(t *testing.T) {
	policy := readFile(t, "network-policy.yaml")
	for _, required := range []string{
		"name: pqcscan-worker-default-deny",
		"- Ingress",
		"- Egress",
		"name: pqcscan-worker-control-plane-only",
		"pqcscan.io/control-plane: \"true\"",
		"app.kubernetes.io/name: pqcscan-api",
		"port: 8443",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("worker network policy is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"0.0.0.0/0",
		"::/0",
		"port: 80",
		"namespaceSelector: {}",
		"podSelector: {}",
		"egress:\n    - {}",
	} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("worker network policy permits forbidden control %q", forbidden)
		}
	}
	if got := strings.Count(policy, "\n  egress:"); got != 1 {
		t.Fatalf("worker network policy must contain exactly one reviewed egress exception, got %d", got)
	}
}

func TestWorkerDeploymentRequiresEncryptedOutboxClassAndRestrictedNamespace(t *testing.T) {
	pvc := readFile(t, "outbox-pvc.yaml")
	if !strings.Contains(pvc, "storageClassName: pqcscan-encrypted") {
		t.Fatal("worker outbox must require the operator-provided encrypted storage class")
	}

	namespace := readFile(t, "namespace.yaml")
	for _, required := range []string{
		"policy.sigstore.dev/include: \"true\"",
		"pod-security.kubernetes.io/enforce: restricted",
		"pod-security.kubernetes.io/enforce-version: latest",
		"pod-security.kubernetes.io/audit: restricted",
		"pod-security.kubernetes.io/audit-version: latest",
		"pod-security.kubernetes.io/warn: restricted",
		"pod-security.kubernetes.io/warn-version: latest",
	} {
		if !strings.Contains(namespace, required) {
			t.Errorf("worker namespace is missing %q", required)
		}
	}
}

func TestWorkerSignatureAdmissionPinsReleaseIdentityAndFailsClosed(t *testing.T) {
	policy := readFile(t, "../kubernetes-signature-admission/cluster-image-policy.yaml")
	for _, required := range []string{
		"apiVersion: policy.sigstore.dev/v1beta1",
		"kind: ClusterImagePolicy",
		"mode: enforce",
		"glob: \"ghcr.io/fkadusei/pqcscan-worker**\"",
		"glob: \"ghcr.io/fkadusei/pqcscan-credential-broker@sha256:**\"",
		"url: https://fulcio.sigstore.dev",
		"issuer: https://token.actions.githubusercontent.com",
		"subjectRegExp: '^https://github\\.com/fkadusei/pqc-compliance-mvp/\\.github/workflows/release-worker-image\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$'",
		"subjectRegExp: '^https://github\\.com/fkadusei/pqc-compliance-mvp/\\.github/workflows/release-worker-broker-image\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$'",
		"oci: ghcr.io/fkadusei/pqcscan-credential-broker",
		"url: https://rekor.sigstore.dev",
		"signatureFormat: bundle",
		"name: cosign-release-signature",
		"predicateType: https://sigstore.dev/cosign/sign/v1",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("worker signature policy is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"mode: warn",
		"action: pass",
		"issuerRegExp:",
		"subject: '*'",
		"subjectRegExp: '.*'",
		"ignoreTlog",
		"http://fulcio",
		"http://rekor",
		"glob: \"**\"",
		"pqc-compliance-mvp/pqcscan-worker",
		"pqcscan-credential-broker**",
		"signatureFormat: legacy",
	} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("worker signature policy contains unsafe authority %q", forbidden)
		}
	}
	if got := strings.Count(policy, "- name: github-actions-release-workflow"); got != 1 {
		t.Fatalf("worker signature policy must contain exactly one release authority, got %d", got)
	}
	if got := strings.Count(policy, "- name: github-actions-worker-broker-release-workflow"); got != 1 {
		t.Fatalf("worker credential-broker signature policy must contain exactly one release authority, got %d", got)
	}
}

func TestSignatureAdmissionOverlayIncludesRestrictedWorkerBase(t *testing.T) {
	kustomization := readFile(t, "../kubernetes-signature-admission/kustomization.yaml")
	for _, required := range []string{
		"- ../kubernetes",
		"- cluster-image-policy.yaml",
	} {
		if !strings.Contains(kustomization, required) {
			t.Errorf("signature-admission overlay is missing %q", required)
		}
	}
}

func TestPolicyControllerValuesRemainFailClosed(t *testing.T) {
	values := readFile(t, "../kubernetes-signature-admission/policy-controller-values.yaml")
	for _, required := range []string{
		"replicaCount: 2",
		"failurePolicy: Fail",
		"no-match-policy: deny",
		"key: policy.sigstore.dev/include",
		"operator: In",
		"- \"true\"",
	} {
		if !strings.Contains(values, required) {
			t.Errorf("policy-controller values are missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"failurePolicy: Ignore",
		"no-match-policy: allow",
		"no-match-policy: warn",
		"policy.sigstore.dev/exclude",
		"replicaCount: 1",
	} {
		if strings.Contains(values, forbidden) {
			t.Errorf("policy-controller values contain unsafe setting %q", forbidden)
		}
	}
}

func TestLiveAdmissionHarnessDoesNotAcceptTokenArguments(t *testing.T) {
	script := readFile(t, "../../../scripts/test-kubernetes-signature-admission.sh")
	for _, required := range []string{
		"PQC_SIGNATURE_TEST_DOCKER_CONFIG",
		"PQC_SIGNATURE_TEST_WORKER_BROKER_IMAGE_REF",
		"the worker credential-broker image must be qualified with its worker image",
		"the Docker configuration must contain only one inline ghcr.io auth entry",
		"PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF",
		"PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF",
		"PQC_SIGNATURE_TEST_BROKER_IMAGE_REF",
		"controller, collector, and collector-broker image references must be qualified together",
		"pqcscan-worker-registry",
		"pqcscan-discovery-registry",
		"--type=kubernetes.io/dockerconfigjson",
		"--from-file=.dockerconfigjson=",
		"trap cleanup EXIT",
		"validatingwebhookconfiguration/policy.sigstore.dev",
		"mutatingwebhookconfiguration/policy.sigstore.dev",
		"failurePolicy to Fail",
		"--dry-run=server",
		"no-match-policy",
		"pqcscan-worker-release-signature",
		"pqcscan-worker-credential-broker-release-signature",
		"pqcscan-collector-broker-release-signature",
		"policy-controller must use the locally qualified v0.15.1 image digest",
		"must require the Cosign v3 bundle format",
		"must require the Cosign signing predicate",
		"https://sigstore.dev/cosign/sign/v1",
		"unavailable $workload_name digest was unexpectedly admitted",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("live signature-admission harness is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"gh auth token",
		"--docker-password",
		"PQC_SIGNATURE_TEST_REGISTRY_TOKEN",
		"set -x",
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("live signature-admission harness contains unsafe credential handling %q", forbidden)
		}
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
