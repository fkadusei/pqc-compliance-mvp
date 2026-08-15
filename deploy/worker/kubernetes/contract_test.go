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

func readFile(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
