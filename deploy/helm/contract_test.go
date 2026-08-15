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
		"digest: sha256:c9d77102ec25ed7aa8a0b40abff82dd6380acd122100032f39b225fa52ddcea2",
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

func TestAdmissionChartPinsOneClosedReleaseAuthority(t *testing.T) {
	policy := readHelmFile(t, "pqcscan-worker-admission", "templates", "cluster-image-policy.yaml")
	for _, required := range []string{
		"mode: enforce",
		`glob: "ghcr.io/fkadusei/pqcscan-worker**"`,
		"issuer: https://token.actions.githubusercontent.com",
		"release-worker-image\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$",
		"signatureFormat: bundle",
		"predicateType: https://sigstore.dev/cosign/sign/v1",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("admission chart is missing %q", required)
		}
	}
	for _, forbidden := range []string{"mode: warn", "issuerRegExp:", "subjectRegExp: '.*'", "ignoreTlog", `glob: "**"`} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("admission chart contains unsafe authority %q", forbidden)
		}
	}
	if got := strings.Count(policy, "- name: github-actions-release-workflow"); got != 1 {
		t.Fatalf("admission chart must contain exactly one release authority, got %d", got)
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
