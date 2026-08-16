package governance_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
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
		"docs/PROJECT_CHARTER.md",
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
		"Status vocabulary",
		"Definition of done",
	)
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
	requireText(t, "docs/STATUS.md", status,
		"**Source version:** `"+version+"`",
		"**Current development edge:** connect an external local PKI signing issuer and explicit request-approval policy to the locally qualified node-generated certificate provider",
		"**Immediate next slice:** add the closed external-issuer/approval contract, extend the strict workload chart with cert-manager CSI volumes, mount separate short-lived role identities, and prove cross-role, renewal, revocation, and failure behavior",
		"Separate `pqcscan-controller` process",
		"Production qualification still required",
	)

	architecture := readFile(t, root, "docs/CURRENT_ARCHITECTURE_V19.html")
	requireText(t, "docs/CURRENT_ARCHITECTURE_V19.html", architecture,
		"Version "+version,
		"CURRENT EDGE",
		"CSI node provider",
		"Approval + issuer",
		"Connect an external local PKI signer and explicit approval policy",
		"Leaf key stays in node memory",
		"Automatic approval disabled",
	)
	if strings.Contains(strings.ToLower(architecture), "production ready") {
		t.Error("current architecture must use qualified status vocabulary, not an unbounded production-ready claim")
	}

	tabbedArchitecture := readFile(t, root, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html")
	requireText(t, "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html", tabbedArchitecture,
		"PQCScan Production Architecture — Current",
		"Discovery ingress and dispatcher",
		"Continuous-discovery HMAC ingress, immutable observations/intents, governed dispatch, bounded recovery, and duplicate suppression",
		"Authenticated GitHub repository collector runner",
		"Split Kubernetes and OpenShift-compatible Helm charts",
	)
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
		"role-bound keyless release/admission contracts are built",
		"A provider event is not job authority.",
		"Authenticated single-cycle discovery controller with tenant/digest verification",
		"Split strict-schema charts built; live platform qualification remains",
		"built and locally qualified through migration 018",
		"Authenticated GitHub repository collector runner with server-selected authority, exact broker redemption, provenance, bounded egress and immutable closed coverage",
		"Integrate concrete production webhook-secret custody with authenticated rotation, revocation telemetry and audit correlation",
		"Connect an external local PKI signer and explicit request policy to node-generated cert-manager CSI, add the closed workload chart mode, then qualify role denial, renewal, revocation, broker packaging, HA, upgrades and recovery",
		`[&quot;ArrowRight&quot;, &quot;ArrowLeft&quot;, &quot;Home&quot;, &quot;End&quot;]`,
	)
	forbidText(t, name, architecture,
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
			"CURRENT_ARCHITECTURE_V19.html",
			"PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html",
		)
	}

	todos := readFile(t, root, "TODOS.md")
	requireText(t, "TODOS.md", todos,
		"P1: Authenticated discovery ingress and dispatch recovery",
		"P1: Deployable scheduled-discovery controller",
		"P1: Approved discovery collectors",
		"Production identity and non-exportable custody integration",
		"Live managed signing-provider qualification",
		"Live Kubernetes and OpenShift qualification",
		"Production operations and release approval",
	)

	traceability := readFile(t, root, "docs/TRACEABILITY.md")
	requireText(t, "docs/TRACEABILITY.md", traceability,
		"Continuous discovery observations",
		"Durable observation and scan-intent outbox",
		"Governed scan-intent dispatch",
		"Authenticated discovery ingress and dispatch recovery",
		"Scheduled discovery visibility lifecycle",
		"Authenticated discovery controller",
		"Approved GitHub repository collector core",
		"Authenticated repository collector and broker peer",
		"Collector telemetry and governed failed-run recovery",
		"Distributed webhook admission and secret rotation",
		"Built and cloud-free tested",
		"Built and locally qualified",
	)
}

func TestRepositorySkillsAreCompleteAndBounded(t *testing.T) {
	root := repositoryRoot(t)
	skills := map[string][]string{
		".agents/skills/pqc-change-governance/SKILL.md": {
			"name: pqc-change-governance",
			"## Establish authority",
			"## Preserve invariants",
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
