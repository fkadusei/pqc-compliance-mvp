package model

const (
	NPMReconciliationScanner           = "manifest"
	NPMReconciliationTarget            = "package-lock.json"
	NPMReconciliationUnresolvedMessage = "npm root-pair comparison is unresolved or conflicting"
)

// NPMReconciliationEvidence is a minimized native-runner assertion about
// target-controlled root manifest and lockfile records. It is not an installed
// package or cryptographic-use attestation and never changes posture.
type NPMReconciliationEvidence struct {
	SchemaVersion  string                   `json:"schema_version"`
	Mode           string                   `json:"mode"`
	EvidenceTrust  string                   `json:"evidence_trust"`
	ManifestSource string                   `json:"manifest_source"`
	LockSource     string                   `json:"lock_source"`
	Claims         []NPMReconciliationClaim `json:"claims"`
}

type NPMReconciliationClaim struct {
	Name                       string `json:"name"`
	Scope                      string `json:"scope"`
	RequestedVersion           string `json:"requested_version"`
	RootRequestedVersion       string `json:"root_requested_version,omitempty"`
	TopLevelRecordedVersion    string `json:"top_level_recorded_version,omitempty"`
	TopLevelSlot               string `json:"top_level_slot,omitempty"`
	AdditionalRecordedVersions int    `json:"additional_recorded_versions"`
	State                      string `json:"state"`
	Reason                     string `json:"reason"`
}
