package model

import "time"

type Status string

const (
	Red    Status = "RED"
	Yellow Status = "YELLOW"
	Green  Status = "GREEN"
	Gray   Status = "GRAY"
)

type Location struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

type Owner struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Team  string `json:"team,omitempty"`
}

type Asset struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Platform    string    `json:"platform,omitempty"`
	LastScanned time.Time `json:"last_scanned"`
	Owner       *Owner    `json:"owner,omitempty"`
}

type Finding struct {
	ID            string     `json:"id"`
	RuleID        string     `json:"rule_id"`
	RuleVersion   string     `json:"rule_version"`
	Scanner       string     `json:"scanner"`
	Category      string     `json:"category"`
	Algorithm     string     `json:"algorithm"`
	Use           string     `json:"use,omitempty"`
	QuantumRisk   bool       `json:"quantum_risk"`
	Status        Status     `json:"status"`
	Confidence    string     `json:"confidence"`
	Detector      string     `json:"detector"`
	EvidenceKind  string     `json:"evidence_kind"`
	SemanticFacts []string   `json:"semantic_facts,omitempty"`
	Location      Location   `json:"location"`
	Locations     []Location `json:"locations,omitempty"`
	Suppressed    bool       `json:"suppressed,omitempty"`
	SuppressionID string     `json:"suppression_id,omitempty"`
	Evidence      string     `json:"evidence,omitempty"`
	Remediation   string     `json:"remediation,omitempty"`
}

type Suppression struct {
	ID            string `json:"id"`
	RuleID        string `json:"rule_id"`
	Path          string `json:"path"`
	Line          int    `json:"line,omitempty"`
	Owner         string `json:"owner"`
	Justification string `json:"justification"`
	Expires       string `json:"expires"`
	Used          bool   `json:"used"`
}

type Coverage struct {
	FilesDiscovered        int      `json:"files_discovered"`
	FilesScanned           int      `json:"files_scanned"`
	FilesSkipped           int      `json:"files_skipped"`
	FilesIgnored           int      `json:"files_intentionally_ignored"`
	ManifestsDiscovered    int      `json:"manifests_discovered"`
	ManifestsAnalyzed      int      `json:"manifests_analyzed"`
	ManifestsFailed        int      `json:"manifests_failed"`
	CertificatesDiscovered int      `json:"certificates_discovered"`
	CertificatesAnalyzed   int      `json:"certificates_analyzed"`
	CertificatesIgnored    int      `json:"certificates_ignored"`
	CertificatesFailed     int      `json:"certificates_failed"`
	FilesUnsupported       int      `json:"files_unsupported"`
	FilesFailed            int      `json:"files_failed"`
	UnsupportedExtensions  []string `json:"unsupported_extensions,omitempty"`
}

func (c Coverage) Complete() bool {
	return c.FilesScanned > 0 && c.FilesUnsupported == 0 && c.FilesFailed == 0 && c.ManifestsFailed == 0 && c.CertificatesIgnored == 0 && c.CertificatesFailed == 0
}

type Component struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Path           string   `json:"path"`
	Algorithms     []string `json:"algorithms"`
	Version        string   `json:"version,omitempty"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	DependencyType string   `json:"dependency_type,omitempty"`
}

type ScanError struct {
	Scanner string `json:"scanner"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

type Report struct {
	SchemaVersion string         `json:"schema_version"`
	ToolVersion   string         `json:"tool_version"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Target        string         `json:"target"`
	Asset         Asset          `json:"asset"`
	Status        Status         `json:"readiness_status"`
	Conclusion    string         `json:"conclusion,omitempty"`
	Summary       map[Status]int `json:"summary"`
	Findings      []Finding      `json:"findings"`
	CBOM          []Component    `json:"cbom"`
	Coverage      Coverage       `json:"coverage"`
	Suppressions  []Suppression  `json:"suppressions,omitempty"`
	Errors        []ScanError    `json:"errors,omitempty"`
}
