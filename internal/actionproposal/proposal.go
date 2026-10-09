// Package actionproposal defines a non-issuing review projection over a
// validated report. It cannot change findings, posture or production action.
package actionproposal

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sort"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/jsonbound"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
	"github.com/google/jsonschema-go/jsonschema"
)

const (
	SchemaVersion      = "1.0.0"
	Scope              = "NON_ISSUING_REVIEW"
	Authority          = "NONE"
	DispositionReview  = "REVIEW_REQUIRED"
	BasisRedAssessment = "BUILTIN_ASSESSMENT_RED"
	MaxEntries         = 512
	MaxProposalBytes   = 64 << 10
	maxReportBytes     = 8 << 20
	maxProposalDepth   = 8
	maxProposalTokens  = 10_000
)

var ErrInvalid = errors.New("action review proposal is unavailable or inconsistent")

//go:embed proposal.schema.json
var schemaBytes []byte

type Entry struct {
	FindingID   string `json:"finding_id"`
	Disposition string `json:"disposition"`
	Basis       string `json:"basis"`
}

// Proposal is a bounded, ID-only candidate for human review. A RED finding
// remains a RED finding; no field can declare an exemption or authorize work.
type Proposal struct {
	SchemaVersion       string  `json:"schema_version"`
	Scope               string  `json:"scope"`
	Authority           string  `json:"authority"`
	ReportSchemaVersion string  `json:"report_schema_version"`
	ReportDigest        string  `json:"report_digest"`
	FindingCount        int     `json:"finding_count"`
	RedFindingCount     int     `json:"red_finding_count"`
	Withheld            int     `json:"withheld"`
	Entries             []Entry `json:"entries"`
}

func Schema() []byte { return append([]byte(nil), schemaBytes...) }

// BuildCandidate rederives review candidates from the complete standalone
// report-1.7 document. It never reads source paths as action authority and
// includes suppressed RED findings conservatively until a governed exception
// contract exists. The SHA3-384 digest is the registered immutable-content
// identity over canonical json.Marshal report bytes, not a signature.
func BuildCandidate(r model.Report) (Proposal, error) {
	if r.SchemaVersion != "1.7.0" {
		return Proposal{}, ErrInvalid
	}
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxReportBytes {
		return Proposal{}, ErrInvalid
	}
	upper := bytes.ToUpper(body)
	if bytes.Contains(upper, []byte("-----BEGIN")) && bytes.Contains(upper, []byte("PRIVATE KEY-----")) {
		return Proposal{}, ErrInvalid
	}
	if report.ValidateJSON(body) != nil {
		return Proposal{}, ErrInvalid
	}
	digest, err := contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
	if err != nil {
		return Proposal{}, ErrInvalid
	}
	entries := make([]Entry, 0, len(r.Findings))
	for _, finding := range r.Findings {
		if finding.Assessment != nil && finding.Assessment.Status == model.Red {
			entries = append(entries, Entry{FindingID: finding.ID, Disposition: DispositionReview, Basis: BasisRedAssessment})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].FindingID < entries[j].FindingID })
	count := len(entries)
	if len(entries) > MaxEntries {
		entries = entries[:MaxEntries]
	}
	return Proposal{
		SchemaVersion: SchemaVersion, Scope: Scope, Authority: Authority,
		ReportSchemaVersion: r.SchemaVersion, ReportDigest: digest,
		FindingCount: len(r.Findings), RedFindingCount: count,
		Withheld: count - len(entries), Entries: entries,
	}, nil
}

// ValidateCandidate independently recomputes every field from the report.
// This is not an authorization check for hosted admission or remediation.
func ValidateCandidate(r model.Report, candidate Proposal) error {
	want, err := BuildCandidate(r)
	if err != nil || !reflect.DeepEqual(want, candidate) {
		return ErrInvalid
	}
	return nil
}

// MarshalCandidate emits canonical, strictly revalidated review bytes only.
// No CLI, worker, API, policy evaluator, store or dashboard calls this path.
func MarshalCandidate(r model.Report) ([]byte, error) {
	candidate, err := BuildCandidate(r)
	if err != nil {
		return nil, ErrInvalid
	}
	body, err := json.Marshal(candidate)
	if err != nil || len(body) > MaxProposalBytes {
		return nil, ErrInvalid
	}
	if _, err := ParseCandidate(body, r); err != nil {
		return nil, ErrInvalid
	}
	return body, nil
}

// ParseCandidate rejects ambiguity and extra authority before typed decode,
// then rederives the complete proposal from the supplied validated report.
func ParseCandidate(data []byte, r model.Report) (Proposal, error) {
	if jsonbound.Validate(data, MaxProposalBytes, maxProposalDepth, maxProposalTokens) != nil {
		return Proposal{}, ErrInvalid
	}
	var schema jsonschema.Schema
	if json.Unmarshal(schemaBytes, &schema) != nil {
		return Proposal{}, ErrInvalid
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return Proposal{}, ErrInvalid
	}
	var instance any
	if json.Unmarshal(data, &instance) != nil || resolved.Validate(instance) != nil {
		return Proposal{}, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var candidate Proposal
	if decoder.Decode(&candidate) != nil {
		return Proposal{}, ErrInvalid
	}
	if decoder.Decode(new(any)) != io.EOF || ValidateCandidate(r, candidate) != nil {
		return Proposal{}, ErrInvalid
	}
	return candidate, nil
}
