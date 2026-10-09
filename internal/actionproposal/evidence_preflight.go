package actionproposal

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
)

// C12B1 is an internal, non-issuing shape/binding check. These interfaces
// describe future authenticated governance sources; no production resolver or
// caller exists. A successful check is not authentication or action approval.
const EvidencePreflightVersion = "1.0.0"

var ErrEvidenceUnavailable = errors.New("governed action-review evidence is unavailable or inconsistent")

var (
	preflightToken  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	preflightCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ReviewScope must eventually come from an authenticated, tenant-bound job
// and accepted result. It is never derived from target source or a filename.
type ReviewScope struct {
	OrganizationID       string
	AssetID              string
	SourceCommit         string
	ReportDigest         string
	PolicyProfileID      string
	PolicyProfileVersion string
	PolicyProfileDigest  string
}

// SelectedBuild is a safe resolver result, not a self-authenticating proof.
// The future adapter must verify which binary was deployed, not only a recipe.
type SelectedBuild struct {
	OrganizationID string
	AssetID        string
	SourceCommit   string
	ArtifactDigest string
	AttestedDigest string
	EvidenceID     string
	VerifiedBy     string
	VerifiedAt     time.Time
	ValidUntil     time.Time
}

type FindingPurpose struct {
	FindingID  string
	Kind       string // PRODUCTION, TEST_ONLY or UNRESOLVED; never an exemption.
	EvidenceID string
}

// PurposeReview records independently reviewed, per-finding context. Its
// classification does not remove a finding or change cryptographic posture.
type PurposeReview struct {
	OrganizationID string
	AssetID        string
	ReportDigest   string
	ReviewerID     string
	ReviewedAt     time.Time
	ValidUntil     time.Time
	Findings       []FindingPurpose
}

// SelectedPolicy is a current organization-selected policy identity, not a
// policy evaluation or permission to alter the proposal's disposition.
type SelectedPolicy struct {
	OrganizationID string
	AssetID        string
	ProfileID      string
	ProfileVersion string
	ProfileDigest  string
	SelectedBy     string
	SelectedAt     time.Time
	ValidUntil     time.Time
}

type BuildEvidenceResolver interface {
	ResolveSelectedBuild(context.Context, ReviewScope) (SelectedBuild, error)
}

type PurposeEvidenceResolver interface {
	ResolvePurposeReview(context.Context, ReviewScope, []string) (PurposeReview, error)
}

type PolicyEvidenceResolver interface {
	ResolveSelectedPolicy(context.Context, ReviewScope) (SelectedPolicy, error)
}

// CheckNonIssuingEvidenceShape checks only bounded consistency of three
// independently supplied governance snapshots against the complete C12A
// proposal. It cannot verify the sources' authentication, issue a result,
// grant an exception, lower RED or authorize remediation. In particular,
// withheld C12A IDs cannot be treated as implicitly reviewed.
func CheckNonIssuingEvidenceShape(ctx context.Context, r model.Report, p Proposal, scope ReviewScope,
	buildSource BuildEvidenceResolver, purposeSource PurposeEvidenceResolver,
	policySource PolicyEvidenceResolver, now time.Time) error {
	if ctx == nil || ctx.Err() != nil || !sourcePresent(buildSource) ||
		!sourcePresent(purposeSource) || !sourcePresent(policySource) ||
		ValidateCandidate(r, p) != nil || p.Authority != Authority ||
		p.RedFindingCount == 0 || p.Withheld != 0 ||
		!preflightToken.MatchString(scope.OrganizationID) ||
		!preflightToken.MatchString(scope.AssetID) || scope.AssetID != r.Asset.ID ||
		!preflightCommit.MatchString(scope.SourceCommit) ||
		scope.ReportDigest != p.ReportDigest ||
		!preflightToken.MatchString(scope.PolicyProfileID) ||
		!preflightToken.MatchString(scope.PolicyProfileVersion) ||
		!validDigest(scope.PolicyProfileDigest) || !nowIsCanonical(now) {
		return ErrEvidenceUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	build, err := buildSource.ResolveSelectedBuild(bounded, scope)
	if err != nil || bounded.Err() != nil || !validBuild(scope, build, now) {
		return ErrEvidenceUnavailable
	}
	ids := make([]string, len(p.Entries))
	for i, entry := range p.Entries {
		ids[i] = entry.FindingID
	}
	purpose, err := purposeSource.ResolvePurposeReview(bounded, scope, append([]string(nil), ids...))
	if err != nil || bounded.Err() != nil || !validPurpose(scope, purpose, ids, now) {
		return ErrEvidenceUnavailable
	}
	selected, err := policySource.ResolveSelectedPolicy(bounded, scope)
	if err != nil || bounded.Err() != nil || !validPolicy(scope, selected, now) ||
		purpose.ReviewerID == selected.SelectedBy {
		return ErrEvidenceUnavailable
	}
	return nil
}

func sourcePresent(source any) bool {
	if source == nil {
		return false
	}
	v := reflect.ValueOf(source)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	default:
		return true
	}
}

func nowIsCanonical(now time.Time) bool {
	return !now.IsZero() && now.Location() == time.UTC
}

func validWindow(at, until, now time.Time) bool {
	return nowIsCanonical(at) && nowIsCanonical(until) && !at.After(now) &&
		now.Before(until) && until.Sub(at) <= 24*time.Hour
}

func validDigest(value string) bool {
	algorithm, _, err := contentdigest.Parse(value)
	return err == nil && (algorithm == contentdigest.SHA256 || algorithm == contentdigest.SHA3_384)
}

func validBuild(scope ReviewScope, build SelectedBuild, now time.Time) bool {
	return build.OrganizationID == scope.OrganizationID && build.AssetID == scope.AssetID &&
		build.SourceCommit == scope.SourceCommit && validDigest(build.ArtifactDigest) &&
		build.ArtifactDigest == build.AttestedDigest &&
		preflightToken.MatchString(build.EvidenceID) && preflightToken.MatchString(build.VerifiedBy) &&
		validWindow(build.VerifiedAt, build.ValidUntil, now)
}

func validPurpose(scope ReviewScope, purpose PurposeReview, ids []string, now time.Time) bool {
	if purpose.OrganizationID != scope.OrganizationID || purpose.AssetID != scope.AssetID ||
		purpose.ReportDigest != scope.ReportDigest || !preflightToken.MatchString(purpose.ReviewerID) ||
		!validWindow(purpose.ReviewedAt, purpose.ValidUntil, now) || len(purpose.Findings) != len(ids) {
		return false
	}
	for i, finding := range purpose.Findings {
		if finding.FindingID != ids[i] || !preflightToken.MatchString(finding.EvidenceID) {
			return false
		}
		switch finding.Kind {
		case "PRODUCTION", "TEST_ONLY", "UNRESOLVED":
		default:
			return false
		}
	}
	return true
}

func validPolicy(scope ReviewScope, selected SelectedPolicy, now time.Time) bool {
	return selected.OrganizationID == scope.OrganizationID && selected.AssetID == scope.AssetID &&
		selected.ProfileID == scope.PolicyProfileID &&
		selected.ProfileVersion == scope.PolicyProfileVersion &&
		selected.ProfileDigest == scope.PolicyProfileDigest &&
		preflightToken.MatchString(selected.SelectedBy) &&
		validWindow(selected.SelectedAt, selected.ValidUntil, now)
}
