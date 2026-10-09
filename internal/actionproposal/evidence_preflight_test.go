package actionproposal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
)

type buildResolverFunc func(context.Context, ReviewScope) (SelectedBuild, error)

func (f buildResolverFunc) ResolveSelectedBuild(ctx context.Context, scope ReviewScope) (SelectedBuild, error) {
	return f(ctx, scope)
}

type purposeResolverFunc func(context.Context, ReviewScope, []string) (PurposeReview, error)

func (f purposeResolverFunc) ResolvePurposeReview(ctx context.Context, scope ReviewScope, ids []string) (PurposeReview, error) {
	return f(ctx, scope, ids)
}

type policyResolverFunc func(context.Context, ReviewScope) (SelectedPolicy, error)

func (f policyResolverFunc) ResolveSelectedPolicy(ctx context.Context, scope ReviewScope) (SelectedPolicy, error) {
	return f(ctx, scope)
}

func preflightFixture(t *testing.T) (model.Report, Proposal, ReviewScope, SelectedBuild, PurposeReview, SelectedPolicy, time.Time) {
	t.Helper()
	r := proposalReport(t)
	p, err := BuildCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 9, 13, 0, 0, 0, time.UTC)
	scope := ReviewScope{OrganizationID: "org-1", AssetID: r.Asset.ID,
		SourceCommit: strings.Repeat("a", 40), ReportDigest: p.ReportDigest}
	artifact, err := contentdigest.Compute([]byte("synthetic-artifact-identity"), contentdigest.SHA3_384)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := contentdigest.Compute([]byte("synthetic-policy-identity"), contentdigest.SHA3_384)
	if err != nil {
		t.Fatal(err)
	}
	scope.PolicyProfileID, scope.PolicyProfileVersion, scope.PolicyProfileDigest = "org-policy", "1.0.0", policyDigest
	build := SelectedBuild{OrganizationID: scope.OrganizationID, AssetID: scope.AssetID,
		SourceCommit: scope.SourceCommit, ArtifactDigest: artifact, AttestedDigest: artifact,
		EvidenceID: "build-proof-1", VerifiedBy: "build-verifier", VerifiedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour)}
	purpose := PurposeReview{OrganizationID: scope.OrganizationID, AssetID: scope.AssetID,
		ReportDigest: scope.ReportDigest, ReviewerID: "independent-reviewer",
		ReviewedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour),
		Findings: []FindingPurpose{
			{FindingID: p.Entries[0].FindingID, Kind: "TEST_ONLY", EvidenceID: "purpose-1"},
			{FindingID: p.Entries[1].FindingID, Kind: "PRODUCTION", EvidenceID: "purpose-2"},
		}}
	policy := SelectedPolicy{OrganizationID: scope.OrganizationID, AssetID: scope.AssetID,
		ProfileID: "org-policy", ProfileVersion: "1.0.0", ProfileDigest: policyDigest,
		SelectedBy: "policy-admin", SelectedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour)}
	return r, p, scope, build, purpose, policy, now
}

func checkEvidence(r model.Report, p Proposal, scope ReviewScope, build SelectedBuild,
	purpose PurposeReview, policy SelectedPolicy, now time.Time) error {
	return CheckNonIssuingEvidenceShape(context.Background(), r, p, scope,
		buildResolverFunc(func(context.Context, ReviewScope) (SelectedBuild, error) { return build, nil }),
		purposeResolverFunc(func(context.Context, ReviewScope, []string) (PurposeReview, error) { return purpose, nil }),
		policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) { return policy, nil }), now)
}

func TestNonIssuingEvidencePreflightBindsAllRedWithoutDiscount(t *testing.T) {
	r, p, scope, build, purpose, policy, now := preflightFixture(t)
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEvidence(r, p, scope, build, purpose, policy, now); err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || string(before) != string(after) || p.RedFindingCount != 2 ||
		p.Entries[0].Disposition != DispositionReview || p.Entries[1].Disposition != DispositionReview {
		t.Fatal("evidence preflight changed report or RED review inventory")
	}
	// TEST_ONLY is a review classification, not permission to remove RED.
	if purpose.Findings[0].Kind != "TEST_ONLY" || r.Findings[0].Assessment.Status != model.Red {
		t.Fatal("test purpose discounted RED")
	}
}

func TestNonIssuingEvidencePreflightRejectsSubstitutionAndStaleEvidence(t *testing.T) {
	r, p, scope, build, purpose, policy, now := preflightFixture(t)
	cases := []struct {
		name   string
		mutate func(*ReviewScope, *SelectedBuild, *PurposeReview, *SelectedPolicy, *time.Time)
	}{
		{"wrong tenant", func(s *ReviewScope, _ *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			s.OrganizationID = "org-2"
		}},
		{"wrong asset", func(s *ReviewScope, _ *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			s.AssetID = "other"
		}},
		{"wrong report digest", func(s *ReviewScope, _ *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			s.ReportDigest = strings.Replace(s.ReportDigest, "a", "b", 1)
		}},
		{"wrong commit", func(s *ReviewScope, _ *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			s.SourceCommit = strings.Repeat("b", 40)
		}},
		{"unattested artifact", func(_ *ReviewScope, b *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			b.AttestedDigest = strings.Replace(b.AttestedDigest, "a", "b", 1)
		}},
		{"unbound build tenant", func(_ *ReviewScope, b *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			b.OrganizationID = "org-2"
		}},
		{"expired build", func(_ *ReviewScope, b *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			b.ValidUntil = now
		}},
		{"future build", func(_ *ReviewScope, b *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			b.VerifiedAt = now.Add(time.Minute)
		}},
		{"unbound purpose", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.ReportDigest = "wrong"
		}},
		{"missing purpose", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.Findings = v.Findings[:1]
		}},
		{"reordered purpose", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.Findings[0], v.Findings[1] = v.Findings[1], v.Findings[0]
		}},
		{"unknown purpose", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.Findings[0].Kind = "EXEMPT"
		}},
		{"target text evidence", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.Findings[0].EvidenceID = "../../PRIVATE KEY"
		}},
		{"expired purpose", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, _ *SelectedPolicy, _ *time.Time) {
			v.ValidUntil = now
		}},
		{"wrong policy tenant", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.OrganizationID = "org-2"
		}},
		{"wrong policy profile", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.ProfileID = "other-policy"
		}},
		{"wrong policy version", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.ProfileVersion = "2.0.0"
		}},
		{"substituted valid policy digest", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.ProfileDigest = "sha3-384:" + strings.Repeat("0", 96)
		}},
		{"unknown policy digest", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.ProfileDigest = "md5:abcd"
		}},
		{"same reviewer and selector", func(_ *ReviewScope, _ *SelectedBuild, v *PurposeReview, q *SelectedPolicy, _ *time.Time) {
			q.SelectedBy = v.ReviewerID
		}},
		{"expired policy", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, v *SelectedPolicy, _ *time.Time) {
			v.ValidUntil = now
		}},
		{"non UTC time", func(_ *ReviewScope, _ *SelectedBuild, _ *PurposeReview, _ *SelectedPolicy, n *time.Time) {
			*n = n.In(time.FixedZone("offset", 3600))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, b, v, q, n := scope, build, purpose, policy, now
			v.Findings = append([]FindingPurpose(nil), purpose.Findings...)
			tc.mutate(&s, &b, &v, &q, &n)
			if err := checkEvidence(r, p, s, b, v, q, n); !errors.Is(err, ErrEvidenceUnavailable) {
				t.Fatalf("admitted substituted evidence: %v", err)
			}
		})
	}
}

func TestNonIssuingEvidencePreflightRequiresSourcesAndHidesErrors(t *testing.T) {
	r, p, scope, build, purpose, policy, now := preflightFixture(t)
	goodBuild := buildResolverFunc(func(context.Context, ReviewScope) (SelectedBuild, error) { return build, nil })
	goodPurpose := purposeResolverFunc(func(context.Context, ReviewScope, []string) (PurposeReview, error) { return purpose, nil })
	goodPolicy := policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) { return policy, nil })
	var typedNil buildResolverFunc
	for _, source := range []BuildEvidenceResolver{nil, typedNil} {
		if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, source, goodPurpose, goodPolicy, now); !errors.Is(err, ErrEvidenceUnavailable) {
			t.Fatal("missing build source admitted")
		}
	}
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, goodBuild, nil, goodPolicy, now); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("missing purpose source admitted")
	}
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, goodBuild, goodPurpose, nil, now); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("missing policy source admitted")
	}
	canary := "PRIVATE KEY CANARY"
	failing := buildResolverFunc(func(context.Context, ReviewScope) (SelectedBuild, error) { return SelectedBuild{}, errors.New(canary) })
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, failing, goodPurpose, goodPolicy, now); !errors.Is(err, ErrEvidenceUnavailable) || strings.Contains(err.Error(), canary) {
		t.Fatal("source failure leaked or was admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CheckNonIssuingEvidenceShape(ctx, r, p, scope, goodBuild, goodPurpose, goodPolicy, now); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("cancelled context admitted")
	}
}

func TestNonIssuingEvidencePreflightDoesNotDropWithheldRed(t *testing.T) {
	r := proposalReport(t)
	template := r.Findings[1]
	r.Findings = make([]model.Finding, MaxEntries+1)
	for i := range r.Findings {
		finding := template
		finding.ID = fmt.Sprintf("%016x", i+1)
		finding.Location.Line = i + 1
		r.Findings[i] = finding
	}
	r.Coverage.FilesDiscovered, r.Coverage.FilesScanned = 1, 1
	refreshProposalReport(t, &r)
	p, err := BuildCandidate(r)
	if err != nil || p.Withheld != 1 {
		t.Fatalf("expected one withheld RED: %+v %v", p, err)
	}
	_, _, scope, build, purpose, policy, now := preflightFixture(t)
	scope.AssetID, scope.ReportDigest = r.Asset.ID, p.ReportDigest
	purpose.ReportDigest = p.ReportDigest
	if err := checkEvidence(r, p, scope, build, purpose, policy, now); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("withheld RED was silently excluded from review")
	}
}

func TestNonIssuingEvidencePreflightDoesNotMutateInputs(t *testing.T) {
	r, p, scope, build, purpose, policy, now := preflightFixture(t)
	before := append([]FindingPurpose(nil), purpose.Findings...)
	if err := checkEvidence(r, p, scope, build, purpose, policy, now); err != nil || !reflect.DeepEqual(before, purpose.Findings) {
		t.Fatal("preflight mutated purpose evidence")
	}
}

func TestNonIssuingEvidencePreflightShortCircuitsAndPassesOnlyCanonicalIDs(t *testing.T) {
	r, p, scope, build, purpose, policy, now := preflightFixture(t)
	buildCalls, purposeCalls, policyCalls := 0, 0, 0
	buildSource := buildResolverFunc(func(_ context.Context, got ReviewScope) (SelectedBuild, error) {
		buildCalls++
		if got != scope {
			t.Fatal("build resolver received substituted scope")
		}
		return build, nil
	})
	purposeSource := purposeResolverFunc(func(_ context.Context, got ReviewScope, ids []string) (PurposeReview, error) {
		purposeCalls++
		if got != scope || len(ids) != len(p.Entries) || ids[0] != p.Entries[0].FindingID || ids[1] != p.Entries[1].FindingID {
			t.Fatal("purpose resolver received noncanonical RED identity")
		}
		ids[0] = "mutated-copy"
		return purpose, nil
	})
	policySource := policyResolverFunc(func(_ context.Context, got ReviewScope) (SelectedPolicy, error) {
		policyCalls++
		if got != scope {
			t.Fatal("policy resolver received substituted scope")
		}
		return policy, nil
	})
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, buildSource, purposeSource, policySource, now); err != nil ||
		buildCalls != 1 || purposeCalls != 1 || policyCalls != 1 || p.Entries[0].FindingID == "mutated-copy" {
		t.Fatal("preflight did not preserve canonical proposal or resolver order")
	}
	buildCalls, purposeCalls, policyCalls = 0, 0, 0
	failingBuild := buildResolverFunc(func(context.Context, ReviewScope) (SelectedBuild, error) {
		buildCalls++
		return SelectedBuild{}, ErrEvidenceUnavailable
	})
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, failingBuild, purposeSource, policySource, now); !errors.Is(err, ErrEvidenceUnavailable) ||
		buildCalls != 1 || purposeCalls != 0 || policyCalls != 0 {
		t.Fatal("later resolvers ran after build failure")
	}
	buildCalls, purposeCalls, policyCalls = 0, 0, 0
	failingPurpose := purposeResolverFunc(func(context.Context, ReviewScope, []string) (PurposeReview, error) {
		purposeCalls++
		return PurposeReview{}, ErrEvidenceUnavailable
	})
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, p, scope, buildSource, failingPurpose, policySource, now); !errors.Is(err, ErrEvidenceUnavailable) ||
		buildCalls != 1 || purposeCalls != 1 || policyCalls != 0 {
		t.Fatal("policy resolver ran after purpose failure")
	}
}
