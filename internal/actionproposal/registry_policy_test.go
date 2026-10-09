package actionproposal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

type policyRegistryFunc func(context.Context, string, string, string) (policyprofile.Record, error)

func (f policyRegistryFunc) GetPolicyProfile(ctx context.Context, org, id, version string) (policyprofile.Record, error) {
	return f(ctx, org, id, version)
}

func registryFixture(t *testing.T) (model.Report, Proposal, ReviewScope, SelectedBuild, PurposeReview, SelectedPolicy, policyprofile.Record, time.Time) {
	t.Helper()
	r, candidate, scope, build, purpose, selected, at := preflightFixture(t)
	effective := at.Add(-2 * time.Hour)
	expires := at.Add(2 * time.Hour)
	profile := policyprofile.Profile{
		SchemaVersion: policyprofile.SchemaVersion,
		ID:            scope.PolicyProfileID, Version: scope.PolicyProfileVersion,
		Name: "Organization review baseline", Description: "Synthetic registered profile for a non-issuing test.",
		Issuer: policyprofile.Issuer{ID: scope.OrganizationID, Name: "Synthetic Organization", Type: policyprofile.AuthorityOrganization},
		Mode:   policyprofile.ModeEnforced, EffectiveAt: effective, ExpiresAt: &expires,
		Source: policyprofile.Source{Title: "Synthetic policy", URI: "urn:example:policy:review", PublishedAt: effective.Add(-time.Hour)},
		Compatibility: policyprofile.Compatibility{
			EngineVersions: []string{"0.100.0"}, JobSchemaVersions: []string{"1.3.0"}, ReportSchemaVersions: []string{"1.7.0"},
		},
		Rules: []policyprofile.Rule{{ID: "rsa-review", Title: "RSA review", Reference: "ORG-1",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072},
			Violation:   model.ComplianceDisallowed}},
	}
	digest, err := policyprofile.Digest(profile)
	if err != nil {
		t.Fatal(err)
	}
	scope.PolicyProfileDigest, selected.ProfileDigest = digest, digest
	record := policyprofile.Record{Profile: profile, Digest: digest, State: policyprofile.StateRegistered,
		CreatedAt: effective.Add(-time.Hour), CreatedBy: "policy-registrar"}
	return r, candidate, scope, build, purpose, selected, record, at
}

func resolverForTest(t *testing.T, record policyprofile.Record, selected SelectedPolicy, at time.Time) *RegistryPolicyResolver {
	t.Helper()
	registry := policyRegistryFunc(func(context.Context, string, string, string) (policyprofile.Record, error) { return record, nil })
	selection := policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) { return selected, nil })
	resolver, err := NewRegistryPolicyResolver(registry, selection)
	if err != nil {
		t.Fatal(err)
	}
	resolver.clock = func() time.Time { return at }
	return resolver
}

func TestRegistryPolicyResolverRechecksContentAndStillCannotDiscountRed(t *testing.T) {
	r, candidate, scope, build, purpose, selected, record, at := registryFixture(t)
	var _ PolicyEvidenceResolver = (*RegistryPolicyResolver)(nil)
	resolver := resolverForTest(t, record, selected, at)
	got, err := resolver.ResolveSelectedPolicy(context.Background(), scope)
	if err != nil || got != selected {
		t.Fatalf("registered policy resolution: %+v %v", got, err)
	}
	if err := CheckNonIssuingEvidenceShape(context.Background(), r, candidate, scope,
		buildResolverFunc(func(context.Context, ReviewScope) (SelectedBuild, error) { return build, nil }),
		purposeResolverFunc(func(context.Context, ReviewScope, []string) (PurposeReview, error) { return purpose, nil }),
		resolver, at); err != nil {
		t.Fatal(err)
	}
	if candidate.RedFindingCount != 2 || candidate.Entries[0].Disposition != DispositionReview ||
		purpose.Findings[0].Kind != "TEST_ONLY" || r.Findings[0].Assessment.Status != model.Red {
		t.Fatal("registered profile became a production-action exemption")
	}
}

func TestRegistryPolicyResolverRejectsWrongRegistryStateAndChronology(t *testing.T) {
	_, _, scope, _, _, selected, record, at := registryFixture(t)
	cases := []struct {
		name   string
		change func(*policyprofile.Record, *SelectedPolicy, *ReviewScope)
	}{
		{"unregistered", func(v *policyprofile.Record, _ *SelectedPolicy, _ *ReviewScope) { v.State = "DRAFT" }},
		{"content substitution", func(v *policyprofile.Record, _ *SelectedPolicy, _ *ReviewScope) { v.Profile.Name = "Substituted" }},
		{"wrong org issuer", func(v *policyprofile.Record, s *SelectedPolicy, q *ReviewScope) {
			v.Profile.Issuer.ID = "org-2"
			v.Digest, _ = policyprofile.Digest(v.Profile)
			s.ProfileDigest, q.PolicyProfileDigest = v.Digest, v.Digest
		}},
		{"wrong profile id", func(v *policyprofile.Record, _ *SelectedPolicy, _ *ReviewScope) { v.Profile.ID = "other" }},
		{"digest substitution", func(v *policyprofile.Record, _ *SelectedPolicy, _ *ReviewScope) {
			v.Digest = "sha3-384:" + strings.Repeat("0", 96)
		}},
		{"expired profile", func(v *policyprofile.Record, s *SelectedPolicy, q *ReviewScope) {
			expires := at
			v.Profile.ExpiresAt = &expires
			v.Digest, _ = policyprofile.Digest(v.Profile)
			s.ProfileDigest, q.PolicyProfileDigest = v.Digest, v.Digest
		}},
		{"selection before effective", func(v *policyprofile.Record, s *SelectedPolicy, _ *ReviewScope) {
			s.SelectedAt = v.Profile.EffectiveAt.Add(-time.Minute)
		}},
		{"selection outlives profile", func(v *policyprofile.Record, s *SelectedPolicy, _ *ReviewScope) {
			s.ValidUntil = (*v.Profile.ExpiresAt).Add(time.Minute)
		}},
		{"registration after selection", func(v *policyprofile.Record, s *SelectedPolicy, _ *ReviewScope) {
			v.CreatedAt = s.SelectedAt.Add(time.Second)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, s, q := record, selected, scope
			v.Profile = record.Profile
			tc.change(&v, &s, &q)
			resolver := resolverForTest(t, v, s, at)
			if _, err := resolver.ResolveSelectedPolicy(context.Background(), q); !errors.Is(err, ErrEvidenceUnavailable) {
				t.Fatalf("admitted substituted registry state: %v", err)
			}
		})
	}
}

func TestRegistryPolicyResolverRejectsUnavailableSourcesWithoutReflection(t *testing.T) {
	_, _, scope, _, _, selected, record, at := registryFixture(t)
	var nilRegistry policyRegistryFunc
	var nilSelection policyResolverFunc
	for _, reader := range []PolicyRegistryReader{nil, nilRegistry} {
		if _, err := NewRegistryPolicyResolver(reader, policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) { return selected, nil })); !errors.Is(err, ErrEvidenceUnavailable) {
			t.Fatal("missing registry admitted")
		}
	}
	if _, err := NewRegistryPolicyResolver(policyRegistryFunc(func(context.Context, string, string, string) (policyprofile.Record, error) { return record, nil }), nilSelection); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("missing selection source admitted")
	}
	canary := "PRIVATE KEY CANARY"
	failing := policyRegistryFunc(func(context.Context, string, string, string) (policyprofile.Record, error) {
		return policyprofile.Record{}, errors.New(canary)
	})
	resolver, err := NewRegistryPolicyResolver(failing, policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) { return selected, nil }))
	if err != nil {
		t.Fatal(err)
	}
	resolver.clock = func() time.Time { return at }
	if _, err := resolver.ResolveSelectedPolicy(context.Background(), scope); !errors.Is(err, ErrEvidenceUnavailable) || strings.Contains(err.Error(), canary) {
		t.Fatal("registry error reflected or admitted")
	}
	selectionFailure, err := NewRegistryPolicyResolver(
		policyRegistryFunc(func(context.Context, string, string, string) (policyprofile.Record, error) { return record, nil }),
		policyResolverFunc(func(context.Context, ReviewScope) (SelectedPolicy, error) {
			return SelectedPolicy{}, errors.New(canary)
		}))
	if err != nil {
		t.Fatal(err)
	}
	selectionFailure.clock = func() time.Time { return at }
	if _, err := selectionFailure.ResolveSelectedPolicy(context.Background(), scope); !errors.Is(err, ErrEvidenceUnavailable) || strings.Contains(err.Error(), canary) {
		t.Fatal("selection error reflected or admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolverForTest(t, record, selected, at).ResolveSelectedPolicy(ctx, scope); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("cancelled context admitted")
	}
	var typedNil *RegistryPolicyResolver
	if _, err := typedNil.ResolveSelectedPolicy(context.Background(), scope); !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("nil resolver admitted")
	}
}
