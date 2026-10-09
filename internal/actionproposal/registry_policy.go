package actionproposal

import (
	"context"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/policyprofile"
)

// PolicyRegistryReader matches the tenant-scoped PostgreSQL policy registry
// read contract. That store verifies the persisted profile digest, but this
// interface alone does not authenticate who selected the profile for a job.
type PolicyRegistryReader interface {
	GetPolicyProfile(context.Context, string, string, string) (policyprofile.Record, error)
}

// RegistryPolicyResolver is a dormant, non-issuing C12B2A policy-content
// recheck. It wraps a separately governed selection source and a registry
// reader; neither a fake selection source nor a fake reader gains authority
// merely by satisfying an interface. No product path constructs this type.
type RegistryPolicyResolver struct {
	registry  PolicyRegistryReader
	selection PolicyEvidenceResolver
	clock     func() time.Time
}

func NewRegistryPolicyResolver(registry PolicyRegistryReader, selection PolicyEvidenceResolver) (*RegistryPolicyResolver, error) {
	if !sourcePresent(registry) || !sourcePresent(selection) {
		return nil, ErrEvidenceUnavailable
	}
	return &RegistryPolicyResolver{registry: registry, selection: selection, clock: time.Now}, nil
}

// ResolveSelectedPolicy rechecks the complete immutable organization profile
// at a server-owned UTC instant before returning the selected identity. It
// does not prove the selection actor, a deployed build or an action decision.
func (r *RegistryPolicyResolver) ResolveSelectedPolicy(ctx context.Context, scope ReviewScope) (SelectedPolicy, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || !sourcePresent(r.registry) ||
		!sourcePresent(r.selection) || r.clock == nil ||
		!preflightToken.MatchString(scope.OrganizationID) ||
		!preflightToken.MatchString(scope.AssetID) ||
		!preflightCommit.MatchString(scope.SourceCommit) ||
		!preflightToken.MatchString(scope.PolicyProfileID) ||
		!preflightToken.MatchString(scope.PolicyProfileVersion) ||
		!validDigest(scope.PolicyProfileDigest) || !reportDigestShape(scope.ReportDigest) {
		return SelectedPolicy{}, ErrEvidenceUnavailable
	}
	now := r.clock().UTC()
	if !nowIsCanonical(now) {
		return SelectedPolicy{}, ErrEvidenceUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	selected, err := r.selection.ResolveSelectedPolicy(bounded, scope)
	if err != nil || bounded.Err() != nil || !validPolicy(scope, selected, now) {
		return SelectedPolicy{}, ErrEvidenceUnavailable
	}
	record, err := r.registry.GetPolicyProfile(bounded, scope.OrganizationID, scope.PolicyProfileID, scope.PolicyProfileVersion)
	if err != nil || bounded.Err() != nil || record.State != policyprofile.StateRegistered ||
		record.Profile.ID != scope.PolicyProfileID || record.Profile.Version != scope.PolicyProfileVersion ||
		record.Profile.Issuer.Type != policyprofile.AuthorityOrganization ||
		record.Profile.Issuer.ID != scope.OrganizationID ||
		record.Digest != scope.PolicyProfileDigest ||
		policyprofile.VerifyDigest(record.Profile, record.Digest) != nil ||
		!policyprofile.ActiveAt(record.Profile, selected.SelectedAt) ||
		!policyprofile.ActiveAt(record.Profile, now) ||
		!nowIsCanonical(record.CreatedAt) || record.CreatedAt.After(selected.SelectedAt) ||
		(record.Profile.ExpiresAt != nil && selected.ValidUntil.After(*record.Profile.ExpiresAt)) {
		return SelectedPolicy{}, ErrEvidenceUnavailable
	}
	return selected, nil
}

func reportDigestShape(value string) bool {
	algorithm, _, err := contentdigest.Parse(value)
	return err == nil && algorithm == contentdigest.SHA3_384
}
