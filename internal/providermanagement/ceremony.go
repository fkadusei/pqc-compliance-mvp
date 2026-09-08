package providermanagement

import (
	"context"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

// VerifyTestCeremony projects one verified login into a candidate-bound test
// proof. The private coordinator must supply the current governed candidate,
// its exact configured authenticator, and an exclusively claimed ceremony.
// This function grants no session or role and persists no authentication body.
// Durable claiming, retries and current administrator authorization belong to
// the coordinator and guarded mutation workflow, not to this projection.
func VerifyTestCeremony(ctx context.Context, mode webaccess.DeploymentMode, candidate Candidate,
	request TestRequest, authenticator federatedproof.Authenticator,
	ceremony federatedproof.Ceremony, testedAt time.Time) (TestProof, error) {
	if ctx.Err() != nil || ValidateCandidate(candidate) != nil || ValidateTestRequest(request) != nil ||
		!canonicalTime(testedAt) || authenticator == nil ||
		!isFederatedProfile(candidate.Configuration.IdentityProfile) ||
		candidate.ProviderID != request.ProviderID || candidate.Version != request.ExpectedProviderVersion ||
		(candidate.State != StateDraft && candidate.State != StateStaged && candidate.State != StateTested) {
		return TestProof{}, ErrInvalidContract
	}
	wantClass := webaccess.ClassEvaluation
	switch mode {
	case webaccess.ModeEvaluation:
	case webaccess.ModeProduction:
		wantClass = webaccess.ClassProduction
	default:
		return TestProof{}, ErrInvalidContract
	}
	descriptor := authenticator.Descriptor()
	configuration := candidate.Configuration
	wantProtocol := webaccess.ProtocolOIDC
	if configuration.IdentityProfile == identityprofile.IdentitySAMLBrokered {
		wantProtocol = webaccess.ProtocolSAMLBrokered
	}
	if webaccess.ValidateIdentityProviderDescriptor(descriptor) != nil || descriptor.Class != wantClass ||
		descriptor.Name != candidate.ProviderID || descriptor.Issuer != configuration.AuthorityURL ||
		descriptor.Protocol != wantProtocol || authenticator.ProofClientID() != configuration.RelyingPartyID ||
		webaccess.ValidateCallbackForProvider(descriptor, ceremony.Intent, ceremony.Callback) != nil ||
		ceremony.Intent.RequestID != request.TestID || ceremony.Callback.ReceivedAt.After(testedAt) ||
		!testedAt.Before(ceremony.Intent.ExpiresAt) {
		return TestProof{}, ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	assertion, err := authenticator.CompleteProof(ctx, ceremony.Intent, ceremony.Callback, configuration.GroupClaim)
	if err != nil || ctx.Err() != nil || federatedproof.ValidateAssertion(assertion) != nil ||
		assertion.ProviderID != candidate.ProviderID || assertion.IdentityProfile != configuration.IdentityProfile ||
		assertion.Issuer != configuration.AuthorityURL {
		return TestProof{}, ErrUnavailable
	}
	group := sort.SearchStrings(assertion.Groups, configuration.ExternalGroupID)
	if group == len(assertion.Groups) || assertion.Groups[group] != configuration.ExternalGroupID {
		return TestProof{}, ErrForbidden
	}
	expires := testedAt.Add(MaximumTestProofAge)
	for _, bound := range []time.Time{ceremony.Intent.ExpiresAt,
		assertion.AuthenticatedAt.Add(time.Duration(configuration.MaximumAuthAgeSecs) * time.Second)} {
		if bound.Before(expires) {
			expires = bound
		}
	}
	proof := TestProof{SchemaVersion: SchemaVersion, TestID: request.TestID,
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID,
		ProviderVersion: candidate.Version, ConfigurationDigest: candidate.ConfigurationDigest,
		Plane: candidate.Plane, IdentityProfile: configuration.IdentityProfile, Issuer: assertion.Issuer,
		Subject: assertion.Subject, ExternalGroupID: configuration.ExternalGroupID,
		ACR: assertion.ACR, AMR: append([]string(nil), assertion.AMR...), Strength: assertion.Strength,
		AuthenticatedAt: assertion.AuthenticatedAt, TestedAt: testedAt, ExpiresAt: expires}
	if ValidateTestProofAgainstCandidate(proof, candidate, request, testedAt) != nil {
		return TestProof{}, ErrForbidden
	}
	return proof, nil
}
