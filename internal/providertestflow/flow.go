// Package providertestflow coordinates private candidate tests. Pending
// callback material is bounded and memory-only; process loss fails closed and
// durable database claims never reopen. Production construction additionally
// requires the exact admitted production resolver/source identity. Listener,
// gateway, HA and live-provider qualification remain separate boundaries.
package providertestflow

import (
	"context"
	"reflect"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type Backend interface {
	ProviderOrganizationID() string
	ReadProviderTestCandidate(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Candidate, error)
	BeginProviderTestAttempt(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, webaccess.CorrelationDigest, time.Time) (time.Time, error)
	ClaimProviderTestAttempt(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Candidate, error)
	IssueProviderConfirmation(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (webaccess.OpaqueValue, time.Time, error)
	CompleteProviderTestAttempt(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, providermanagement.TestProof, time.Time) (providermanagement.Result, error)
}
type Authenticator interface {
	federatedproof.Authenticator
	Begin(context.Context, webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error)
}

// Resolver must construct the exact candidate's approved trust, client,
// callback and custody configuration; it cannot follow arbitrary target URLs.
type Resolver interface {
	ProviderTestDescriptor() webaccess.AdapterDescriptor
	ResolveTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error)
}

type pending struct {
	command      providermanagement.BrowserCommand
	candidate    providermanagement.Candidate
	auth         Authenticator
	intent       webaccess.AuthenticationIntent
	session      webaccess.CorrelationDigest
	confirmation webaccess.OpaqueValue
	proof        *providermanagement.TestProof
	busy, failed bool
}
type Flow struct {
	backend  Backend
	resolver Resolver
	mode     webaccess.DeploymentMode
	now      func() time.Time
	mu       sync.Mutex
	entries  map[string]*pending
	starting int
}

func NewEvaluation(backend Backend, resolver Resolver, now func() time.Time) (*Flow, error) {
	return newFlow(webaccess.ModeEvaluation, backend, resolver, now)
}

// NewProduction admits only a production-class resolver that is also the
// provider-test source presented to the guarded PostgreSQL workflow. The
// caller must pass that same object to NewProductionProviderBrowserStore.
func NewProduction(backend Backend, resolver Resolver, now func() time.Time) (*Flow, error) {
	return newFlow(webaccess.ModeProduction, backend, resolver, now)
}

func newFlow(mode webaccess.DeploymentMode, backend Backend, resolver Resolver, now func() time.Time) (*Flow, error) {
	if backend == nil || resolverIsNil(resolver) || now == nil || webaccess.ValidateOrganizationID(backend.ProviderOrganizationID()) != nil {
		return nil, providermanagement.ErrInvalidContract
	}
	descriptor := resolver.ProviderTestDescriptor()
	wantClass := webaccess.ClassEvaluation
	if mode == webaccess.ModeProduction {
		wantClass = webaccess.ClassProduction
		admitted, ok := resolver.(providermanagement.BrowserProviderTestSource)
		if !ok || admitted.Descriptor() != descriptor {
			return nil, providermanagement.ErrUnavailable
		}
	} else if mode != webaccess.ModeEvaluation {
		return nil, providermanagement.ErrInvalidContract
	}
	if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != wantClass {
		return nil, providermanagement.ErrUnavailable
	}
	return &Flow{backend: backend, resolver: resolver, mode: mode, now: now, entries: map[string]*pending{}}, nil
}

func resolverIsNil(resolver Resolver) bool {
	if resolver == nil {
		return true
	}
	value := reflect.ValueOf(resolver)
	return !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
		value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
		value.Kind() == reflect.Chan) && value.IsNil())
}
func (flow *Flow) ProviderOrganizationID() string { return flow.backend.ProviderOrganizationID() }

func (flow *Flow) DeploymentMode() webaccess.DeploymentMode {
	if flow == nil {
		return ""
	}
	return flow.mode
}

func (flow *Flow) Start(ctx context.Context, session, csrf webaccess.OpaqueValue, command providermanagement.BrowserCommand) (webaccess.AuthorizationPlan, error) {
	request, err := command.TestRequest()
	if err != nil {
		return webaccess.AuthorizationPlan{}, err
	}
	at := flow.now().UTC().Truncate(time.Second)
	flow.mu.Lock()
	flow.prune(at)
	if len(flow.entries)+flow.starting >= 64 {
		flow.mu.Unlock()
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	flow.starting++
	flow.mu.Unlock()
	defer func() { flow.mu.Lock(); flow.starting--; flow.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	candidate, err := flow.backend.ReadProviderTestCandidate(ctx, session, csrf, command, at)
	if err != nil {
		return webaccess.AuthorizationPlan{}, err
	}
	if providermanagement.ValidateCandidate(candidate) != nil || candidate.OrganizationID != flow.ProviderOrganizationID() || candidate.ProviderID != request.ProviderID || candidate.Version != request.ExpectedProviderVersion {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrConflict
	}
	if candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrConflict
	}
	auth, err := flow.resolver.ResolveTestAuthenticator(ctx, candidate.DefensiveCopy())
	if err != nil || auth == nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	d := auth.Descriptor()
	wantProtocol := webaccess.ProtocolOIDC
	if candidate.Configuration.IdentityProfile == identityprofile.IdentitySAMLBrokered {
		wantProtocol = webaccess.ProtocolSAMLBrokered
	}
	wantClass := webaccess.ClassEvaluation
	if flow.mode == webaccess.ModeProduction {
		wantClass = webaccess.ClassProduction
	}
	if webaccess.ValidateIdentityProviderDescriptor(d) != nil || d.Class != wantClass || d.Protocol != wantProtocol || d.Name != candidate.ProviderID || d.Issuer != candidate.Configuration.AuthorityURL || auth.ProofClientID() != candidate.Configuration.RelyingPartyID {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrForbidden
	}
	state, sd, err := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	if err != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	nonce, nd, err := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	if err != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	_, binding, err := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if err != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	verifier, challenge, err := webaccess.IssuePKCE()
	if err != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	sk, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrForbidden
	}
	expires, err := flow.backend.BeginProviderTestAttempt(ctx, session, csrf, command, sd, at)
	if err != nil {
		return webaccess.AuthorizationPlan{}, err
	}
	confirmation, confirmationExpiry, err := flow.backend.IssueProviderConfirmation(ctx, session, csrf, command, at)
	if err != nil {
		return webaccess.AuthorizationPlan{}, err
	}
	if confirmationExpiry.Before(expires) {
		expires = confirmationExpiry
	}
	if !expires.After(at) || expires.After(at.Add(5*time.Minute)) {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrConflict
	}
	intent := webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: candidate.ProviderID, RequestID: request.TestID,
		CallbackID: "provider-test", ReturnRouteID: "provider-admin", State: state, StateDigest: sd, Nonce: nonce, NonceDigest: nd,
		LoginBinding: binding, CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: at, ExpiresAt: expires}
	plan, err := auth.Begin(ctx, intent)
	if err != nil || webaccess.ValidateAuthorizationPlanForIntent(d, intent, plan) != nil {
		return webaccess.AuthorizationPlan{}, providermanagement.ErrUnavailable
	}
	flow.mu.Lock()
	defer flow.mu.Unlock()
	flow.entries[sd.Value] = &pending{command: command, candidate: candidate.DefensiveCopy(), auth: auth, intent: intent, session: sk, confirmation: confirmation}
	return plan, nil
}

func (flow *Flow) Complete(ctx context.Context, session, csrf, state webaccess.OpaqueValue, code webaccess.CallbackPayload) (providermanagement.Result, error) {
	at := flow.now().UTC().Truncate(time.Second)
	sk, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	key, err := webaccess.DigestOpaque(state, webaccess.PurposeOAuthState)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	flow.mu.Lock()
	flow.prune(at)
	p := flow.entries[key.Value]
	if p == nil || p.session != sk || p.failed || p.busy {
		flow.mu.Unlock()
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	p.busy = true
	flow.mu.Unlock()
	defer func() { flow.mu.Lock(); p.busy = false; flow.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if p.proof == nil {
		// Any uncertain claim or exchange is terminal. Never exchange again.
		flow.mu.Lock()
		p.failed = true
		flow.mu.Unlock()
		candidate, err := flow.backend.ClaimProviderTestAttempt(ctx, session, csrf, state, p.command, at)
		if err != nil {
			return providermanagement.Result{}, err
		}
		if candidate.OrganizationID != p.candidate.OrganizationID || candidate.ProviderID != p.candidate.ProviderID || candidate.Version != p.candidate.Version || candidate.ConfigurationDigest != p.candidate.ConfigurationDigest {
			return providermanagement.Result{}, providermanagement.ErrConflict
		}
		request, _ := p.command.TestRequest()
		proof, err := providermanagement.VerifyTestCeremony(ctx, flow.mode, candidate, request, p.auth,
			federatedproof.Ceremony{Intent: p.intent, Callback: webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: request.TestID, Kind: webaccess.CallbackOIDCCode, Payload: code, State: state, ReceivedAt: at}}, at)
		if err != nil {
			return providermanagement.Result{}, err
		}
		flow.mu.Lock()
		p.proof = &proof
		p.failed = false
		flow.mu.Unlock()
	}
	result, err := flow.backend.CompleteProviderTestAttempt(ctx, session, csrf, p.confirmation, state, p.command, p.proof.DefensiveCopy(), at)
	if err != nil {
		return providermanagement.Result{}, err
	}
	request, _ := p.command.TestRequest()
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != p.candidate.OrganizationID ||
		result.Candidate.ProviderID != p.candidate.ProviderID || result.Candidate.Plane != p.candidate.Plane ||
		result.Candidate.ConfigurationDigest != p.candidate.ConfigurationDigest || result.Candidate.Version != request.ExpectedProviderVersion+1 ||
		result.Candidate.State != providermanagement.StateTested || result.Candidate.LatestTestID != request.TestID {
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	return result, nil
}

func (flow *Flow) prune(at time.Time) {
	for key, p := range flow.entries {
		if !p.busy && !at.Before(p.intent.ExpiresAt) {
			delete(flow.entries, key)
		}
	}
}
