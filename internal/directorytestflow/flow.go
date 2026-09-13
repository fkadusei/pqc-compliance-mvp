// Package directorytestflow coordinates one-use private LDAP candidate tests.
// Passwords remain inside the directory request and are destroyed before the
// call returns; only a minimized proof may be retained for a bounded save retry.
package directorytestflow

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

var ErrAuthenticationFailed = errors.New("directory provider test: authentication failed")

type Backend interface {
	ProviderOrganizationID() string
	ClaimDirectoryProviderTest(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Candidate, time.Time, error)
	CompleteDirectoryProviderTest(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, providermanagement.TestProof, time.Time) (providermanagement.Result, error)
}

type Authenticator interface {
	Configuration() directory.Configuration
	Authenticate(context.Context, directory.Request) (directory.Result, error)
}

// Resolver constructs only the exact candidate's approved trust, service
// custody and admission adapters. It cannot select a target from browser input.
type Resolver interface {
	ProviderTestDescriptor() webaccess.AdapterDescriptor
	ResolveDirectoryTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error)
}

type pending struct {
	session       webaccess.CorrelationDigest
	commandDigest string
	candidate     providermanagement.Candidate
	proof         providermanagement.TestProof
	expiresAt     time.Time
	busy          bool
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

func New(backend Backend, resolver Resolver, now func() time.Time) (*Flow, error) {
	return NewEvaluation(backend, resolver, now)
}

func NewEvaluation(backend Backend, resolver Resolver, now func() time.Time) (*Flow, error) {
	return newFlow(webaccess.ModeEvaluation, backend, resolver, now)
}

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

func (flow *Flow) ProviderOrganizationID() string {
	if flow == nil {
		return ""
	}
	return flow.backend.ProviderOrganizationID()
}

func (flow *Flow) DeploymentMode() webaccess.DeploymentMode {
	if flow == nil {
		return ""
	}
	return flow.mode
}

func (flow *Flow) Test(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, login string, password *directory.Password, sourceDigest string) (providermanagement.Result, error) {
	if password != nil {
		defer password.Destroy()
	}
	if flow == nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	request, requestErr := command.TestRequest()
	commandDigest, commandErr := command.Digest()
	sessionDigest, sessionErr := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	confirmationDigest, confirmationErr := webaccess.DigestOpaque(confirmation, webaccess.PurposeProviderMutation)
	at := flow.now().UTC().Truncate(time.Second)
	if requestErr != nil || commandErr != nil || sessionErr != nil || confirmationErr != nil || password == nil || ctx.Err() != nil ||
		at.IsZero() || at.Location() != time.UTC {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	directoryRequest := directory.Request{SchemaVersion: directory.SchemaVersion, RequestID: request.TestID,
		Login: login, Password: password, SourceDigest: sourceDigest, RequestedAt: at}
	if directory.ValidateRequest(directoryRequest) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}

	flow.mu.Lock()
	flow.prune(at)
	entry := flow.entries[confirmationDigest.Value]
	if entry != nil {
		if entry.busy || entry.session != sessionDigest || entry.commandDigest != commandDigest || !at.Before(entry.expiresAt) {
			flow.mu.Unlock()
			return providermanagement.Result{}, providermanagement.ErrConflict
		}
		entry.busy = true
		flow.mu.Unlock()
		return flow.complete(ctx, session, csrf, confirmation, command, entry)
	}
	if len(flow.entries)+flow.starting >= 64 {
		flow.mu.Unlock()
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	flow.starting++
	flow.mu.Unlock()
	defer func() {
		flow.mu.Lock()
		flow.starting--
		flow.mu.Unlock()
	}()

	operation, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	candidate, expiresAt, err := flow.backend.ClaimDirectoryProviderTest(operation, session, csrf, confirmation, command, at)
	if err != nil {
		return providermanagement.Result{}, err
	}
	if providermanagement.ValidateCandidate(candidate) != nil || candidate.OrganizationID != flow.ProviderOrganizationID() ||
		candidate.ProviderID != request.ProviderID || candidate.Version != request.ExpectedProviderVersion ||
		candidate.Configuration.IdentityProfile != identityprofile.IdentityLDAP ||
		(candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested) ||
		!expiresAt.After(at) || expiresAt.After(at.Add(5*time.Minute)) {
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	want, err := providermanagement.DirectoryProviderConfiguration(candidate)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	authenticator, err := flow.resolver.ResolveDirectoryTestAuthenticator(operation, candidate.DefensiveCopy())
	if err != nil || authenticator == nil || !reflect.DeepEqual(authenticator.Configuration(), want) {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	identity, err := authenticator.Authenticate(operation, directoryRequest)
	if errors.Is(err, directory.ErrUnauthenticated) {
		return providermanagement.Result{}, ErrAuthenticationFailed
	}
	if err != nil || directory.ValidateResult(identity) != nil || identity.ProviderID != want.ProviderID ||
		identity.ConfigurationVersion != want.ConfigurationVersion || identity.Profile != identityprofile.IdentityLDAP ||
		identity.Plane != want.Plane || identity.StableIDKind != want.StableIDKind || identity.GroupIDKind != directory.StableEntryUUID ||
		identity.Strength != webaccess.StrengthAAL1 || identity.AuthenticatedAt != at || !contains(identity.GroupStableIDs, candidate.Configuration.ExternalGroupID) {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	proof := providermanagement.TestProof{SchemaVersion: providermanagement.SchemaVersion, TestID: request.TestID,
		OrganizationID: candidate.OrganizationID, ProviderID: candidate.ProviderID, ProviderVersion: candidate.Version,
		ConfigurationDigest: candidate.ConfigurationDigest, Plane: candidate.Plane, IdentityProfile: identityprofile.IdentityLDAP,
		Subject: identity.StableID, ExternalGroupID: candidate.Configuration.ExternalGroupID, AMR: []string{"pwd"},
		DirectoryStableIDKind: identity.StableIDKind, DirectoryGroupIDKind: identity.GroupIDKind,
		Strength: identity.Strength, AuthenticatedAt: identity.AuthenticatedAt, TestedAt: at, ExpiresAt: at.Add(providermanagement.MaximumTestProofAge)}
	if providermanagement.ValidateTestProofAgainstCandidate(proof, candidate, request, at) != nil {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	entry = &pending{session: sessionDigest, commandDigest: commandDigest, candidate: candidate.DefensiveCopy(), proof: proof.DefensiveCopy(), expiresAt: expiresAt, busy: true}
	flow.mu.Lock()
	if _, exists := flow.entries[confirmationDigest.Value]; exists {
		flow.mu.Unlock()
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	flow.entries[confirmationDigest.Value] = entry
	flow.mu.Unlock()
	return flow.complete(operation, session, csrf, confirmation, command, entry)
}

func (flow *Flow) complete(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, entry *pending) (providermanagement.Result, error) {
	result, err := flow.backend.CompleteDirectoryProviderTest(ctx, session, csrf, confirmation, command, entry.proof.DefensiveCopy(), flow.now().UTC().Truncate(time.Second))
	flow.mu.Lock()
	defer flow.mu.Unlock()
	entry.busy = false
	if err != nil {
		if !errors.Is(err, providermanagement.ErrUnavailable) {
			for key, value := range flow.entries {
				if value == entry {
					delete(flow.entries, key)
				}
			}
		}
		return providermanagement.Result{}, err
	}
	request, _ := command.TestRequest()
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != entry.candidate.OrganizationID ||
		result.Candidate.ProviderID != entry.candidate.ProviderID || result.Candidate.ConfigurationDigest != entry.candidate.ConfigurationDigest ||
		result.Candidate.State != providermanagement.StateTested || result.Candidate.Version != request.ExpectedProviderVersion+1 ||
		result.Candidate.LatestTestID != request.TestID {
		flow.deleteEntry(entry)
		return providermanagement.Result{}, providermanagement.ErrConflict
	}
	flow.deleteEntry(entry)
	return result, nil
}

func (flow *Flow) deleteEntry(entry *pending) {
	for key, value := range flow.entries {
		if value == entry {
			delete(flow.entries, key)
		}
	}
}

func (flow *Flow) prune(at time.Time) {
	for key, entry := range flow.entries {
		if !entry.busy && !at.Before(entry.expiresAt) {
			delete(flow.entries, key)
		}
	}
}

func contains(sorted []string, value string) bool {
	index := sort.SearchStrings(sorted, value)
	return index < len(sorted) && sorted[index] == value
}
