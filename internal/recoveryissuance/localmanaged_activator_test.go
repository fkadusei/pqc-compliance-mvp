package recoveryissuance

import (
	"context"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
	"testing"
	"time"
)

type fakeAuthority struct {
	request BeginRequest
}

func (f fakeAuthority) ResolveRecoveryAuthority(context.Context, string) (BeginRequest, error) {
	return f.request, nil
}

type fakeManagedProvider struct {
	begun     localmanaged.RecoveryProvisionRequest
	status    localmanaged.RecoveryActivationStatus
	cancelled bool
}

func (f *fakeManagedProvider) BeginRecovery(_ context.Context, r localmanaged.RecoveryProvisionRequest) (localmanaged.LifecycleResult, error) {
	f.begun = r
	return localmanaged.LifecycleResult{}, nil
}
func (f *fakeManagedProvider) RecoveryStatus(context.Context, localmanaged.RecoveryStatusRequest) (localmanaged.RecoveryActivationStatus, error) {
	return f.status, nil
}
func (f *fakeManagedProvider) CancelRecovery(context.Context, localmanaged.RecoveryCancellationRequest) error {
	f.cancelled = true
	return nil
}
func TestManagedLocalActivatorBindsAuthorityStatusAndCancellation(t *testing.T) {
	p := &fakeManagedProvider{status: localmanaged.RecoveryExact}
	source := fakeAuthority{request: BeginRequest{SchemaVersion: SchemaVersion, RequestID: "req", OrganizationID: "org",
		ActorAccountID: "actor", ActorSubject: "subject", ExpectedActorCredentialVersion: 1,
		ExpectedActorLifecycleVersion: 1, ExpectedActorRevocationVersion: 1, TargetAccountID: "acct",
		ExpectedTargetLifecycleVersion: 1, RequestedAt: time.Now().UTC()}}
	a := ManagedLocalActivator{Provider: p, Source: source}
	_, d, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	exp := time.Now().UTC().Add(20 * time.Minute)
	if err := a.Activate(context.Background(), "req", d, exp); err != nil || p.begun.RequestID != "req" || p.begun.RecoveryDigest != d {
		t.Fatal("activation authority not bound")
	}
	s, err := a.Status(context.Background(), "req", d.Value)
	if err != nil || s != ActivationExact {
		t.Fatal("status mapping failed")
	}
	if err = a.Cancel(context.Background(), "req", d.Value); err != nil || !p.cancelled {
		t.Fatal("cancel failed")
	}
}
