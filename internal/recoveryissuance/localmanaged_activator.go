package recoveryissuance

import (
	"context"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
	"time"
)

type ManagedLocalProvider interface {
	BeginRecovery(context.Context, localmanaged.RecoveryProvisionRequest) (localmanaged.LifecycleResult, error)
	RecoveryStatus(context.Context, localmanaged.RecoveryStatusRequest) (localmanaged.RecoveryActivationStatus, error)
	CancelRecovery(context.Context, localmanaged.RecoveryCancellationRequest) error
}
type RecoveryAuthoritySource interface {
	ResolveRecoveryAuthority(context.Context, string) (localmanaged.RecoveryProvisionRequest, error)
}
type ManagedLocalActivator struct {
	Provider ManagedLocalProvider
	Source   RecoveryAuthoritySource
}

func (a ManagedLocalActivator) Activate(ctx context.Context, requestID string, digest webaccess.CorrelationDigest, expires time.Time) error {
	r, err := a.Source.ResolveRecoveryAuthority(ctx, requestID)
	if err != nil {
		return err
	}
	r.RequestID = requestID
	r.RecoveryDigest = digest
	r.RecoveryExpiresAt = expires
	_, err = a.Provider.BeginRecovery(ctx, r)
	return err
}
func (a ManagedLocalActivator) Status(ctx context.Context, requestID, digest string) (ActivationStatus, error) {
	r, err := a.Source.ResolveRecoveryAuthority(ctx, requestID)
	if err != nil {
		return ActivationConflict, err
	}
	s, err := a.Provider.RecoveryStatus(ctx, localmanaged.RecoveryStatusRequest{OrganizationID: r.OrganizationID, RequestID: requestID, AccountID: r.TargetAccountID, CapabilityDigest: digest})
	if err != nil {
		return ActivationConflict, err
	}
	switch s {
	case localmanaged.RecoveryExact:
		return ActivationExact, nil
	case localmanaged.RecoveryNotActive:
		return ActivationNotActive, nil
	default:
		return ActivationConflict, nil
	}
}
func (a ManagedLocalActivator) Cancel(ctx context.Context, requestID, digest string) error {
	r, err := a.Source.ResolveRecoveryAuthority(ctx, requestID)
	if err != nil {
		return err
	}
	return a.Provider.CancelRecovery(ctx, localmanaged.RecoveryCancellationRequest{RecoveryStatusRequest: localmanaged.RecoveryStatusRequest{OrganizationID: r.OrganizationID, RequestID: requestID, AccountID: r.TargetAccountID, CapabilityDigest: digest}, RequestedAt: time.Now().UTC()})
}
