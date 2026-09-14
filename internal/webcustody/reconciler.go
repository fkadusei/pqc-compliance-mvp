// Package webcustody supervises production browser material-custody readiness
// and bounded reconciliation. It contains no tenant, reference, or material
// input surface; every dependency is already bound to deployment authority.
package webcustody

import (
	"context"
	"errors"
	"reflect"
	"time"

	authintent "github.com/example/pqcscan/internal/authintent/production"
	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
)

var ErrCycleUnavailable = errors.New("web custody: reconciliation cycle unavailable")

type ProfileValidator interface {
	Preflight(context.Context) error
	MaximumPreflightAge() time.Duration
	Ready() bool
}

type AuthenticationIntentReconciler interface {
	ReconcileExpired(context.Context, time.Time, int) (authintent.ReconciliationResult, error)
}

type SessionTokenReconciler interface {
	ReconcileExpired(context.Context, time.Time, int) (sessioncustody.ReconciliationResult, error)
}

type ReconcilerConfig struct {
	Profile               ProfileValidator
	AuthenticationIntents AuthenticationIntentReconciler
	SessionTokens         SessionTokenReconciler
	MaximumIntentBatch    int
	MaximumSessionBatch   int
	CycleTimeout          time.Duration
}

type CycleResult struct {
	intentInspected  int
	intentClosed     int
	sessionInspected int
	sessionClosed    int
}

type Reconciler struct {
	config     ReconcilerConfig
	profileAge time.Duration
}

func NewReconciler(config ReconcilerConfig) (*Reconciler, error) {
	if interfaceIsNil(config.Profile) || interfaceIsNil(config.AuthenticationIntents) || interfaceIsNil(config.SessionTokens) {
		return nil, errors.New("web custody: reconciler configuration invalid")
	}
	profileAge := config.Profile.MaximumPreflightAge()
	if profileAge < 5*time.Second || profileAge > 5*time.Minute ||
		config.MaximumIntentBatch < 1 || config.MaximumIntentBatch > authintent.MaximumReconciliationBatch ||
		config.MaximumSessionBatch < 1 || config.MaximumSessionBatch > sessioncustody.MaximumReconciliationBatch ||
		config.CycleTimeout < time.Second || config.CycleTimeout > 30*time.Second {
		return nil, errors.New("web custody: reconciler configuration invalid")
	}
	return &Reconciler{config: config, profileAge: profileAge}, nil
}

func (reconciler *Reconciler) MaximumProfileAge() time.Duration {
	if reconciler == nil || interfaceIsNil(reconciler.config.Profile) {
		return 0
	}
	return reconciler.profileAge
}

func (reconciler *Reconciler) ProfileReady() bool {
	return reconciler != nil && !interfaceIsNil(reconciler.config.Profile) &&
		reconciler.config.Profile.MaximumPreflightAge() == reconciler.profileAge && reconciler.config.Profile.Ready()
}

// RunOnce validates Vault first, then attempts both independent ledgers. A
// failure in one ledger does not starve cleanup in the other, but the complete
// cycle succeeds only when both results are valid and fully reconciled.
func (reconciler *Reconciler) RunOnce(ctx context.Context, at time.Time) (CycleResult, error) {
	if reconciler == nil || ctx == nil || ctx.Err() != nil || !canonicalTime(at) ||
		reconciler.config.Profile.MaximumPreflightAge() != reconciler.profileAge {
		return CycleResult{}, ErrCycleUnavailable
	}
	cycleContext, cancel := context.WithTimeout(ctx, reconciler.config.CycleTimeout)
	defer cancel()
	if err := reconciler.config.Profile.Preflight(cycleContext); err != nil {
		return CycleResult{}, ErrCycleUnavailable
	}
	intentResult, intentErr := reconciler.config.AuthenticationIntents.ReconcileExpired(
		cycleContext, at, reconciler.config.MaximumIntentBatch)
	sessionResult, sessionErr := reconciler.config.SessionTokens.ReconcileExpired(
		cycleContext, at, reconciler.config.MaximumSessionBatch)
	result := CycleResult{intentInspected: intentResult.Inspected, intentClosed: intentResult.Closed,
		sessionInspected: sessionResult.Inspected, sessionClosed: sessionResult.Closed}
	if intentErr != nil || sessionErr != nil || !reconciler.ProfileReady() ||
		!validIntentResult(intentResult, reconciler.config.MaximumIntentBatch) ||
		!validSessionResult(sessionResult, reconciler.config.MaximumSessionBatch) {
		return CycleResult{}, ErrCycleUnavailable
	}
	return result, nil
}

func validIntentResult(result authintent.ReconciliationResult, maximum int) bool {
	return result.Inspected >= 0 && result.Inspected < maximum && result.Closed >= 0 &&
		result.Pending >= 0 && result.Closed+result.Pending == result.Inspected && result.Pending == 0
}

func validSessionResult(result sessioncustody.ReconciliationResult, maximum int) bool {
	return result.Inspected >= 0 && result.Inspected < maximum && result.Closed >= 0 &&
		result.Pending >= 0 && result.Closed+result.Pending == result.Inspected && result.Pending == 0
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}

func interfaceIsNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
