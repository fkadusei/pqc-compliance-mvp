package execution

import (
	"errors"
	"time"
)

// ErrAcceptedHybridUnavailable deliberately exposes no stored or signed bytes.
var ErrAcceptedHybridUnavailable = errors.New("accepted hybrid evidence is unavailable or inconsistent")

// RevalidateAcceptedHybrid checks historical signed-byte integrity, not job
// creation provenance, administrator selection, current key eligibility or
// action authority. It returns no scope, report, approval or executable action.
// The caller must supply one consistent database snapshot and a server clock.
// This dormant checkpoint must not be used as a product authorization gate.
func RevalidateAcceptedHybrid(input HybridAcceptanceInput, submission HybridResultSubmission, readAt time.Time) error {
	if input.Context == nil || input.Context.Err() != nil ||
		ValidateCurrentCompatibility(input.Compatibility) != nil ||
		input.ExistingReceipt == nil || readAt.IsZero() || !isUTC(readAt) {
		return ErrAcceptedHybridUnavailable
	}
	receipt := *input.ExistingReceipt
	if receipt.AcceptedAt.IsZero() || !isUTC(receipt.AcceptedAt) ||
		readAt.Before(receipt.AcceptedAt) || input.JobState != JobState(receipt.Outcome) ||
		input.Lease.Active || (receipt.Outcome != OutcomeCompleted && receipt.Outcome != OutcomePartial) {
		return ErrAcceptedHybridUnavailable
	}
	// Re-prove BOTH signatures, authoritative policy evaluation and exact receipt
	// digests. A terminal job/closed lease alone cannot make a row acceptable.
	replay := input
	replay.ReceivedAt = readAt
	decision, err := AcceptHybridResultSubmission(replay, submission)
	if err != nil || decision.Status != AcceptanceDuplicate || decision.Receipt != receipt {
		return ErrAcceptedHybridUnavailable
	}
	// The ordinary receipt-retry branch intentionally omits new-acceptance
	// chronology/compatibility. Reconstruct a historical new-acceptance check
	// at the stored time, without changing any persisted state. This ALSO means
	// a removed compatibility version denies this checkpoint, while normal exact
	// receipt retries remain unchanged. It is not proof that an issuer authorized
	// the original row; a coordinated fabrication can still be internally valid.
	historical := input
	historical.ReceivedAt = receipt.AcceptedAt
	historical.JobState = JobRunning
	historical.Lease.Active = true
	historical.ExistingReceipt = nil
	decision, err = AcceptHybridResultSubmission(historical, submission)
	if err != nil || decision.Status != AcceptanceNew || decision.Receipt != receipt || input.Context.Err() != nil {
		return ErrAcceptedHybridUnavailable
	}
	return nil
}
