package recoveryissuance

import (
	"context"
	"github.com/example/pqcscan/internal/webaccess"
	"time"
)

type Ledger interface {
	Create(context.Context, Record, time.Time, time.Time) error
	Transition(context.Context, Record, Record, time.Time) error
}
type Handoff interface {
	Publish(context.Context, string, webaccess.OpaqueValue) error
	Delete(context.Context, string) error
	Exists(context.Context, string) (bool, error)
}
type Activator interface {
	Activate(context.Context, string, webaccess.CorrelationDigest, time.Time) error
	Status(context.Context, string, string) (ActivationStatus, error)
	Cancel(context.Context, string, string) error
}
type ActivationStatus string

const (
	ActivationNotActive ActivationStatus = "NOT_ACTIVE"
	ActivationExact     ActivationStatus = "EXACT"
	ActivationConflict  ActivationStatus = "CONFLICT"
)

type OpenRecord struct {
	Record  Record
	Expired bool
}
type Coordinator struct {
	ledger    Ledger
	handoff   Handoff
	activator Activator
}

func NewCoordinator(ledger Ledger, handoff Handoff, activator Activator) (*Coordinator, error) {
	if ledger == nil || handoff == nil || activator == nil {
		return nil, context.Canceled
	}
	return &Coordinator{ledger, handoff, activator}, nil
}

func (c *Coordinator) Start(ctx context.Context, record Record, expires, now time.Time) error {
	if record.State != Authorized || record.Version != 1 {
		return context.Canceled
	}
	value, digest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	if err != nil {
		return err
	}
	record.CapabilityDigest = digest.Value
	if err = c.ledger.Create(ctx, record, expires, now); err != nil {
		return err
	}
	if err = c.handoff.Publish(ctx, record.RequestID, value); err != nil {
		return c.cleanup(ctx, record, OutcomeFailed, now)
	}
	next := advance(record, FilePublished)
	if err = c.ledger.Transition(ctx, record, next, now); err != nil {
		_ = c.handoff.Delete(ctx, record.RequestID)
		return err
	}
	record = next
	if err = c.activator.Activate(ctx, record.RequestID, digest, expires); err != nil {
		return c.cleanup(ctx, record, OutcomeFailed, now)
	}
	return c.ledger.Transition(ctx, record, advance(record, RecoveryActivated), now)
}

func (c *Coordinator) Reconcile(ctx context.Context, open OpenRecord, now time.Time) error {
	r := open.Record
	switch r.State {
	case Authorized:
		outcome := OutcomeFailed
		if open.Expired {
			outcome = OutcomeExpired
		}
		return c.cleanup(ctx, r, outcome, now)
	case FilePublished:
		status, err := c.activator.Status(ctx, r.RequestID, r.CapabilityDigest)
		if err != nil {
			return err
		}
		if status == ActivationConflict {
			return context.Canceled
		}
		if status == ActivationExact {
			next := advance(r, RecoveryActivated)
			if err = c.ledger.Transition(ctx, r, next, now); err != nil {
				return err
			}
			r = next
			if !open.Expired {
				return nil
			}
			if err = c.activator.Cancel(ctx, r.RequestID, r.CapabilityDigest); err != nil {
				return err
			}
			return c.cleanup(ctx, r, OutcomeExpired, now)
		}
		out := OutcomeFailed
		if open.Expired {
			out = OutcomeExpired
		}
		return c.cleanup(ctx, r, out, now)
	case RecoveryActivated:
		if open.Expired {
			if err := c.activator.Cancel(ctx, r.RequestID, r.CapabilityDigest); err != nil {
				return err
			}
			return c.cleanup(ctx, r, OutcomeExpired, now)
		}
		return nil
	case Retrieved:
		if exists, err := c.handoff.Exists(ctx, r.RequestID); err != nil {
			return err
		} else if exists {
			if err = c.handoff.Delete(ctx, r.RequestID); err != nil {
				return err
			}
		}
		d := advance(r, Deleted)
		if err := c.ledger.Transition(ctx, r, d, now); err != nil {
			return err
		}
		return c.ledger.Transition(ctx, d, closeRecord(d, OutcomeSuccess), now)
	case CleanupRequired:
		return c.finishCleanup(ctx, r, r.Outcome, now)
	}
	return nil
}

// MarkRetrieved records successful provider consumption before deleting the
// private handoff file and closing the issuance. Exact replay is delegated to
// the ledger transition contract; no bearer is accepted by this method.
func (c *Coordinator) MarkRetrieved(ctx context.Context, current Record, now time.Time) error {
	if current.State != RecoveryActivated || now.IsZero() || now.Location() != time.UTC {
		return context.Canceled
	}
	retrieved := advance(current, Retrieved)
	if err := c.ledger.Transition(ctx, current, retrieved, now); err != nil {
		return err
	}
	return c.Reconcile(ctx, OpenRecord{Record: retrieved}, now)
}

func (c *Coordinator) cleanup(ctx context.Context, r Record, out Outcome, now time.Time) error {
	n := advance(r, CleanupRequired)
	n.Outcome = out
	if err := c.ledger.Transition(ctx, r, n, now); err != nil {
		return err
	}
	return c.finishCleanup(ctx, n, out, now)
}
func (c *Coordinator) finishCleanup(ctx context.Context, r Record, out Outcome, now time.Time) error {
	if exists, err := c.handoff.Exists(ctx, r.RequestID); err != nil {
		return err
	} else if exists {
		if err = c.handoff.Delete(ctx, r.RequestID); err != nil {
			return err
		}
	}
	d := advance(r, Deleted)
	if err := c.ledger.Transition(ctx, r, d, now); err != nil {
		return err
	}
	return c.ledger.Transition(ctx, d, closeRecord(d, out), now)
}
func advance(r Record, s State) Record       { r.State = s; r.Version++; return r }
func closeRecord(r Record, o Outcome) Record { r = advance(r, Closed); r.Outcome = o; return r }
