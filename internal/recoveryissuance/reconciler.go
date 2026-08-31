package recoveryissuance

import (
	"context"
	"errors"
	"time"
)

type OpenSource interface {
	ListOpenRecoveryIssuances(context.Context, string, time.Time, int) ([]OpenRecord, error)
}
type Reconciler struct {
	Coordinator    *Coordinator
	Source         OpenSource
	OrganizationID string
	Limit          int
}

func (r Reconciler) RunOnce(ctx context.Context, now time.Time) error {
	if r.Coordinator == nil || r.Source == nil || r.OrganizationID == "" || r.Limit < 1 || r.Limit > 1000 || now.Location() != time.UTC {
		return errors.New("recovery reconciler: invalid configuration")
	}
	records, err := r.Source.ListOpenRecoveryIssuances(ctx, r.OrganizationID, now, r.Limit)
	if err != nil {
		return err
	}
	for _, record := range records {
		if err := r.Coordinator.Reconcile(ctx, record, now); err != nil {
			return err
		}
	}
	return nil
}
