package execution

import (
	"errors"

	"github.com/example/pqcscan/internal/model"
)

var errUngovernedSuppression = errors.New("scan result contains ungoverned suppression claims")

// validateNoUngovernedSuppressions closes the hosted boundary until an
// authenticated, immutable suppression snapshot is bound to the job/lease
// and independently rechecked at acceptance. A runner signature or a path
// ending in _test.go does not create exception authority.
func validateNoUngovernedSuppressions(r model.Report) error {
	if len(r.Suppressions) != 0 {
		return errUngovernedSuppression
	}
	for _, finding := range r.Findings {
		if finding.Suppressed || finding.SuppressionID != "" {
			return errUngovernedSuppression
		}
	}
	return nil
}
