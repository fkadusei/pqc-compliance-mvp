package execution

import (
	"encoding/json"
	"errors"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/report"
)

var errReport17Binding = errors.New("report 1.7 binding candidate is invalid")

// candidateReport17EvidenceDigest pins the proposed policy evidence input to
// the entire validated report, including its source_context. It is a dormant
// contract probe, not a policy evaluator, signer, result issuer, or hosted
// acceptance path. Current callers still reject report 1.7.
func candidateReport17EvidenceDigest(r model.Report) (string, error) {
	if r.SchemaVersion != "1.7.0" {
		return "", errReport17Binding
	}
	if validateNoUngovernedSuppressions(r) != nil {
		return "", errReport17Binding
	}
	body, err := json.Marshal(r)
	if err != nil || len(body) > policyeval.MaxReportBytes || report.ValidateJSON(body) != nil {
		return "", errReport17Binding
	}
	digest, err := contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
	if err != nil {
		return "", errReport17Binding
	}
	return digest, nil
}
