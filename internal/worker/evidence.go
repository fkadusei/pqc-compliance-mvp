package worker

import (
	"unicode/utf8"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
)

func applyEvidencePolicy(reportValue *model.Report, policy execution.EvidencePolicy) {
	for index := range reportValue.Findings {
		finding := &reportValue.Findings[index]
		switch policy.Mode {
		case execution.EvidenceMetadataOnly:
			finding.Evidence = ""
			finding.SemanticFacts = nil
		case execution.EvidenceBounded:
			finding.Evidence = truncateUTF8(finding.Evidence, policy.MaxSnippetBytes)
			for factIndex := range finding.SemanticFacts {
				finding.SemanticFacts[factIndex] = truncateUTF8(finding.SemanticFacts[factIndex], policy.MaxSnippetBytes)
			}
		}
	}
}

func truncateUTF8(value string, limit int) string {
	if limit < 0 || len(value) <= limit {
		return value
	}
	data := []byte(value)[:limit]
	for len(data) > 0 && !utf8.Valid(data) {
		data = data[:len(data)-1]
	}
	return string(data)
}
