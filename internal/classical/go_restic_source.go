package classical

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

func goResticSourceContext(f model.Finding) cryptodb.GoResticSource {
	if !cryptodb.IsGoResticSourceRule(f.RuleID) || f.Detector != "go-ast-v7" {
		return cryptodb.GoResticSource{}
	}
	if len(f.SemanticFacts) > 0 {
		if len(f.SemanticFacts) != 1 {
			return cryptodb.GoResticSource{}
		}
		p := cryptodb.GoResticSourceParameters(f.RuleID, f.SemanticFacts[0])
		if p.Valid && p.Algorithm == f.Algorithm && p.Role == f.Use {
			return p
		}
		return cryptodb.GoResticSource{}
	}
	if f.Evidence != "" || f.Parameters == nil || f.Parameters.Validate() != nil {
		return cryptodb.GoResticSource{}
	}
	p := cryptodb.GoResticSourceRole(f.RuleID, f.Use, f.Algorithm)
	if p.Valid && *f.Parameters == (model.CryptographicParameters{Digest: p.Digest, Operation: p.Operation, OperationConfidence: p.Confidence}) {
		return p
	}
	return cryptodb.GoResticSource{}
}
