package classical

import "github.com/example/pqcscan/internal/model"

// Preserve an already-normalized factory selector after worker evidence pruning.
// This cannot establish an operation, key/tag parameter, strength or approval.
func csharpPrunedHMACFactoryDigest(f model.Finding) string {
	if f.Detector != "csharp-tree-sitter-v9" && f.Detector != "csharp-lexical-v9" && f.Detector != "csharp-tree-sitter-v8" && f.Detector != "csharp-lexical-v8" && f.Detector != "csharp-tree-sitter-v7" && f.Detector != "csharp-lexical-v7" || f.RuleID != "hmac" || f.Use != "factory-observation" || len(f.SemanticFacts) != 0 || f.Evidence != "" || f.Parameters == nil {
		return ""
	}
	p := f.Parameters
	if *p != (model.CryptographicParameters{Digest: p.Digest, Operation: model.OperationUnknown, OperationConfidence: "LOW"}) {
		return ""
	}
	switch p.Digest {
	case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512":
		return p.Digest
	}
	return ""
}
