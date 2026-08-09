package certificate

import (
	"context"
	"github.com/example/pqcscan/internal/scanner"
)

// Scanner reserves the certificate plugin boundary. PEM/DER parsing will only
// inspect public certificates; files containing PRIVATE KEY are never ingested.
type Scanner struct{}

func (Scanner) Name() string                                        { return "certificate" }
func (Scanner) Supports(scanner.Target) bool                        { return false }
func (Scanner) Scan(context.Context, scanner.Target) scanner.Result { return scanner.Result{} }
