package tls

import (
	"context"
	"github.com/example/pqcscan/internal/scanner"
)

// Scanner is scaffolding for an explicitly requested network endpoint scanner.
// Repository scans never initiate network connections.
type Scanner struct{}

func (Scanner) Name() string                                        { return "tls" }
func (Scanner) Supports(scanner.Target) bool                        { return false }
func (Scanner) Scan(context.Context, scanner.Target) scanner.Result { return scanner.Result{} }
