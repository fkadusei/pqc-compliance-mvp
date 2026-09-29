package app

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/quantumevidence"
)

// runQuantumEvidence is a read-only local review of an already saved report.
// It neither authenticates the report nor changes any readiness assessment.
func runQuantumEvidence(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("quantum-evidence", flag.ContinueOnError)
	flags.SetOutput(errOut)
	path := flags.String("report", "", "local corrected report JSON")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("usage: pqcscan quantum-evidence --report FILE")
	}
	body, err := readPolicyInput(*path, policyeval.MaxReportBytes)
	if err != nil {
		return quantumevidence.ErrInvalid
	}
	result, err := quantumevidence.AnalyzeReport(ctx, body)
	if err != nil {
		return err
	}
	encoded, err := quantumevidence.Marshal(result)
	if err != nil {
		return err
	}
	n, err := out.Write(append(encoded, '\n'))
	if err == nil && n != len(encoded)+1 {
		return io.ErrShortWrite
	}
	return err
}
