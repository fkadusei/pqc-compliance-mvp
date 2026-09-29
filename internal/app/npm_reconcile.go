package app

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/example/pqcscan/internal/scanner/manifest"
)

func runNPMReconcile(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("npm-reconcile", flag.ContinueOnError)
	flags.SetOutput(errOut)
	manifestPath := flags.String("manifest", "", "local package.json")
	lockPath := flags.String("lock", "", "paired package-lock.json")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *manifestPath == "" || *lockPath == "" {
		return errors.New("usage: pqcscan npm-reconcile --manifest FILE --lock FILE")
	}
	if filepath.Base(*manifestPath) != "package.json" || filepath.Base(*lockPath) != "package-lock.json" {
		return manifest.ErrNPMReconciliation
	}
	manifestDir, err := filepath.EvalSymlinks(filepath.Dir(*manifestPath))
	if err != nil {
		return manifest.ErrNPMReconciliation
	}
	lockDir, err := filepath.EvalSymlinks(filepath.Dir(*lockPath))
	if err != nil || manifestDir != lockDir {
		return manifest.ErrNPMReconciliation
	}
	manifestBody, err := readPolicyInput(*manifestPath, manifest.MaxNPMInputBytes)
	if err != nil {
		return manifest.ErrNPMReconciliation
	}
	lockBody, err := readPolicyInput(*lockPath, manifest.MaxNPMInputBytes)
	if err != nil {
		return manifest.ErrNPMReconciliation
	}
	result, err := manifest.ReconcileNPM(ctx, manifestBody, lockBody)
	if err != nil {
		return err
	}
	encoded, err := manifest.MarshalNPMReconciliation(result)
	if err != nil {
		return err
	}
	n, err := out.Write(append(encoded, '\n'))
	if err == nil && n != len(encoded)+1 {
		return io.ErrShortWrite
	}
	return err
}
