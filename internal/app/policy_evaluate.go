package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
)

// Digest inspection is not approval or activation; pin after reviewing content.
func runPolicyDigest(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("policy-digest", flag.ContinueOnError)
	fs.SetOutput(errOut)
	path := fs.String("profile", "", "local profile to inspect")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *path == "" {
		return errors.New("usage: pqcscan policy-digest --profile FILE")
	}
	body, err := readPolicyInput(*path, policyprofile.MaxProfileBytes)
	if err != nil {
		return err
	}
	p, err := policyeval.ParseProfile(body)
	if err != nil {
		return err
	}
	d, err := policyprofile.Digest(p)
	if err != nil {
		return policyeval.ErrInvalid
	}
	_, err = fmt.Fprintln(out, d)
	return err
}

// runPolicyEvaluate is a local, read-only preview, not governed activation.
// Output goes to the caller's writer; no report/database is overwritten.
func runPolicyEvaluate(ctx context.Context, args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("policy-evaluate", flag.ContinueOnError)
	flags.SetOutput(errOut)
	profilePath := flags.String("profile", "", "local policy profile JSON")
	reportPath := flags.String("report", "", "local corrected report JSON")
	atText := flags.String("at", "", "explicit RFC3339 evaluation time; defaults to current UTC")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *profilePath == "" || *reportPath == "" {
		return errors.New("usage: pqcscan policy-evaluate --profile FILE --report FILE [--at RFC3339]")
	}
	at := time.Now().UTC()
	if *atText != "" {
		v, err := time.Parse(time.RFC3339, *atText)
		if err != nil {
			return policyeval.ErrInvalid
		}
		at = v.UTC()
	}
	pbytes, err := readPolicyInput(*profilePath, policyprofile.MaxProfileBytes)
	if err != nil {
		return err
	}
	p, err := policyeval.ParseProfile(pbytes)
	if err != nil {
		return err
	}
	rbytes, err := readPolicyInput(*reportPath, policyeval.MaxReportBytes)
	if err != nil {
		return err
	}
	r, err := policyeval.ParseReport(rbytes)
	if err != nil {
		return err
	}
	digest, err := policyprofile.Digest(p)
	if err != nil {
		return policyeval.ErrInvalid
	}
	result, err := policyeval.Evaluate(ctx, policyeval.Request{Profile: p, ExpectedProfileDigest: digest, Report: r, At: at})
	if err != nil {
		return err
	}
	body, err := policyeval.MarshalResult(result)
	if err != nil {
		return policyeval.ErrInvalid
	}
	n, err := out.Write(append(body, '\n'))
	if err == nil && n != len(body)+1 {
		return io.ErrShortWrite
	}
	return err
}

func readPolicyInput(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, policyeval.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, policyeval.ErrInvalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, policyeval.ErrInvalid
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(body) > int(limit) {
		return nil, policyeval.ErrInvalid
	}
	after, err := f.Stat()
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, policyeval.ErrInvalid
	}
	return body, nil
}
