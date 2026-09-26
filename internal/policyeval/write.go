package policyeval

import (
	"os"
	"path/filepath"
)

// WriteResult publishes a complete private sidecar without replacing any file.
// Hard-link publication is atomic and fails if a destination already exists.
func WriteResult(directory string, result Result) error {
	body, err := MarshalResult(result)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(directory, ".policy-result-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { f.Close(); os.Remove(name) }()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(append(body, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(name, filepath.Join(directory, "policy-evaluation.json"))
}
