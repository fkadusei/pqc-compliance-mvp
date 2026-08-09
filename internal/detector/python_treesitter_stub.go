//go:build !cgo || !darwin

package detector

func sanitizePython(source []byte) ([]byte, bool) { return nil, false }
func extractPythonCallFacts(source, sanitized []byte, aliases map[string]string) map[int][]string {
	return nil
}
