//go:build !cgo

package detector

func newNativePythonAnalyzer(source []byte) (Analyzer, bool) { return nil, false }
