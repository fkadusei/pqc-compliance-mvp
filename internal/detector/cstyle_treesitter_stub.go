//go:build !cgo

package detector

func newNativeCStyleAnalyzer(extension string, source []byte) (Analyzer, bool) {
	return nil, false
}
