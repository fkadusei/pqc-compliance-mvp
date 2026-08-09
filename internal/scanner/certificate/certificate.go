// Package certificate inventories public X.509 certificates without reading or
// retaining private-key material.
package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

const maxCertificateBytes int64 = 2 * 1024 * 1024

var certificateExtensions = map[string]bool{
	".cer": true, ".crt": true, ".der": true, ".pem": true,
}

type Scanner struct{}

func (Scanner) Name() string { return "certificate" }
func (Scanner) Supports(t scanner.Target) bool {
	i, err := os.Stat(t.Path)
	return err == nil && (i.IsDir() || certificateExtensions[strings.ToLower(filepath.Ext(t.Path))])
}

func (s Scanner) Scan(ctx context.Context, target scanner.Target) scanner.Result {
	var out scanner.Result
	root, err := filepath.Abs(target.Path)
	if err != nil {
		return scanFailure(s.Name(), target.Path, err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return scanFailure(s.Name(), target.Path, err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return scanFailure(s.Name(), target.Path, err)
	}
	if !info.IsDir() {
		s.scanPath(ctx, root, filepath.Dir(root), &out)
		return out
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: walkErr.Error()})
			return nil
		}
		if entry.IsDir() {
			if path != root && (entry.Name() == ".git" || entry.Name() == "node_modules" || entry.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if certificateExtensions[strings.ToLower(filepath.Ext(path))] {
			s.scanPath(ctx, path, root, &out)
		}
		return nil
	})
	if err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: root, Message: err.Error()})
	}
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].Location.File < out.Findings[j].Location.File })
	sort.Slice(out.Components, func(i, j int) bool { return out.Components[i].Path < out.Components[j].Path })
	return out
}

func (s Scanner) scanPath(ctx context.Context, path, root string, out *scanner.Result) {
	select {
	case <-ctx.Done():
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: ctx.Err().Error()})
		return
	default:
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !withinRoot(root, resolved) {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "certificate path escapes authorized target root"})
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || info.Size() > maxCertificateBytes {
		if err == nil {
			err = fmt.Errorf("file exceeds %d-byte certificate limit", maxCertificateBytes)
		}
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
		return
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
		return
	}
	certs := publicCertificates(data)
	for index, cert := range certs {
		finding, component := certificateInventory(root, path, index, cert)
		out.Findings = append(out.Findings, finding)
		out.Components = append(out.Components, component)
	}
}

// publicCertificates deliberately decodes only CERTIFICATE PEM blocks. Other
// block types, including every PRIVATE KEY form, are ignored without parsing.
func publicCertificates(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := data
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 && !strings.Contains(strings.ToUpper(string(data)), "PRIVATE KEY") {
		if cert, err := x509.ParseCertificate(data); err == nil {
			certs = append(certs, cert)
		}
	}
	return certs
}

func certificateInventory(root, path string, index int, cert *x509.Certificate) (model.Finding, model.Component) {
	rel, _ := filepath.Rel(root, path)
	rel = filepath.ToSlash(rel)
	algorithm, details := publicKeyDescription(cert)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%x", rel, index, cert.Raw)))
	finding := model.Finding{
		ID: fmt.Sprintf("%x", sum[:8]), RuleID: "x509-public-key", RuleVersion: "1.0.0",
		Scanner: "certificate", Category: "certificate", Algorithm: algorithm,
		Use: "identity/signature", QuantumRisk: true, Status: model.Red, Confidence: "HIGH",
		Detector: "x509-parser-v1", EvidenceKind: "public-metadata", Location: model.Location{File: rel},
		SemanticFacts: []string{details, "signature=" + cert.SignatureAlgorithm.String()},
		Evidence:      fmt.Sprintf("Public certificate: subject=%q; issuer=%q; valid=%s..%s", cert.Subject.String(), cert.Issuer.String(), cert.NotBefore.UTC().Format("2006-01-02"), cert.NotAfter.UTC().Format("2006-01-02")),
		Remediation:   "Inventory certificate dependencies and plan migration to an approved PQC or hybrid certificate strategy.",
	}
	component := model.Component{Name: filepath.Base(path), Type: "x509-certificate", Path: rel, Algorithms: []string{algorithm, cert.SignatureAlgorithm.String()}}
	return finding, component
}

func publicKeyDescription(cert *x509.Certificate) (string, string) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", fmt.Sprintf("public-key=RSA-%d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECC", fmt.Sprintf("public-key=ECDSA-%s", key.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519", "public-key=Ed25519"
	default:
		return cert.PublicKeyAlgorithm.String(), "public-key=" + cert.PublicKeyAlgorithm.String()
	}
}

func withinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func scanFailure(name, target string, err error) scanner.Result {
	return scanner.Result{Errors: []model.ScanError{{Scanner: name, Target: target, Message: err.Error()}}}
}
