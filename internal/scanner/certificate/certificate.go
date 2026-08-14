// Package certificate inventories public X.509 certificates without reading or
// retaining private-key material.
package certificate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/x509facts"
)

const maxCertificateBytes int64 = 2 * 1024 * 1024
const maxPEMLineBytes = 16 * 1024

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
	out.Coverage.CertificatesDiscovered++
	select {
	case <-ctx.Done():
		out.Coverage.CertificatesFailed++
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: ctx.Err().Error()})
		return
	default:
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !withinRoot(root, resolved) {
		out.Coverage.CertificatesFailed++
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "certificate path escapes authorized target root"})
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || info.Size() > maxCertificateBytes {
		out.Coverage.CertificatesFailed++
		if err == nil {
			err = fmt.Errorf("file exceeds %d-byte certificate limit", maxCertificateBytes)
		}
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
		return
	}
	if strings.EqualFold(filepath.Ext(resolved), ".der") {
		out.Coverage.CertificatesFailed++
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "ambiguous DER input is not read automatically; provide a PEM file containing a CERTIFICATE block"})
		return
	}
	certs, err := readPublicPEMCertificates(resolved, info)
	if err != nil {
		out.Coverage.CertificatesFailed++
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
		return
	}
	if len(certs) == 0 {
		out.Coverage.CertificatesIgnored++
		return
	}
	out.Coverage.CertificatesAnalyzed++
	for index, cert := range certs {
		finding, component := certificateInventory(root, path, index, cert)
		out.Findings = append(out.Findings, finding)
		out.Components = append(out.Components, component)
	}
}

// readPublicPEMCertificates buffers only public CERTIFICATE blocks. Lines in
// private-key and unrelated PEM blocks pass through the bounded scanner and
// are discarded without being accumulated, decoded, parsed, or reported.
func readPublicPEMCertificates(path string, expected os.FileInfo) ([]*x509.Certificate, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(expected, opened) {
		return nil, errors.New("certificate changed between validation and open")
	}
	return parsePublicPEM(file)
}

func parsePublicPEM(reader io.Reader) ([]*x509.Certificate, error) {
	limited := &io.LimitedReader{R: reader, N: maxCertificateBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), maxPEMLineBytes)
	var certs []*x509.Certificate
	var block bytes.Buffer
	inCertificate := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if !inCertificate {
			if trimmed == "-----BEGIN CERTIFICATE-----" {
				inCertificate = true
				block.Reset()
				block.WriteString(trimmed + "\n")
			}
			continue
		}
		if int64(block.Len()+len(line)+1) > maxCertificateBytes {
			return nil, errors.New("certificate PEM block exceeds scan limit")
		}
		block.WriteString(line + "\n")
		if trimmed != "-----END CERTIFICATE-----" {
			continue
		}
		decoded, rest := pem.Decode(block.Bytes())
		if decoded == nil || decoded.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("invalid public certificate PEM block")
		}
		cert, parseErr := x509.ParseCertificate(decoded.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse public certificate: %w", parseErr)
		}
		certs = append(certs, cert)
		inCertificate = false
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read PEM safely: %w", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("certificate file exceeds %d-byte scan limit", maxCertificateBytes)
	}
	if inCertificate {
		return nil, errors.New("unterminated public certificate PEM block")
	}
	return certs, nil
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
		SemanticFacts: append([]string{details, "signature=" + cert.SignatureAlgorithm.String()}, x509facts.Policy(cert)...),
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
