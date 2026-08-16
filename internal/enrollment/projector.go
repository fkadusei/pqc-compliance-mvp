// Package enrollment projects operator-governed workload identities and public
// certificates into the exact control-plane enrollment registry. It never reads
// private-key files or derives authority from ungoverned certificate content.
package enrollment

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/controlplane"
)

const (
	PlanSchemaVersion = "1.0.0"
	maxPlanBytes      = int64(1 << 20)
	maxCertificatePEM = int64(4 << 20)
	maxEntries        = 10000
	maxOverlap        = 2
)

type Plan struct {
	SchemaVersion string      `json:"schema_version"`
	TrustDomain   string      `json:"trust_domain"`
	Entries       []PlanEntry `json:"entries"`
}

type PlanEntry struct {
	SPIFFEID         string   `json:"spiffe_id"`
	CertificateFiles []string `json:"certificate_files"`
}

type registry struct {
	SchemaVersion string                          `json:"schema_version"`
	TrustDomain   string                          `json:"trust_domain"`
	Identities    []controlplane.WorkloadIdentity `json:"identities"`
}

func LoadPlan(ctx context.Context, path string) (Plan, error) {
	var plan Plan
	body, err := readStableFile(ctx, path, maxPlanBytes, false)
	if err != nil {
		return plan, errors.New("enrollment projector: plan unavailable or invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		plan.SchemaVersion != PlanSchemaVersion || len(plan.Entries) > maxEntries {
		return Plan{}, errors.New("enrollment projector: plan unavailable or invalid")
	}
	return plan, nil
}

func Render(ctx context.Context, plan Plan, now time.Time) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || plan.SchemaVersion != PlanSchemaVersion || len(plan.Entries) > maxEntries || now.IsZero() {
		return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
	}
	identities := make([]controlplane.WorkloadIdentity, 0, len(plan.Entries))
	seenPaths := make(map[string]struct{})
	seenPairs := make(map[string]struct{})
	seenSPIFFEIDs := make(map[string]struct{})
	for _, entry := range plan.Entries {
		if strings.TrimSpace(entry.SPIFFEID) != entry.SPIFFEID || len(entry.CertificateFiles) < 1 || len(entry.CertificateFiles) > maxOverlap {
			return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
		}
		if _, duplicate := seenSPIFFEIDs[entry.SPIFFEID]; duplicate {
			return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
		}
		seenSPIFFEIDs[entry.SPIFFEID] = struct{}{}
		for _, certificateFile := range entry.CertificateFiles {
			absolute, err := filepath.Abs(strings.TrimSpace(certificateFile))
			if err != nil || strings.TrimSpace(certificateFile) == "" {
				return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
			}
			if _, duplicate := seenPaths[absolute]; duplicate {
				return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
			}
			seenPaths[absolute] = struct{}{}
			certificate, err := loadPublicLeaf(ctx, absolute)
			if err != nil || !validClientIdentity(certificate, entry.SPIFFEID, now.UTC()) {
				return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
			}
			fingerprint := sha512.Sum384(certificate.Raw)
			identity := controlplane.WorkloadIdentity{SPIFFEID: entry.SPIFFEID, CertificateSHA384Hex: hex.EncodeToString(fingerprint[:])}
			pair := identity.SPIFFEID + "\x00" + identity.CertificateSHA384Hex
			if _, duplicate := seenPairs[pair]; duplicate {
				return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
			}
			seenPairs[pair] = struct{}{}
			identities = append(identities, identity)
		}
	}
	sort.Slice(identities, func(i, j int) bool {
		if identities[i].SPIFFEID == identities[j].SPIFFEID {
			return identities[i].CertificateSHA384Hex < identities[j].CertificateSHA384Hex
		}
		return identities[i].SPIFFEID < identities[j].SPIFFEID
	})
	if _, err := controlplane.NewMTLSWorkloadAuthenticator(plan.TrustDomain, identities, func() time.Time { return now }); err != nil {
		return nil, errors.New("enrollment projector: governed enrollment is unavailable or invalid")
	}
	body, err := json.Marshal(registry{SchemaVersion: controlplane.WorkloadIdentitySchemaVersion, TrustDomain: plan.TrustDomain, Identities: identities})
	if err != nil {
		return nil, errors.New("enrollment projector: registry encoding failed")
	}
	return append(body, '\n'), nil
}

func Publish(path string, body []byte) error {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" || len(body) < 2 || len(body) > int(maxPlanBytes) {
		return errors.New("enrollment projector: registry publication failed")
	}
	directory := filepath.Dir(absolute)
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return errors.New("enrollment projector: registry publication failed")
	}
	if current, statErr := os.Lstat(absolute); statErr == nil && (!current.Mode().IsRegular() || current.Mode()&os.ModeSymlink != 0) {
		return errors.New("enrollment projector: registry publication failed")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return errors.New("enrollment projector: registry publication failed")
	}
	temporary, err := os.CreateTemp(directory, ".pqcscan-enrollment-*")
	if err != nil {
		return errors.New("enrollment projector: registry publication failed")
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o640); err != nil {
		temporary.Close()
		return errors.New("enrollment projector: registry publication failed")
	}
	if _, err := temporary.Write(body); err != nil || temporary.Sync() != nil || temporary.Close() != nil || os.Rename(temporaryPath, absolute) != nil {
		return errors.New("enrollment projector: registry publication failed")
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return errors.New("enrollment projector: registry publication failed")
	}
	err = directoryFile.Sync()
	closeErr := directoryFile.Close()
	if err != nil || closeErr != nil {
		return errors.New("enrollment projector: registry publication failed")
	}
	return nil
}

func readStableFile(ctx context.Context, path string, limit int64, allowAtomicLink bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("unavailable")
	}
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, errors.New("unavailable")
	}
	resolved, before, linkTarget, err := resolveInput(absolute, allowAtomicLink)
	if err != nil || before.Size() < 1 || before.Size() > limit {
		return nil, errors.New("unavailable")
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("unavailable")
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, errors.New("unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	stable := readErr == nil && statErr == nil && closeErr == nil && int64(len(body)) <= limit && os.SameFile(before, after) && ctx.Err() == nil
	if stable && linkTarget != "" {
		resolvedAfter, afterInfo, afterLink, resolveErr := resolveInput(absolute, true)
		stable = resolveErr == nil && resolvedAfter == resolved && afterLink == linkTarget && os.SameFile(before, afterInfo)
	}
	if !stable {
		return nil, errors.New("unavailable")
	}
	return body, nil
}

func resolveInput(absolute string, allowAtomicLink bool) (string, os.FileInfo, string, error) {
	entry, err := os.Lstat(absolute)
	if err != nil {
		return "", nil, "", err
	}
	if entry.Mode().IsRegular() && entry.Mode()&os.ModeSymlink == 0 {
		return absolute, entry, "", nil
	}
	if !allowAtomicLink || entry.Mode()&os.ModeSymlink == 0 {
		return "", nil, "", errors.New("unsupported input")
	}
	linkTarget, err := os.Readlink(absolute)
	if err != nil || linkTarget != filepath.Join("..data", filepath.Base(absolute)) {
		return "", nil, "", errors.New("unsupported input")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", nil, "", err
	}
	mountRoot, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", nil, "", err
	}
	relative, err := filepath.Rel(mountRoot, resolved)
	if err != nil || relative == "." || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", nil, "", errors.New("unsupported input")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, "", errors.New("unsupported input")
	}
	return resolved, info, linkTarget, nil
}

func loadPublicLeaf(ctx context.Context, path string) (*x509.Certificate, error) {
	body, err := readStableFile(ctx, path, maxCertificatePEM, true)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	for len(bytes.TrimSpace(body)) > 0 {
		block, rest := pem.Decode(body)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid public certificate chain")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid public certificate chain")
		}
		if leaf == nil {
			leaf = certificate
		}
		body = rest
	}
	if leaf == nil {
		return nil, errors.New("invalid public certificate chain")
	}
	return leaf, nil
}

func validClientIdentity(certificate *x509.Certificate, expectedSPIFFEID string, now time.Time) bool {
	return certificate != nil && len(certificate.URIs) == 1 && certificate.URIs[0].String() == expectedSPIFFEID &&
		len(certificate.DNSNames) == 0 && len(certificate.EmailAddresses) == 0 && len(certificate.IPAddresses) == 0 &&
		len(certificate.ExtKeyUsage) == 1 && certificate.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth &&
		!now.Before(certificate.NotBefore.UTC()) && now.Before(certificate.NotAfter.UTC())
}
