package enrollment

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/controlplane"
)

const (
	TrustProjectionPlanSchemaVersion  = "1.0.0"
	TrustBundleSchemaVersion          = "1.0.0"
	TrustProjectionStateSchemaVersion = "1.0.0"
	maxTrustBundleBytes               = int64(4 << 20)
	maxTrustPEMBytes                  = 2 << 20
	maxTrustPathBytes                 = 4096
	maxTrustProjectionStaleness       = 24 * time.Hour
)

var trustOrganizationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type TrustProjectionPlan struct {
	SchemaVersion          string `json:"schema_version"`
	SourceBundleFile       string `json:"source_bundle_file"`
	EnrollmentOutputFile   string `json:"enrollment_output_file"`
	CRLOutputFile          string `json:"crl_output_file,omitempty"`
	StateFile              string `json:"state_file"`
	ExpectedTrustDomain    string `json:"expected_trust_domain"`
	ExpectedOrganizationID string `json:"expected_organization_id"`
	MinimumGeneration      uint64 `json:"minimum_generation"`
	RequireCRL             bool   `json:"require_crl"`
	MaxStalenessSeconds    int    `json:"max_staleness_seconds"`
}

type BrokerTrustBundle struct {
	SchemaVersion       string                          `json:"schema_version"`
	Generation          uint64                          `json:"generation"`
	IssuedAt            time.Time                       `json:"issued_at"`
	ExpiresAt           time.Time                       `json:"expires_at"`
	OrganizationID      string                          `json:"organization_id"`
	TrustDomain         string                          `json:"trust_domain"`
	Identities          []controlplane.WorkloadIdentity `json:"identities"`
	ClientCAPEM         string                          `json:"client_ca_pem,omitempty"`
	ClientRevocationPEM string                          `json:"client_crl_pem,omitempty"`
}

type trustProjectionState struct {
	SchemaVersion    string    `json:"schema_version"`
	Generation       uint64    `json:"generation"`
	BundleDigest     string    `json:"bundle_digest"`
	EnrollmentDigest string    `json:"enrollment_digest"`
	CRLDigest        string    `json:"crl_digest,omitempty"`
	CRLNumber        string    `json:"crl_number,omitempty"`
	ProjectedAt      time.Time `json:"projected_at"`
	BundleExpiresAt  time.Time `json:"bundle_expires_at"`
}

type projectionFailure struct {
	terminal bool
}

func (failure projectionFailure) Error() string {
	return "broker trust projection unavailable or invalid"
}

func LoadTrustProjectionPlan(ctx context.Context, path string) (TrustProjectionPlan, error) {
	var plan TrustProjectionPlan
	body, err := readStableFile(ctx, path, maxPlanBytes, false)
	if err != nil || decodeUniqueJSON(body, &plan) != nil || validateTrustProjectionPlan(plan) != nil {
		return TrustProjectionPlan{}, errors.New("broker trust projector: plan unavailable or invalid")
	}
	return plan, nil
}

func validateTrustProjectionPlan(plan TrustProjectionPlan) error {
	if plan.SchemaVersion != TrustProjectionPlanSchemaVersion || !trustOrganizationPattern.MatchString(plan.ExpectedOrganizationID) ||
		plan.MinimumGeneration == 0 || plan.MaxStalenessSeconds < 1 || plan.MaxStalenessSeconds > int(maxTrustProjectionStaleness/time.Second) ||
		strings.TrimSpace(plan.ExpectedTrustDomain) != plan.ExpectedTrustDomain {
		return errors.New("invalid plan")
	}
	paths := []string{plan.SourceBundleFile, plan.EnrollmentOutputFile, plan.StateFile}
	if plan.RequireCRL {
		if strings.TrimSpace(plan.CRLOutputFile) == "" {
			return errors.New("invalid plan")
		}
		paths = append(paths, plan.CRLOutputFile)
	} else if strings.TrimSpace(plan.CRLOutputFile) != "" {
		return errors.New("invalid plan")
	}
	seen := map[string]struct{}{}
	for _, path := range paths {
		absolute, err := filepath.Abs(strings.TrimSpace(path))
		if err != nil || strings.TrimSpace(path) == "" || absolute != filepath.Clean(path) || len(absolute) > maxTrustPathBytes {
			return errors.New("invalid plan")
		}
		if _, duplicate := seen[absolute]; duplicate {
			return errors.New("invalid plan")
		}
		seen[absolute] = struct{}{}
	}
	if _, err := controlplane.NewMTLSWorkloadAuthenticator(plan.ExpectedTrustDomain, nil, time.Now); err != nil {
		return errors.New("invalid plan")
	}
	return nil
}

type TrustProjector struct {
	plan  TrustProjectionPlan
	state *trustProjectionState
	now   func() time.Time
}

func NewTrustProjector(plan TrustProjectionPlan, now func() time.Time) (*TrustProjector, error) {
	if validateTrustProjectionPlan(plan) != nil || validateTrustProjectionParents(plan) != nil || now == nil {
		return nil, errors.New("broker trust projector: invalid configuration")
	}
	state, err := loadTrustProjectionState(plan.StateFile)
	if err != nil {
		_ = withdrawTrustOutputs(plan)
		return nil, err
	}
	if state == nil && anyPathExists(plan.EnrollmentOutputFile, plan.CRLOutputFile) {
		_ = withdrawTrustOutputs(plan)
		return nil, errors.New("broker trust projector: untracked output refused")
	}
	if state != nil && anyPathExists(plan.EnrollmentOutputFile, plan.CRLOutputFile) && !trustOutputsMatch(plan, state) {
		_ = withdrawTrustOutputs(plan)
		return nil, errors.New("broker trust projector: projected output integrity failed")
	}
	return &TrustProjector{plan: plan, state: state, now: now}, nil
}

func (projector *TrustProjector) Project(ctx context.Context) error {
	if projector == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("broker trust projector: unavailable")
	}
	if validateTrustProjectionParents(projector.plan) != nil {
		return projectionFailure{terminal: true}
	}
	body, err := readStableFile(ctx, projector.plan.SourceBundleFile, maxTrustBundleBytes, true)
	if err != nil {
		return projectionFailure{terminal: false}
	}
	var bundle BrokerTrustBundle
	if decodeUniqueJSON(body, &bundle) != nil {
		return projectionFailure{terminal: true}
	}
	now := projector.now().UTC()
	digest, err := contentdigest.Compute(body, contentdigest.SHA3_384)
	if err != nil {
		return projectionFailure{terminal: true}
	}
	registryBody, crlBody, crlNumber, err := validateTrustBundle(projector.plan, bundle, now)
	if err != nil {
		return projectionFailure{terminal: true}
	}
	enrollmentDigest, err := contentdigest.Compute(registryBody, contentdigest.SHA3_384)
	if err != nil {
		return projectionFailure{terminal: true}
	}
	crlDigest := ""
	if crlBody != nil {
		crlDigest, err = contentdigest.Compute(crlBody, contentdigest.SHA3_384)
		if err != nil {
			return projectionFailure{terminal: true}
		}
	}
	if projector.state != nil {
		if bundle.Generation < projector.state.Generation ||
			bundle.Generation == projector.state.Generation && digest != projector.state.BundleDigest {
			return projectionFailure{terminal: true}
		}
		if crlNumber != "" && projector.state.CRLNumber != "" {
			current, okCurrent := new(big.Int).SetString(projector.state.CRLNumber, 10)
			candidate, okCandidate := new(big.Int).SetString(crlNumber, 10)
			if !okCurrent || !okCandidate || candidate.Cmp(current) < 0 ||
				candidate.Cmp(current) == 0 && crlDigest != projector.state.CRLDigest {
				return projectionFailure{terminal: true}
			}
		}
	}
	if crlBody != nil {
		if err := Publish(projector.plan.CRLOutputFile, crlBody); err != nil {
			return projectionFailure{terminal: false}
		}
	}
	if err := Publish(projector.plan.EnrollmentOutputFile, registryBody); err != nil {
		return projectionFailure{terminal: false}
	}
	state := trustProjectionState{SchemaVersion: TrustProjectionStateSchemaVersion, Generation: bundle.Generation,
		BundleDigest: digest, EnrollmentDigest: enrollmentDigest, CRLDigest: crlDigest, CRLNumber: crlNumber,
		ProjectedAt: now, BundleExpiresAt: bundle.ExpiresAt.UTC()}
	stateBody, err := json.Marshal(state)
	if err != nil || Publish(projector.plan.StateFile, append(stateBody, '\n')) != nil {
		_ = withdrawTrustOutputs(projector.plan)
		return projectionFailure{terminal: true}
	}
	projector.state = &state
	return nil
}

func validateTrustProjectionParents(plan TrustProjectionPlan) error {
	paths := []string{plan.EnrollmentOutputFile, plan.StateFile}
	if plan.RequireCRL {
		paths = append(paths, plan.CRLOutputFile)
	}
	for _, path := range paths {
		parent := filepath.Dir(path)
		entry, err := os.Lstat(parent)
		if err != nil || !entry.IsDir() || entry.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe output parent")
		}
		before, err := filepath.EvalSymlinks(parent)
		after, afterErr := filepath.EvalSymlinks(parent)
		if err != nil || afterErr != nil || before != after || !filepath.IsAbs(before) {
			return errors.New("unsafe output parent")
		}
	}
	return nil
}

func (projector *TrustProjector) CanRetainLastKnownGood() bool {
	if projector == nil || projector.state == nil {
		return false
	}
	age := projector.now().UTC().Sub(projector.state.ProjectedAt.UTC())
	return age >= 0 && age <= time.Duration(projector.plan.MaxStalenessSeconds)*time.Second &&
		projector.now().UTC().Before(projector.state.BundleExpiresAt.UTC()) && trustOutputsMatch(projector.plan, projector.state)
}

func (projector *TrustProjector) Withdraw() error {
	if projector == nil {
		return errors.New("broker trust projector: unavailable")
	}
	return withdrawTrustOutputs(projector.plan)
}

func IsTerminalTrustProjectionError(err error) bool {
	var failure projectionFailure
	return errors.As(err, &failure) && failure.terminal
}

func validateTrustBundle(plan TrustProjectionPlan, bundle BrokerTrustBundle, now time.Time) ([]byte, []byte, string, error) {
	if bundle.SchemaVersion != TrustBundleSchemaVersion || bundle.Generation < plan.MinimumGeneration ||
		bundle.OrganizationID != plan.ExpectedOrganizationID || bundle.TrustDomain != plan.ExpectedTrustDomain ||
		bundle.IssuedAt.IsZero() || bundle.ExpiresAt.IsZero() || bundle.IssuedAt.Location() != time.UTC || bundle.ExpiresAt.Location() != time.UTC ||
		bundle.IssuedAt.After(now.Add(time.Minute)) || !bundle.IssuedAt.Before(bundle.ExpiresAt) || !now.Before(bundle.ExpiresAt) ||
		bundle.ExpiresAt.Sub(bundle.IssuedAt) > maxTrustProjectionStaleness || now.Sub(bundle.IssuedAt) > time.Duration(plan.MaxStalenessSeconds)*time.Second ||
		len(bundle.Identities) < 1 || len(bundle.Identities) > maxEntries {
		return nil, nil, "", errors.New("invalid bundle")
	}
	identities := append([]controlplane.WorkloadIdentity(nil), bundle.Identities...)
	if _, err := controlplane.NewMTLSWorkloadAuthenticator(bundle.TrustDomain, identities, func() time.Time { return now }); err != nil {
		return nil, nil, "", errors.New("invalid bundle")
	}
	counts := map[string]int{}
	prefix := fmt.Sprintf("spiffe://%s/organizations/%s/runners/", plan.ExpectedTrustDomain, plan.ExpectedOrganizationID)
	for _, identity := range identities {
		parsed, err := url.Parse(identity.SPIFFEID)
		if err != nil || !strings.HasPrefix(identity.SPIFFEID, prefix) || parsed.String() != identity.SPIFFEID {
			return nil, nil, "", errors.New("invalid bundle")
		}
		counts[identity.SPIFFEID]++
		if counts[identity.SPIFFEID] > maxOverlap {
			return nil, nil, "", errors.New("invalid bundle")
		}
	}
	sort.Slice(identities, func(i, j int) bool {
		if identities[i].SPIFFEID == identities[j].SPIFFEID {
			return identities[i].CertificateSHA384Hex < identities[j].CertificateSHA384Hex
		}
		return identities[i].SPIFFEID < identities[j].SPIFFEID
	})
	registryBody, err := json.Marshal(registry{SchemaVersion: controlplane.WorkloadIdentitySchemaVersion,
		TrustDomain: bundle.TrustDomain, Identities: identities})
	if err != nil {
		return nil, nil, "", errors.New("invalid bundle")
	}
	if !plan.RequireCRL {
		if bundle.ClientCAPEM != "" || bundle.ClientRevocationPEM != "" {
			return nil, nil, "", errors.New("invalid bundle")
		}
		return append(registryBody, '\n'), nil, "", nil
	}
	ca, err := parseOneCertificate([]byte(bundle.ClientCAPEM))
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, nil, "", errors.New("invalid bundle")
	}
	list, err := parseOneCRL([]byte(bundle.ClientRevocationPEM))
	if err != nil || list.CheckSignatureFrom(ca) != nil || list.Number == nil || list.Number.Sign() < 0 ||
		list.ThisUpdate.IsZero() || list.NextUpdate.IsZero() || list.ThisUpdate.UTC().After(now) || !now.Before(list.NextUpdate.UTC()) ||
		!list.ThisUpdate.UTC().Before(list.NextUpdate.UTC()) {
		return nil, nil, "", errors.New("invalid bundle")
	}
	crlBody := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: list.Raw})
	if len(crlBody) == 0 {
		return nil, nil, "", errors.New("invalid bundle")
	}
	return append(registryBody, '\n'), crlBody, list.Number.String(), nil
}

func parseOneCertificate(body []byte) (*x509.Certificate, error) {
	if len(body) < 1 || len(body) > maxTrustPEMBytes {
		return nil, errors.New("invalid certificate")
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseOneCRL(body []byte) (*x509.RevocationList, error) {
	if len(body) < 1 || len(body) > maxTrustPEMBytes {
		return nil, errors.New("invalid CRL")
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid CRL")
	}
	return x509.ParseRevocationList(block.Bytes)
}

func loadTrustProjectionState(path string) (*trustProjectionState, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	body, err := readStableFile(context.Background(), path, maxPlanBytes, false)
	var state trustProjectionState
	if err != nil || decodeUniqueJSON(body, &state) != nil || state.SchemaVersion != TrustProjectionStateSchemaVersion ||
		state.Generation == 0 || contentdigest.Validate(state.BundleDigest) != nil || contentdigest.Validate(state.EnrollmentDigest) != nil ||
		state.ProjectedAt.IsZero() || state.ProjectedAt.Location() != time.UTC || state.BundleExpiresAt.IsZero() ||
		state.BundleExpiresAt.Location() != time.UTC || !state.ProjectedAt.Before(state.BundleExpiresAt) {
		return nil, errors.New("broker trust projector: state unavailable or invalid")
	}
	if state.CRLNumber != "" {
		if value, ok := new(big.Int).SetString(state.CRLNumber, 10); !ok || value.Sign() < 0 {
			return nil, errors.New("broker trust projector: state unavailable or invalid")
		}
	}
	if (state.CRLNumber == "") != (state.CRLDigest == "") || state.CRLDigest != "" && contentdigest.Validate(state.CRLDigest) != nil {
		return nil, errors.New("broker trust projector: state unavailable or invalid")
	}
	return &state, nil
}

func trustOutputsMatch(plan TrustProjectionPlan, state *trustProjectionState) bool {
	if state == nil {
		return false
	}
	enrollment, err := readStableFile(context.Background(), plan.EnrollmentOutputFile, maxTrustBundleBytes, false)
	if err != nil || contentdigest.Verify(enrollment, state.EnrollmentDigest) != nil {
		return false
	}
	if !plan.RequireCRL {
		return state.CRLDigest == "" && state.CRLNumber == ""
	}
	crl, err := readStableFile(context.Background(), plan.CRLOutputFile, maxTrustPEMBytes, false)
	return err == nil && state.CRLDigest != "" && contentdigest.Verify(crl, state.CRLDigest) == nil
}

func withdrawTrustOutputs(plan TrustProjectionPlan) error {
	var result error
	for _, path := range []string{plan.EnrollmentOutputFile, plan.CRLOutputFile} {
		if strings.TrimSpace(path) == "" {
			continue
		}
		entry, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Mode().IsRegular() || entry.Mode()&os.ModeSymlink != 0 || os.Remove(path) != nil {
			result = errors.New("broker trust projector: output withdrawal failed")
		}
	}
	return result
}

func anyPathExists(paths ...string) bool {
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func decodeUniqueJSON(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}
