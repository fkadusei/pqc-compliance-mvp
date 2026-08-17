package transporttls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"time"
)

const defaultRevocationMaxStaleness = 2 * time.Minute

// RevocationSource returns one complete public X.509 revocation list. It must
// never return private-key material or infer authorization from the CRL.
type RevocationSource interface {
	LoadRevocationList(context.Context) (*x509.RevocationList, error)
}

type RevocationSourceFunc func(context.Context) (*x509.RevocationList, error)

func (f RevocationSourceFunc) LoadRevocationList(ctx context.Context) (*x509.RevocationList, error) {
	return f(ctx)
}

// FileRevocationSource is the local/provider handoff adapter. The CRL is
// public material, but it receives the same stable, bounded file treatment as
// the TLS trust bundle.
type FileRevocationSource struct{ Path string }

func (s FileRevocationSource) LoadRevocationList(ctx context.Context) (*x509.RevocationList, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("transport TLS revocation: public CRL unavailable")
	}
	body, err := readStablePEM(s.Path, false)
	if err != nil {
		return nil, errors.New("transport TLS revocation: public CRL unavailable")
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("transport TLS revocation: public CRL invalid")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, errors.New("transport TLS revocation: public CRL invalid")
	}
	return list, nil
}

type RevocationLifecycleConfig struct {
	ReloadInterval time.Duration
	MaxStaleness   time.Duration
	Now            func() time.Time
}

type revocationSnapshot struct {
	list      *x509.RevocationList
	loadedAt  time.Time
	nextCheck time.Time
}

// RevocationManager atomically refreshes a public CRL and fails closed when
// the last validated list is stale or past NextUpdate.
type RevocationManager struct {
	source         RevocationSource
	reloadInterval time.Duration
	maxStaleness   time.Duration
	now            func() time.Time

	mu      sync.Mutex
	current *revocationSnapshot
}

func NewRevocationLifecycle(ctx context.Context, source RevocationSource, config RevocationLifecycleConfig) (*RevocationManager, error) {
	if ctx == nil || ctx.Err() != nil || source == nil {
		return nil, errors.New("transport TLS revocation: valid source and active context are required")
	}
	if config.ReloadInterval == 0 {
		config.ReloadInterval = defaultReloadInterval
	}
	if config.MaxStaleness == 0 {
		config.MaxStaleness = defaultRevocationMaxStaleness
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.ReloadInterval < time.Second || config.ReloadInterval > time.Hour ||
		config.MaxStaleness < time.Second || config.MaxStaleness > 24*time.Hour {
		return nil, errors.New("transport TLS revocation: lifecycle bounds are invalid")
	}
	manager := &RevocationManager{source: source, reloadInterval: config.ReloadInterval,
		maxStaleness: config.MaxStaleness, now: config.Now}
	manager.mu.Lock()
	err := manager.refreshLocked(ctx, true)
	manager.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return manager, nil
}

func (m *RevocationManager) Current(ctx context.Context) (*x509.RevocationList, error) {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("transport TLS revocation: manager and active context are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if m.current != nil && now.Before(m.current.nextCheck) && now.Before(m.current.list.NextUpdate.UTC()) {
		return cloneRevocationList(m.current.list), nil
	}
	if err := m.refreshLocked(ctx, false); err != nil {
		return nil, err
	}
	return cloneRevocationList(m.current.list), nil
}

func (m *RevocationManager) Refresh(ctx context.Context) error {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("transport TLS revocation: manager and active context are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshLocked(ctx, true)
}

func (m *RevocationManager) refreshLocked(ctx context.Context, force bool) error {
	now := m.now().UTC()
	if !force && m.current != nil && now.Before(m.current.nextCheck) && now.Before(m.current.list.NextUpdate.UTC()) {
		return nil
	}
	list, err := m.source.LoadRevocationList(ctx)
	if err == nil {
		err = validateRevocationList(list, now)
		if err == nil && m.current != nil {
			err = validateRevocationReplacement(m.current.list, list)
		}
		if err == nil {
			m.current = &revocationSnapshot{list: cloneRevocationList(list), loadedAt: now, nextCheck: now.Add(m.reloadInterval)}
			return nil
		}
	}
	if !force && m.current != nil && !now.Before(m.current.loadedAt) && now.Before(m.current.list.NextUpdate.UTC()) &&
		now.Sub(m.current.loadedAt) <= m.maxStaleness {
		m.current.nextCheck = now.Add(m.reloadInterval)
		return nil
	}
	return errors.New("transport TLS revocation: refreshed public CRL unavailable or invalid")
}

func validateRevocationList(list *x509.RevocationList, now time.Time) error {
	if list == nil || len(list.Raw) == 0 || len(list.RawIssuer) == 0 || list.Number == nil || list.Number.Sign() < 0 ||
		list.SignatureAlgorithm == x509.UnknownSignatureAlgorithm ||
		list.ThisUpdate.IsZero() || list.NextUpdate.IsZero() || list.ThisUpdate.UTC().After(now) ||
		!now.Before(list.NextUpdate.UTC()) || !list.ThisUpdate.UTC().Before(list.NextUpdate.UTC()) {
		return errors.New("transport TLS revocation: public CRL validity is invalid")
	}
	return nil
}

func validateRevocationReplacement(current, candidate *x509.RevocationList) error {
	if current == nil || candidate == nil || current.Number == nil || candidate.Number == nil ||
		!bytes.Equal(current.RawIssuer, candidate.RawIssuer) || candidate.Number.Cmp(current.Number) < 0 ||
		candidate.ThisUpdate.UTC().Before(current.ThisUpdate.UTC()) ||
		candidate.Number.Cmp(current.Number) == 0 && !bytes.Equal(candidate.Raw, current.Raw) {
		return errors.New("transport TLS revocation: public CRL rollback or substitution rejected")
	}
	return nil
}

func cloneRevocationList(list *x509.RevocationList) *x509.RevocationList {
	clone := *list
	clone.Raw = append([]byte(nil), list.Raw...)
	clone.RawTBSRevocationList = append([]byte(nil), list.RawTBSRevocationList...)
	clone.RawIssuer = append([]byte(nil), list.RawIssuer...)
	clone.AuthorityKeyId = append([]byte(nil), list.AuthorityKeyId...)
	clone.Signature = append([]byte(nil), list.Signature...)
	if list.Number != nil {
		clone.Number = new(big.Int).Set(list.Number)
	}
	clone.Extensions = clonePKIXExtensions(list.Extensions)
	clone.ExtraExtensions = clonePKIXExtensions(list.ExtraExtensions)
	clone.RevokedCertificateEntries = make([]x509.RevocationListEntry, len(list.RevokedCertificateEntries))
	for index, entry := range list.RevokedCertificateEntries {
		clone.RevokedCertificateEntries[index] = entry
		if entry.SerialNumber != nil {
			clone.RevokedCertificateEntries[index].SerialNumber = new(big.Int).Set(entry.SerialNumber)
		}
		clone.RevokedCertificateEntries[index].Extensions = clonePKIXExtensions(entry.Extensions)
		clone.RevokedCertificateEntries[index].ExtraExtensions = clonePKIXExtensions(entry.ExtraExtensions)
	}
	clone.RevokedCertificates = make([]pkix.RevokedCertificate, len(list.RevokedCertificates))
	for index, entry := range list.RevokedCertificates {
		clone.RevokedCertificates[index] = entry
		if entry.SerialNumber != nil {
			clone.RevokedCertificates[index].SerialNumber = new(big.Int).Set(entry.SerialNumber)
		}
		clone.RevokedCertificates[index].Extensions = clonePKIXExtensions(entry.Extensions)
	}
	return &clone
}

func clonePKIXExtensions(extensions []pkix.Extension) []pkix.Extension {
	clone := make([]pkix.Extension, len(extensions))
	for index, extension := range extensions {
		clone[index] = extension
		clone[index].Id = append([]int(nil), extension.Id...)
		clone[index].Value = append([]byte(nil), extension.Value...)
	}
	return clone
}

func (m *ConfigManager) ServerTLSConfigWithRevocation(revocations *RevocationManager) (*tls.Config, error) {
	if m == nil || m.kind != serverLifecycle || revocations == nil {
		return nil, errors.New("transport TLS revocation: server and revocation managers are required")
	}
	return &tls.Config{ // #nosec G402 -- each returned snapshot requires TLS 1.3 and normal chain verification.
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello == nil {
				return nil, errors.New("transport TLS lifecycle: client hello is required")
			}
			config, err := m.Current(hello.Context())
			if err != nil {
				return nil, err
			}
			config.VerifyConnection = func(state tls.ConnectionState) error {
				return revocations.verifyConnection(hello.Context(), state)
			}
			return config, nil
		},
	}, nil
}

func (m *RevocationManager) verifyConnection(ctx context.Context, state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	if len(state.VerifiedChains) == 0 {
		return errors.New("transport TLS revocation: verified client chain required")
	}
	list, err := m.Current(ctx)
	if err != nil {
		return err
	}
	issuerVerified := false
	for _, chain := range state.VerifiedChains {
		for _, issuer := range chain[1:] {
			if bytes.Equal(issuer.RawSubject, list.RawIssuer) && list.CheckSignatureFrom(issuer) == nil {
				issuerVerified = true
				break
			}
		}
		if issuerVerified {
			break
		}
	}
	if !issuerVerified {
		return errors.New("transport TLS revocation: CRL issuer is not the verified client issuer")
	}
	serial := state.PeerCertificates[0].SerialNumber
	if serial == nil || serial.Sign() <= 0 {
		return errors.New("transport TLS revocation: client serial is invalid")
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber != nil && serial.Cmp(entry.SerialNumber) == 0 {
			return errors.New("transport TLS revocation: client certificate revoked")
		}
	}
	for _, entry := range list.RevokedCertificates {
		if entry.SerialNumber != nil && serial.Cmp(entry.SerialNumber) == 0 {
			return errors.New("transport TLS revocation: client certificate revoked")
		}
	}
	return nil
}

var _ RevocationSource = RevocationSourceFunc(nil)
var _ RevocationSource = FileRevocationSource{}
