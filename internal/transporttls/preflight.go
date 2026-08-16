package transporttls

import (
	"context"
	"crypto/x509"
	"errors"
	"time"
)

// CheckClientFiles proves that one file-backed client identity is complete,
// current, purpose-bound, and exactly named. It emits no certificate, key,
// fingerprint, path, or provider detail.
func CheckClientFiles(ctx context.Context, source FileClientSource, expectedClientSPIFFEID string) error {
	manager, err := NewClientLifecycle(ctx, source, expectedClientSPIFFEID, LifecycleConfig{Now: time.Now})
	if err != nil {
		return errors.New("transport TLS identity check: client identity unavailable or invalid")
	}
	if _, err := manager.Current(ctx); err != nil {
		return errors.New("transport TLS identity check: client identity unavailable or invalid")
	}
	return nil
}

// CheckServerFiles proves that one file-backed server identity is complete,
// current, server-only, and exactly named. Client trust must also be present.
func CheckServerFiles(ctx context.Context, source FileServerSource, expectedServerSPIFFEID, expectedServerName string) error {
	if err := validateSPIFFEID(expectedServerSPIFFEID); err != nil || validateServerName(expectedServerName) != nil {
		return errors.New("transport TLS identity check: server identity unavailable or invalid")
	}
	manager, err := NewServerLifecycle(ctx, source, LifecycleConfig{Now: time.Now})
	if err != nil {
		return errors.New("transport TLS identity check: server identity unavailable or invalid")
	}
	config, err := manager.Current(ctx)
	if err != nil || len(config.Certificates) != 1 || len(config.Certificates[0].Certificate) < 1 {
		return errors.New("transport TLS identity check: server identity unavailable or invalid")
	}
	leaf, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil || len(leaf.URIs) != 1 || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != expectedServerName ||
		len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 || leaf.URIs[0].String() != expectedServerSPIFFEID {
		return errors.New("transport TLS identity check: server identity unavailable or invalid")
	}
	return nil
}
