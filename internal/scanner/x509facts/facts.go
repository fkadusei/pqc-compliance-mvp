// Package x509facts normalizes bounded public certificate metadata shared by
// repository and TLS collectors. It never accepts or parses private keys.
package x509facts

import (
	"crypto/x509"
	"strings"
	"time"
)

// Policy returns deterministic facts needed by time- and usage-aware policy.
func Policy(certificate *x509.Certificate) []string {
	if certificate == nil {
		return nil
	}
	return []string{
		"not-before=" + certificate.NotBefore.UTC().Format(time.RFC3339),
		"not-after=" + certificate.NotAfter.UTC().Format(time.RFC3339),
		"is-ca=" + boolText(certificate.IsCA),
		"key-usage=" + keyUsage(certificate.KeyUsage),
	}
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func keyUsage(usage x509.KeyUsage) string {
	if usage == 0 {
		return "unconstrained"
	}
	values := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digital-signature"},
		{x509.KeyUsageContentCommitment, "content-commitment"},
		{x509.KeyUsageKeyEncipherment, "key-encipherment"},
		{x509.KeyUsageDataEncipherment, "data-encipherment"},
		{x509.KeyUsageKeyAgreement, "key-agreement"},
		{x509.KeyUsageCertSign, "certificate-signing"},
		{x509.KeyUsageCRLSign, "crl-signing"},
		{x509.KeyUsageEncipherOnly, "encipher-only"},
		{x509.KeyUsageDecipherOnly, "decipher-only"},
	}
	var names []string
	for _, value := range values {
		if usage&value.flag != 0 {
			names = append(names, value.name)
		}
	}
	return strings.Join(names, ",")
}
