// Package tls performs explicit, allowlisted TLS endpoint inventory.
package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/x509facts"
)

const defaultTimeout = 5 * time.Second
const maxTimeout = 30 * time.Second

type Scanner struct {
	// RootCAs and AllowNonPublic are test seams. Production CLI construction
	// leaves both unset, so system trust roots apply and non-public IPs fail.
	RootCAs        *x509.CertPool
	AllowNonPublic bool
	LookupIP       func(context.Context, string, string) ([]net.IP, error)
	DialContext    func(context.Context, string, string) (net.Conn, error)
}

func (Scanner) Name() string                        { return "tls" }
func (Scanner) Supports(target scanner.Target) bool { return target.Endpoint != "" }
func (s Scanner) Scan(ctx context.Context, target scanner.Target) scanner.Result {
	var out scanner.Result
	host, port, err := net.SplitHostPort(target.Endpoint)
	if err != nil || host == "" || port == "" {
		return failure(target.Endpoint, "endpoint must be explicit host:port")
	}
	host = normalizeHost(host)
	if !allowed(host, target.AllowHosts) {
		return failure(target.Endpoint, "endpoint host is not present in the exact allowlist")
	}
	timeout := target.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if timeout < time.Millisecond || timeout > maxTimeout {
		return failure(target.Endpoint, "timeout must be between 1ms and 30s")
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	lookupIP := s.LookupIP
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupIP
	}
	addresses, err := lookupIP(probeCtx, "ip", host)
	if err != nil || len(addresses) == 0 {
		if err == nil {
			err = fmt.Errorf("host resolved to no addresses")
		}
		return failure(target.Endpoint, "resolve: "+err.Error())
	}
	for _, address := range addresses {
		if !s.AllowNonPublic && !publicIP(address) {
			return failure(target.Endpoint, "resolved address is non-public or reserved and prohibited")
		}
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i].String() < addresses[j].String() })
	dialContext := s.DialContext
	if dialContext == nil {
		dialContext = (&net.Dialer{}).DialContext
	}
	connection, err := dialApproved(probeCtx, dialContext, addresses, port)
	if err != nil {
		return failure(target.Endpoint, "connect: all approved addresses failed; last error: "+err.Error())
	}
	defer connection.Close()
	serverName := normalizeHost(target.ServerName)
	if serverName == "" {
		serverName = host
	}
	client := cryptotls.Client(connection, &cryptotls.Config{ServerName: serverName, RootCAs: s.RootCAs, MinVersion: cryptotls.VersionTLS12})
	if err := client.HandshakeContext(probeCtx); err != nil {
		return failure(target.Endpoint, "TLS handshake: "+err.Error())
	}
	state := client.ConnectionState()
	keyExchange := state.CurveID.String()
	if state.CurveID == 0 {
		keyExchange = "unknown"
	}
	out.Coverage = model.Coverage{FilesDiscovered: 1, FilesScanned: 1}
	out.Components = append(out.Components, model.Component{Name: host, Type: "tls-endpoint", Path: target.Endpoint, Algorithms: []string{tlsVersion(state.Version), cryptotls.CipherSuiteName(state.CipherSuite), keyExchange}})
	out.Findings = append(out.Findings, tlsProtocolFinding(target.Endpoint, state.Version), keyExchangeFinding(target.Endpoint, state.CurveID))
	for index, cert := range state.PeerCertificates {
		algorithm, detail := publicKey(cert)
		role := chainRole(cert, index)
		fingerprint := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%x", target.Endpoint, index, cert.Raw)))
		out.Findings = append(out.Findings, model.Finding{
			ID: fmt.Sprintf("%x", fingerprint[:8]), RuleID: "tls-peer-certificate", RuleVersion: "1.0.0",
			Scanner: s.Name(), Category: "certificate", Algorithm: algorithm, Use: "identity/signature", QuantumRisk: true,
			Status: model.Red, Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata",
			Location: model.Location{File: target.Endpoint}, SemanticFacts: append([]string{detail, "certificate-role=" + role, fmt.Sprintf("chain-position=%d", index), "signature=" + cert.SignatureAlgorithm.String()}, x509facts.Policy(cert)...),
			Evidence:    fmt.Sprintf("TLS %s certificate: subject=%q; issuer=%q; valid=%s..%s", role, cert.Subject.String(), cert.Issuer.String(), cert.NotBefore.UTC().Format("2006-01-02"), cert.NotAfter.UTC().Format("2006-01-02")),
			Remediation: "Plan migration of this certificate dependency to an approved PQC or hybrid authentication strategy.",
		})
	}
	return out
}

func tlsProtocolFinding(endpoint string, version uint16) model.Finding {
	protocol := tlsVersion(version)
	status := model.Green
	remediation := "Retain TLS 1.2 or TLS 1.3 and validate the complete cipher-suite and certificate policy."
	if version < cryptotls.VersionTLS12 {
		remediation = "Disable obsolete SSL/TLS protocol versions and require an approved TLS 1.2 or TLS 1.3 profile."
	}
	sum := sha256.Sum256([]byte(endpoint + ":protocol:" + protocol))
	return model.Finding{
		ID: fmt.Sprintf("%x", sum[:8]), RuleID: "tls-protocol", RuleVersion: "1.0.0", Scanner: "tls",
		Category: "protocol", Algorithm: protocol, Use: "transport-protection", Status: status,
		Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata", Location: model.Location{File: endpoint},
		SemanticFacts: []string{"negotiated-protocol=" + protocol}, Evidence: "Negotiated protocol: " + protocol + ".", Remediation: remediation,
	}
}

func keyExchangeFinding(endpoint string, curveID cryptotls.CurveID) model.Finding {
	group := curveID.String()
	if curveID == 0 {
		group = "unknown"
	}
	upper := strings.ToUpper(group)
	hybrid := strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM")
	category, status, risk := "asymmetric", model.Red, true
	remediation := "Migrate TLS key establishment to an approved ML-KEM hybrid or post-quantum group."
	if hybrid {
		category, status, risk = "post-quantum", model.Green, false
		remediation = "Retain hybrid key establishment and validate it against the approved TLS policy profile."
	}
	if group == "unknown" {
		category, status, risk = "unknown", model.Gray, false
		remediation = "Confirm the negotiated TLS key-establishment group."
	}
	sum := sha256.Sum256([]byte(endpoint + ":key-exchange:" + group))
	return model.Finding{
		ID: fmt.Sprintf("%x", sum[:8]), RuleID: "tls-key-exchange", RuleVersion: "1.0.0", Scanner: "tls",
		Category: category, Algorithm: group, Use: "key-establishment", QuantumRisk: risk, Status: status,
		Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata", Location: model.Location{File: endpoint},
		SemanticFacts: []string{"negotiated-group=" + group}, Evidence: "Negotiated TLS key-establishment group: " + group + ".", Remediation: remediation,
	}
}

func chainRole(cert *x509.Certificate, index int) string {
	if index == 0 {
		return "leaf"
	}
	if bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return "root"
	}
	return "intermediate"
}

func dialApproved(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addresses []net.IP, port string) (net.Conn, error) {
	var lastErr error
	for index, address := range addresses {
		attemptCtx := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			attemptBudget := remaining / time.Duration(len(addresses)-index)
			attemptCtx, cancel = context.WithTimeout(ctx, attemptBudget)
		}
		connection, err := dial(attemptCtx, "tcp", net.JoinHostPort(address.String(), port))
		cancel()
		if err == nil {
			return connection, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, lastErr
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func allowed(host string, allowlist []string) bool {
	for _, candidate := range allowlist {
		if normalizeHost(candidate) == host {
			return true
		}
	}
	return false
}

var prohibitedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"), netip.MustParsePrefix("2001:db8::/32"),
}

func publicIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok || !address.IsGlobalUnicast() {
		return false
	}
	address = address.Unmap()
	for _, prefix := range prohibitedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func tlsVersion(version uint16) string {
	switch version {
	case cryptotls.VersionTLS13:
		return "TLS 1.3"
	case cryptotls.VersionTLS12:
		return "TLS 1.2"
	case cryptotls.VersionTLS11:
		return "TLS 1.1"
	case cryptotls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("TLS 0x%04x", version)
	}
}

func publicKey(cert *x509.Certificate) (string, string) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", fmt.Sprintf("public-key=RSA-%d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECC", fmt.Sprintf("public-key=ECDSA-%s", key.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519", "public-key=Ed25519"
	default:
		algorithm := cert.PublicKeyAlgorithm.String()
		return algorithm, "public-key=" + algorithm
	}
}

func failure(target, message string) scanner.Result {
	return scanner.Result{Coverage: model.Coverage{FilesDiscovered: 1, FilesFailed: 1}, Errors: []model.ScanError{{Scanner: "tls", Target: target, Message: message}}}
}
