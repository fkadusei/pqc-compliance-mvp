package webaccess

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestAuthenticatedGatewayTransportIsStrictAndContextBound(t *testing.T) {
	valid := AuthenticatedGatewayTransport{SchemaVersion: SchemaVersion, GatewayID: "gateway-primary",
		SPIFFEID: "spiffe://pqcscan.example/gateways/public-primary", CertificateSHA384Hex: strings.Repeat("a", 96)}
	ctx, err := WithAuthenticatedGatewayTransport(context.Background(), valid)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := AuthenticatedGatewayTransportFromContext(ctx)
	if !ok || got != valid {
		t.Fatalf("authority=%+v ok=%v", got, ok)
	}
	if _, ok := AuthenticatedGatewayTransportFromContext(context.Background()); ok {
		t.Fatal("missing transport authority was accepted")
	}
	mutations := map[string]func(*AuthenticatedGatewayTransport){
		"schema":      func(v *AuthenticatedGatewayTransport) { v.SchemaVersion = "2.0.0" },
		"gateway":     func(v *AuthenticatedGatewayTransport) { v.GatewayID = "gateway value" },
		"scheme":      func(v *AuthenticatedGatewayTransport) { v.SPIFFEID = "https://gateway.example" },
		"empty path":  func(v *AuthenticatedGatewayTransport) { v.SPIFFEID = "spiffe://pqcscan.example" },
		"uppercase":   func(v *AuthenticatedGatewayTransport) { v.SPIFFEID = "spiffe://PQCScan.example/gateways/public" },
		"port":        func(v *AuthenticatedGatewayTransport) { v.SPIFFEID = "spiffe://pqcscan.example:443/gateways/public" },
		"dot segment": func(v *AuthenticatedGatewayTransport) { v.SPIFFEID = "spiffe://pqcscan.example/gateways/../public" },
		"escaped path": func(v *AuthenticatedGatewayTransport) {
			v.SPIFFEID = "spiffe://pqcscan.example/gateways%2Fpublic"
		},
		"fingerprint": func(v *AuthenticatedGatewayTransport) { v.CertificateSHA384Hex = strings.Repeat("g", 96) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if _, err := WithAuthenticatedGatewayTransport(context.Background(), candidate); err == nil {
				t.Fatal("invalid transport authority was accepted")
			}
		})
	}
}

func trustedGatewayPolicy() GatewayPolicy {
	return GatewayPolicy{SchemaVersion: SchemaVersion, Mode: GatewayTrustedProxy, AllowedHosts: []string{"pqcscan.example.com"},
		AllowedRoutes: []RouteClass{RouteBrowser}, TrustedProxyIDs: []string{"gateway-primary"}}
}

func trustedGatewayRequest() GatewayRequest {
	return GatewayRequest{RemoteAddress: netip.MustParseAddr("10.0.0.10"), TLS: true, ProxyID: "gateway-primary",
		Host: "pqcscan.example.com", Scheme: "https", ForwardedHost: "pqcscan.example.com", ForwardedScheme: "https", Route: RouteBrowser}
}

func TestTrustedGatewayBindsHostRouteAndProxyIdentity(t *testing.T) {
	policy := trustedGatewayPolicy()
	authority, err := VerifyGatewayRequest(policy, trustedGatewayRequest())
	if err != nil || authority.GatewayID != "gateway-primary" || authority.Route != RouteBrowser || authority.Host != "pqcscan.example.com" {
		t.Fatalf("authority=%+v error=%v", authority, err)
	}
	mutations := map[string]func(*GatewayRequest){
		"proxy":           func(v *GatewayRequest) { v.ProxyID = "gateway-substituted" },
		"host":            func(v *GatewayRequest) { v.Host = "other.example.com" },
		"forwarded host":  func(v *GatewayRequest) { v.ForwardedHost = "other.example.com" },
		"scheme":          func(v *GatewayRequest) { v.ForwardedScheme = "http" },
		"tls":             func(v *GatewayRequest) { v.TLS = false },
		"route":           func(v *GatewayRequest) { v.Route = RouteWorkload },
		"identity header": func(v *GatewayRequest) { v.PresentedIdentityHeaders = []string{"X-Organization-ID"} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			request := trustedGatewayRequest()
			mutate(&request)
			if !errors.Is(VerifyGatewayError(policy, request), ErrForbidden) {
				t.Fatal("gateway substitution accepted")
			}
		})
	}
}

func VerifyGatewayError(policy GatewayPolicy, request GatewayRequest) error {
	_, err := VerifyGatewayRequest(policy, request)
	return err
}

func TestDirectAndEvaluationGatewayModesDoNotMix(t *testing.T) {
	direct := GatewayPolicy{SchemaVersion: SchemaVersion, Mode: GatewayDirectTLS, AllowedHosts: []string{"pqcscan.example.com"}, AllowedRoutes: []RouteClass{RouteBrowser}}
	request := GatewayRequest{RemoteAddress: netip.MustParseAddr("203.0.113.10"), TLS: true, Host: "pqcscan.example.com", Scheme: "https", Route: RouteBrowser}
	if _, err := VerifyGatewayRequest(direct, request); err != nil {
		t.Fatal(err)
	}
	request.ForwardedHost = request.Host
	if !errors.Is(VerifyGatewayError(direct, request), ErrForbidden) {
		t.Fatal("direct mode accepted proxy headers")
	}
	evaluation := GatewayPolicy{SchemaVersion: SchemaVersion, Mode: GatewayEvaluationLoopback, AllowedHosts: []string{"127.0.0.1:8080"}, AllowedRoutes: []RouteClass{RouteBrowser}}
	loopback := GatewayRequest{RemoteAddress: netip.MustParseAddr("127.0.0.1"), Host: "127.0.0.1:8080", Scheme: "http", Route: RouteBrowser}
	if _, err := VerifyGatewayRequest(evaluation, loopback); err != nil {
		t.Fatal(err)
	}
	loopback.RemoteAddress = netip.MustParseAddr("192.0.2.10")
	if !errors.Is(VerifyGatewayError(evaluation, loopback), ErrForbidden) {
		t.Fatal("evaluation plaintext accepted non-loopback caller")
	}
}

func TestGatewayPolicyRejectsAmbiguousConfiguration(t *testing.T) {
	valid := trustedGatewayPolicy()
	mutations := map[string]func(*GatewayPolicy){
		"schema":          func(v *GatewayPolicy) { v.SchemaVersion = "2.0.0" },
		"hosts unsorted":  func(v *GatewayPolicy) { v.AllowedHosts = []string{"z.example.com", "a.example.com"} },
		"hosts duplicate": func(v *GatewayPolicy) { v.AllowedHosts = []string{"pqcscan.example.com", "pqcscan.example.com"} },
		"host path":       func(v *GatewayPolicy) { v.AllowedHosts = []string{"pqcscan.example.com/path"} },
		"route duplicate": func(v *GatewayPolicy) { v.AllowedRoutes = []RouteClass{RouteBrowser, RouteBrowser} },
		"proxy duplicate": func(v *GatewayPolicy) { v.TrustedProxyIDs = []string{"gateway-primary", "gateway-primary"} },
		"proxy on direct": func(v *GatewayPolicy) { v.Mode = GatewayDirectTLS },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			candidate.AllowedHosts = append([]string(nil), valid.AllowedHosts...)
			candidate.AllowedRoutes = append([]RouteClass(nil), valid.AllowedRoutes...)
			candidate.TrustedProxyIDs = append([]string(nil), valid.TrustedProxyIDs...)
			mutate(&candidate)
			if ValidateGatewayPolicy(candidate) == nil {
				t.Fatal("ambiguous gateway policy accepted")
			}
		})
	}
}
