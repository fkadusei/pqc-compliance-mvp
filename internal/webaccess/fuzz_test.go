package webaccess

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func FuzzUntrustedWebAccessStrings(f *testing.F) {
	for _, seed := range []string{"pqcscan.example.com", "https://id.example.com/authorize", "X-Organization-ID", "../escape", "\x00", strings.Repeat("a", 9000)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		secret, err := NewSensitiveValue(value)
		if err == nil && fmt.Sprintf("%v", secret) != "[REDACTED]" {
			t.Fatal("sensitive value leaked through formatting")
		}
		_, _ = NewAuthorizationURL(value)
		_, _ = NewCallbackPayload(value)
		policy := GatewayPolicy{SchemaVersion: SchemaVersion, Mode: GatewayDirectTLS, AllowedHosts: []string{value}, AllowedRoutes: []RouteClass{RouteBrowser}}
		_, _ = VerifyGatewayRequest(policy, GatewayRequest{RemoteAddress: netip.MustParseAddr("192.0.2.1"), TLS: true, Host: value, Scheme: "https", Route: RouteBrowser})
	})
}
