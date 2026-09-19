package webaccess

import (
	"context"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var gatewaySPIFFEPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$`)

type authenticatedGatewayContextKey struct{}

// AuthenticatedGatewayTransport is produced only after the deployment-owned
// backend transport authenticates the gateway peer. Browser headers are never
// a source for this value.
type AuthenticatedGatewayTransport struct {
	SchemaVersion        string
	GatewayID            string
	SPIFFEID             string
	CertificateSHA384Hex string
}

func ValidateAuthenticatedGatewayTransport(authority AuthenticatedGatewayTransport) error {
	parsed, err := url.Parse(authority.SPIFFEID)
	if authority.SchemaVersion != SchemaVersion || !tokenPattern.MatchString(authority.GatewayID) || err != nil ||
		!validGatewaySPIFFEID(parsed) ||
		len(authority.CertificateSHA384Hex) != 96 {
		return ErrInvalidContract
	}
	for _, character := range authority.CertificateSHA384Hex {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return ErrInvalidContract
		}
	}
	return nil
}

func validGatewaySPIFFEID(parsed *url.URL) bool {
	if parsed == nil || parsed.Scheme != "spiffe" || parsed.Opaque != "" || parsed.Host == "" ||
		parsed.Host != strings.ToLower(parsed.Host) || parsed.Port() != "" || parsed.User != nil || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || !gatewaySPIFFEPathPattern.MatchString(parsed.Path) {
		return false
	}
	for _, label := range strings.Split(parsed.Host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	for _, segment := range strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func WithAuthenticatedGatewayTransport(ctx context.Context, authority AuthenticatedGatewayTransport) (context.Context, error) {
	if ctx == nil || ValidateAuthenticatedGatewayTransport(authority) != nil {
		return nil, ErrInvalidContract
	}
	return context.WithValue(ctx, authenticatedGatewayContextKey{}, authority), nil
}

func AuthenticatedGatewayTransportFromContext(ctx context.Context) (AuthenticatedGatewayTransport, bool) {
	if ctx == nil {
		return AuthenticatedGatewayTransport{}, false
	}
	authority, ok := ctx.Value(authenticatedGatewayContextKey{}).(AuthenticatedGatewayTransport)
	if !ok || ValidateAuthenticatedGatewayTransport(authority) != nil {
		return AuthenticatedGatewayTransport{}, false
	}
	return authority, true
}

type GatewayMode string

const (
	GatewayDirectTLS          GatewayMode = "DIRECT_TLS"
	GatewayTrustedProxy       GatewayMode = "TRUSTED_PROXY"
	GatewayEvaluationLoopback GatewayMode = "EVALUATION_LOOPBACK"
)

type RouteClass string

const (
	RouteBrowser  RouteClass = "BROWSER"
	RouteMachine  RouteClass = "MACHINE"
	RouteWorkload RouteClass = "WORKLOAD"
)

type GatewayPolicy struct {
	SchemaVersion   string
	Mode            GatewayMode
	AllowedHosts    []string
	AllowedRoutes   []RouteClass
	TrustedProxyIDs []string
}

func ValidateGatewayPolicy(policy GatewayPolicy) error {
	if policy.SchemaVersion != SchemaVersion || (policy.Mode != GatewayDirectTLS && policy.Mode != GatewayTrustedProxy && policy.Mode != GatewayEvaluationLoopback) ||
		len(policy.AllowedHosts) < 1 || len(policy.AllowedHosts) > 64 || !sort.StringsAreSorted(policy.AllowedHosts) ||
		len(policy.AllowedRoutes) < 1 || len(policy.AllowedRoutes) > 3 || !sort.SliceIsSorted(policy.AllowedRoutes, func(i, j int) bool { return policy.AllowedRoutes[i] < policy.AllowedRoutes[j] }) {
		return ErrInvalidContract
	}
	if policy.Mode == GatewayTrustedProxy && (len(policy.TrustedProxyIDs) < 1 || len(policy.TrustedProxyIDs) > 64 || !sort.StringsAreSorted(policy.TrustedProxyIDs)) {
		return ErrInvalidContract
	}
	if policy.Mode != GatewayTrustedProxy && len(policy.TrustedProxyIDs) != 0 {
		return ErrInvalidContract
	}
	seenHosts := map[string]struct{}{}
	for _, host := range policy.AllowedHosts {
		if host != strings.ToLower(host) || !validHost(host) {
			return ErrInvalidContract
		}
		if _, exists := seenHosts[host]; exists {
			return ErrInvalidContract
		}
		seenHosts[host] = struct{}{}
	}
	seenProxies := map[string]struct{}{}
	for _, proxyID := range policy.TrustedProxyIDs {
		if !tokenPattern.MatchString(proxyID) {
			return ErrInvalidContract
		}
		if _, exists := seenProxies[proxyID]; exists {
			return ErrInvalidContract
		}
		seenProxies[proxyID] = struct{}{}
	}
	seenRoutes := map[RouteClass]struct{}{}
	for _, route := range policy.AllowedRoutes {
		if !validRouteClass(route) {
			return ErrInvalidContract
		}
		if _, exists := seenRoutes[route]; exists {
			return ErrInvalidContract
		}
		seenRoutes[route] = struct{}{}
	}
	return nil
}

type GatewayRequest struct {
	RemoteAddress netip.Addr
	TLS           bool
	// ProxyID is derived from an authenticated transport or trusted local
	// boundary by the future HTTP adapter. It is never copied from a request
	// header supplied by the browser.
	ProxyID                  string
	Host                     string
	Scheme                   string
	ForwardedHost            string
	ForwardedScheme          string
	Route                    RouteClass
	PresentedIdentityHeaders []string
}

type GatewayAuthority struct {
	Mode      GatewayMode
	GatewayID string
	Host      string
	Scheme    string
	Route     RouteClass
}

type GatewayVerifier interface {
	Verify(context.Context, GatewayRequest) (GatewayAuthority, error)
}

func VerifyGatewayRequest(policy GatewayPolicy, request GatewayRequest) (GatewayAuthority, error) {
	if ValidateGatewayPolicy(policy) != nil || !request.RemoteAddress.IsValid() || !validRouteClass(request.Route) || !routeAllowed(policy.AllowedRoutes, request.Route) ||
		len(request.PresentedIdentityHeaders) != 0 {
		return GatewayAuthority{}, ErrForbidden
	}
	host := strings.ToLower(request.Host)
	if !stringAllowed(policy.AllowedHosts, host) {
		return GatewayAuthority{}, ErrForbidden
	}
	switch policy.Mode {
	case GatewayDirectTLS:
		if !request.TLS || request.Scheme != "https" || request.ProxyID != "" || request.ForwardedHost != "" || request.ForwardedScheme != "" {
			return GatewayAuthority{}, ErrForbidden
		}
		return GatewayAuthority{Mode: policy.Mode, Host: host, Scheme: "https", Route: request.Route}, nil
	case GatewayTrustedProxy:
		if !request.TLS || request.Scheme != "https" || !stringAllowed(policy.TrustedProxyIDs, request.ProxyID) ||
			strings.ToLower(request.ForwardedHost) != host || request.ForwardedScheme != "https" {
			return GatewayAuthority{}, ErrForbidden
		}
		return GatewayAuthority{Mode: policy.Mode, GatewayID: request.ProxyID, Host: host, Scheme: "https", Route: request.Route}, nil
	case GatewayEvaluationLoopback:
		if !request.RemoteAddress.IsLoopback() || request.ProxyID != "" || request.ForwardedHost != "" || request.ForwardedScheme != "" ||
			(request.Scheme != "http" && request.Scheme != "https") || (request.Scheme == "https") != request.TLS {
			return GatewayAuthority{}, ErrForbidden
		}
		return GatewayAuthority{Mode: policy.Mode, Host: host, Scheme: request.Scheme, Route: request.Route}, nil
	default:
		return GatewayAuthority{}, ErrForbidden
	}
}

func validHost(value string) bool {
	if len(value) < 1 || len(value) > 255 || strings.ContainsAny(value, "\x00\r\n/\\@") {
		return false
	}
	parsed, err := url.Parse("https://" + value)
	return err == nil && parsed.Host == value && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == ""
}

func validRouteClass(route RouteClass) bool {
	return route == RouteBrowser || route == RouteMachine || route == RouteWorkload
}

func stringAllowed(sortedValues []string, value string) bool {
	index := sort.SearchStrings(sortedValues, value)
	return index < len(sortedValues) && sortedValues[index] == value
}

func routeAllowed(sortedValues []RouteClass, value RouteClass) bool {
	index := sort.Search(len(sortedValues), func(index int) bool { return sortedValues[index] >= value })
	return index < len(sortedValues) && sortedValues[index] == value
}
