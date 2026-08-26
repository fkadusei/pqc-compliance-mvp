package webaccess

import (
	"context"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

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
