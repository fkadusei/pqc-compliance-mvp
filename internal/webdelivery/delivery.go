// Package webdelivery provides the direct-TLS separated browser listener
// foundation. It does not construct identity providers, sessions, custody,
// gateways or application routes.
package webdelivery

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

const SchemaVersion = "1.0.0"

var listenerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type ListenerConfig struct {
	SchemaVersion      string
	ListenerID         string
	OrganizationID     string
	ListenAddress      string
	Origin             string
	Profile            identityprofile.Contract
	ReadHeaderTimeout  time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
	ShutdownTimeout    time.Duration
	MaximumHeaderBytes int
}

type Handlers struct {
	PublicUser       http.Handler
	PrivateAdmin     http.Handler
	PrivateProviders *webbff.ProductionProviderBoundary
}

type GatewayPeerConfig struct {
	SchemaVersion        string
	GatewayID            string
	SPIFFEID             string
	CertificateSHA384Hex []string
}

type GatewayPeers struct {
	PublicUser   GatewayPeerConfig
	PrivateAdmin GatewayPeerConfig
}

type Pair struct {
	publicConfig, privateConfig ListenerConfig
	publicTLS, privateTLS       *tls.Config
	publicServer, privateServer *http.Server
}

func NewPair(publicConfig, privateConfig ListenerConfig, handlers Handlers,
	publicTLS, privateTLS *tls.Config) (*Pair, error) {
	if validateListener(publicConfig, identityprofile.DeploymentProductionUser) != nil ||
		validateListener(privateConfig, identityprofile.DeploymentProductionAdmin) != nil ||
		publicConfig.OrganizationID != privateConfig.OrganizationID || publicConfig.ListenerID == privateConfig.ListenerID ||
		publicConfig.ListenAddress == privateConfig.ListenAddress || publicConfig.Origin == privateConfig.Origin ||
		handlerIsNil(handlers.PublicUser) || handlerIsNil(handlers.PrivateAdmin) || handlers.PrivateProviders == nil ||
		!handlers.PrivateProviders.MatchesPrivateAuthority(privateConfig.Origin, privateConfig.OrganizationID) ||
		validateTLS(publicTLS) != nil || validateTLS(privateTLS) != nil ||
		bytes.Equal(publicTLS.Certificates[0].Certificate[0], privateTLS.Certificates[0].Certificate[0]) {
		return nil, errors.New("web delivery: separated listener authority is invalid")
	}
	publicHandler := &planeHandler{origin: publicConfig.Origin, plane: identityprofile.PlaneUser, next: handlers.PublicUser}
	privateHandler := &planeHandler{origin: privateConfig.Origin, plane: identityprofile.PlaneAdministration,
		next: handlers.PrivateAdmin, providers: handlers.PrivateProviders}
	pair := &Pair{publicConfig: publicConfig, privateConfig: privateConfig,
		publicTLS: publicTLS.Clone(), privateTLS: privateTLS.Clone()}
	pair.publicServer = server(publicConfig, publicHandler)
	pair.privateServer = server(privateConfig, privateHandler)
	return pair, nil
}

// NewAuthenticatedGatewayPair creates the separated backend listeners used
// behind a deployment-owned gateway. Gateway identity is established by mTLS,
// never by a browser-controlled HTTP header.
func NewAuthenticatedGatewayPair(publicConfig, privateConfig ListenerConfig, handlers Handlers,
	publicTLS, privateTLS *tls.Config, peers GatewayPeers) (*Pair, error) {
	if validateListener(publicConfig, identityprofile.DeploymentProductionUser) != nil ||
		validateListener(privateConfig, identityprofile.DeploymentProductionAdmin) != nil ||
		publicConfig.OrganizationID != privateConfig.OrganizationID || publicConfig.ListenerID == privateConfig.ListenerID ||
		publicConfig.ListenAddress == privateConfig.ListenAddress || publicConfig.Origin == privateConfig.Origin ||
		handlerIsNil(handlers.PublicUser) || handlerIsNil(handlers.PrivateAdmin) || handlers.PrivateProviders == nil ||
		!handlers.PrivateProviders.MatchesPrivateAuthority(privateConfig.Origin, privateConfig.OrganizationID) ||
		validateGatewayTLS(publicTLS) != nil || validateGatewayTLS(privateTLS) != nil ||
		validateGatewayPeer(peers.PublicUser) != nil || validateGatewayPeer(peers.PrivateAdmin) != nil ||
		peers.PublicUser.GatewayID == peers.PrivateAdmin.GatewayID || peers.PublicUser.SPIFFEID == peers.PrivateAdmin.SPIFFEID ||
		fingerprintsOverlap(peers.PublicUser.CertificateSHA384Hex, peers.PrivateAdmin.CertificateSHA384Hex) ||
		bytes.Equal(publicTLS.Certificates[0].Certificate[0], privateTLS.Certificates[0].Certificate[0]) {
		return nil, errors.New("web delivery: authenticated gateway authority is invalid")
	}
	publicPeer := copyGatewayPeer(peers.PublicUser)
	privatePeer := copyGatewayPeer(peers.PrivateAdmin)
	publicHandler := &planeHandler{origin: publicConfig.Origin, plane: identityprofile.PlaneUser,
		next: handlers.PublicUser, gateway: &publicPeer}
	privateHandler := &planeHandler{origin: privateConfig.Origin, plane: identityprofile.PlaneAdministration,
		next: handlers.PrivateAdmin, providers: handlers.PrivateProviders, gateway: &privatePeer}
	pair := &Pair{publicConfig: publicConfig, privateConfig: privateConfig,
		publicTLS: cloneGatewayTLS(publicTLS), privateTLS: cloneGatewayTLS(privateTLS)}
	pair.publicServer = server(publicConfig, publicHandler)
	pair.privateServer = server(privateConfig, privateHandler)
	return pair, nil
}

func validateListener(config ListenerConfig, deployment identityprofile.DeploymentProfile) error {
	origin, originErr := url.Parse(config.Origin)
	host, port, addressErr := net.SplitHostPort(config.ListenAddress)
	portNumber, portErr := strconv.Atoi(port)
	routes, routesErr := identityprofile.AllowedRouteClasses(config.Profile)
	wantRoutes := []identityprofile.RouteClass{identityprofile.RouteUserRead}
	if deployment == identityprofile.DeploymentProductionAdmin {
		wantRoutes = []identityprofile.RouteClass{identityprofile.RouteAdminMutation, identityprofile.RouteAdminRead}
	}
	if config.SchemaVersion != SchemaVersion || !listenerIDPattern.MatchString(config.ListenerID) ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || addressErr != nil || portErr != nil || portNumber < 1 || portNumber > 65535 ||
		(host != "" && net.ParseIP(host) == nil) || originErr != nil || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		config.Profile.Deployment != deployment || config.Profile.Activation != identityprofile.ActivationProductionActive ||
		routesErr != nil || !reflect.DeepEqual(routes, wantRoutes) ||
		config.ReadHeaderTimeout < time.Second || config.ReadHeaderTimeout > 15*time.Second ||
		config.ReadTimeout < 2*time.Second || config.ReadTimeout > time.Minute ||
		config.WriteTimeout < 2*time.Second || config.WriteTimeout > time.Minute ||
		config.IdleTimeout < 10*time.Second || config.IdleTimeout > 2*time.Minute ||
		config.ShutdownTimeout < time.Second || config.ShutdownTimeout > 30*time.Second ||
		config.MaximumHeaderBytes < 8<<10 || config.MaximumHeaderBytes > 64<<10 {
		return errors.New("web delivery: listener configuration is invalid")
	}
	return nil
}

func validateTLS(config *tls.Config) error {
	if config == nil || config.MinVersion != tls.VersionTLS13 ||
		(config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) || config.ClientAuth != tls.NoClientCert ||
		len(config.Certificates) != 1 || len(config.Certificates[0].Certificate) == 0 ||
		len(config.NextProtos) != 2 || config.NextProtos[0] != "h2" || config.NextProtos[1] != "http/1.1" {
		return errors.New("web delivery: TLS profile is invalid")
	}
	return nil
}

func validateGatewayTLS(config *tls.Config) error {
	if config == nil || config.MinVersion != tls.VersionTLS13 ||
		(config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) || config.ClientAuth != tls.RequireAndVerifyClientCert ||
		config.ClientCAs == nil || len(config.ClientCAs.Subjects()) == 0 || len(config.Certificates) != 1 ||
		len(config.Certificates[0].Certificate) == 0 || len(config.NextProtos) != 2 ||
		config.NextProtos[0] != "h2" || config.NextProtos[1] != "http/1.1" || config.GetConfigForClient != nil ||
		config.GetCertificate != nil || config.VerifyPeerCertificate != nil || config.VerifyConnection != nil {
		return errors.New("web delivery: authenticated gateway TLS profile is invalid")
	}
	return nil
}

func cloneGatewayTLS(config *tls.Config) *tls.Config {
	clone := config.Clone()
	clone.ClientCAs = config.ClientCAs.Clone()
	return clone
}

func validateGatewayPeer(config GatewayPeerConfig) error {
	if config.SchemaVersion != SchemaVersion || !listenerIDPattern.MatchString(config.GatewayID) ||
		len(config.CertificateSHA384Hex) < 1 || len(config.CertificateSHA384Hex) > 2 ||
		!sort.StringsAreSorted(config.CertificateSHA384Hex) {
		return errors.New("web delivery: authenticated gateway peer is invalid")
	}
	for index, fingerprint := range config.CertificateSHA384Hex {
		if len(fingerprint) != 96 || (index > 0 && config.CertificateSHA384Hex[index-1] == fingerprint) {
			return errors.New("web delivery: authenticated gateway peer is invalid")
		}
		if decoded, decodeErr := hex.DecodeString(fingerprint); decodeErr != nil || len(decoded) != sha512.Size384 {
			return errors.New("web delivery: authenticated gateway peer is invalid")
		}
	}
	if webaccess.ValidateAuthenticatedGatewayTransport(webaccess.AuthenticatedGatewayTransport{SchemaVersion: webaccess.SchemaVersion,
		GatewayID: config.GatewayID, SPIFFEID: config.SPIFFEID,
		CertificateSHA384Hex: config.CertificateSHA384Hex[0]}) != nil {
		return errors.New("web delivery: authenticated gateway peer is invalid")
	}
	return nil
}

func copyGatewayPeer(config GatewayPeerConfig) GatewayPeerConfig {
	config.CertificateSHA384Hex = append([]string(nil), config.CertificateSHA384Hex...)
	return config
}

func fingerprintsOverlap(first, second []string) bool {
	for _, value := range first {
		index := sort.SearchStrings(second, value)
		if index < len(second) && second[index] == value {
			return true
		}
	}
	return false
}

func server(config ListenerConfig, handler http.Handler) *http.Server {
	return &http.Server{Addr: config.ListenAddress, Handler: handler,
		ReadHeaderTimeout: config.ReadHeaderTimeout, ReadTimeout: config.ReadTimeout, WriteTimeout: config.WriteTimeout,
		IdleTimeout: config.IdleTimeout, MaxHeaderBytes: config.MaximumHeaderBytes,
		ErrorLog: log.New(io.Discard, "", 0)}
}

func (pair *Pair) ListenAndServe(ctx context.Context) error {
	if pair == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("web delivery: listener runtime is unavailable")
	}
	publicListener, err := net.Listen("tcp", pair.publicConfig.ListenAddress)
	if err != nil {
		return errors.New("web delivery: public listener unavailable")
	}
	privateListener, err := net.Listen("tcp", pair.privateConfig.ListenAddress)
	if err != nil {
		publicListener.Close()
		return errors.New("web delivery: private listener unavailable")
	}
	return pair.Serve(ctx, publicListener, privateListener)
}

func (pair *Pair) Serve(ctx context.Context, publicListener, privateListener net.Listener) error {
	if pair == nil || ctx == nil || ctx.Err() != nil || publicListener == nil || privateListener == nil ||
		publicListener.Addr().String() != pair.publicConfig.ListenAddress ||
		privateListener.Addr().String() != pair.privateConfig.ListenAddress ||
		publicListener.Addr().String() == privateListener.Addr().String() {
		return errors.New("web delivery: listener runtime is unavailable")
	}
	publicTLS := tls.NewListener(publicListener, pair.publicTLS.Clone())
	privateTLS := tls.NewListener(privateListener, pair.privateTLS.Clone())
	type outcome struct {
		plane string
		err   error
	}
	results := make(chan outcome, 2)
	go func() { results <- outcome{"public", pair.publicServer.Serve(publicTLS)} }()
	go func() { results <- outcome{"private", pair.privateServer.Serve(privateTLS)} }()
	select {
	case <-ctx.Done():
		return pair.shutdown()
	case result := <-results:
		_ = pair.shutdown()
		if errors.Is(result.err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("web delivery: " + result.plane + " listener stopped")
	}
}

func (pair *Pair) shutdown() error {
	timeout := pair.publicConfig.ShutdownTimeout
	if pair.privateConfig.ShutdownTimeout < timeout {
		timeout = pair.privateConfig.ShutdownTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	publicErr := pair.publicServer.Shutdown(ctx)
	privateErr := pair.privateServer.Shutdown(ctx)
	if publicErr != nil || privateErr != nil {
		_ = pair.publicServer.Close()
		_ = pair.privateServer.Close()
		return errors.New("web delivery: listener shutdown failed")
	}
	return nil
}

type planeHandler struct {
	origin    string
	plane     identityprofile.AccessPlane
	next      http.Handler
	providers *webbff.ProductionProviderBoundary
	gateway   *GatewayPeerConfig
}

func (handler *planeHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setClosedHeaders(writer.Header())
	if handler == nil || request == nil || request.URL == nil || request.TLS == nil ||
		request.URL.RawPath != "" || request.URL.Path != path.Clean(request.URL.Path) || len(request.URL.Path) > 180 ||
		!exactHost(request, handler.origin) || crossPlaneCookie(request, handler.plane) {
		writeClosed(writer, http.StatusBadRequest)
		return
	}
	if handler.gateway == nil {
		if hasAuthorityHeaders(request) {
			writeClosed(writer, http.StatusBadRequest)
			return
		}
	} else {
		authority, err := authenticateGatewayRequest(request, *handler.gateway, handler.origin)
		if err != nil {
			writeClosed(writer, http.StatusBadRequest)
			return
		}
		ctx, err := webaccess.WithAuthenticatedGatewayTransport(request.Context(), authority)
		if err != nil {
			writeClosed(writer, http.StatusBadRequest)
			return
		}
		request = request.WithContext(ctx)
	}
	if handler.plane == identityprofile.PlaneUser {
		if strings.HasPrefix(request.URL.Path, "/admin") || strings.HasPrefix(request.URL.Path, "/auth/local/") {
			writeClosed(writer, http.StatusNotFound)
			return
		}
		handler.next.ServeHTTP(writer, request)
		return
	}
	if handler.plane != identityprofile.PlaneAdministration || strings.HasPrefix(request.URL.Path, "/v1/") ||
		request.URL.Path == "/v1" || request.URL.Path == "/auth/ldap/login" {
		writeClosed(writer, http.StatusNotFound)
		return
	}
	if webbff.IsProductionProviderPath(request.URL.Path) {
		handler.providers.ServeHTTP(writer, request)
		return
	}
	handler.next.ServeHTTP(writer, request)
}

func authenticateGatewayRequest(request *http.Request, config GatewayPeerConfig, rawOrigin string) (webaccess.AuthenticatedGatewayTransport, error) {
	if validateGatewayPeer(config) != nil || request == nil || request.TLS == nil || len(request.TLS.VerifiedChains) == 0 ||
		len(request.TLS.PeerCertificates) == 0 || hasGatewayForbiddenHeaders(request) {
		return webaccess.AuthenticatedGatewayTransport{}, errors.New("web delivery: gateway request denied")
	}
	origin, err := url.Parse(rawOrigin)
	if err != nil || len(request.Header.Values("X-Forwarded-Host")) != 1 ||
		len(request.Header.Values("X-Forwarded-Proto")) != 1 || request.Header.Get("X-Forwarded-Host") != origin.Host ||
		request.Header.Get("X-Forwarded-Proto") != "https" {
		return webaccess.AuthenticatedGatewayTransport{}, errors.New("web delivery: gateway request denied")
	}
	leaf := request.TLS.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != config.SPIFFEID ||
		len(leaf.Raw) == 0 || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		!gatewayClientUsage(leaf) || !gatewayLeafWasVerified(request.TLS.VerifiedChains, leaf) {
		return webaccess.AuthenticatedGatewayTransport{}, errors.New("web delivery: gateway request denied")
	}
	digest := sha512.Sum384(leaf.Raw)
	fingerprint := hex.EncodeToString(digest[:])
	if index := sort.SearchStrings(config.CertificateSHA384Hex, fingerprint); index >= len(config.CertificateSHA384Hex) ||
		config.CertificateSHA384Hex[index] != fingerprint {
		return webaccess.AuthenticatedGatewayTransport{}, errors.New("web delivery: gateway request denied")
	}
	return webaccess.AuthenticatedGatewayTransport{SchemaVersion: webaccess.SchemaVersion, GatewayID: config.GatewayID,
		SPIFFEID: config.SPIFFEID, CertificateSHA384Hex: fingerprint}, nil
}

func gatewayLeafWasVerified(chains [][]*x509.Certificate, leaf *x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(leaf) {
			return true
		}
	}
	return false
}

func gatewayClientUsage(certificate *x509.Certificate) bool {
	return certificate != nil && len(certificate.ExtKeyUsage) == 1 && certificate.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth &&
		len(certificate.UnknownExtKeyUsage) == 0
}

func hasGatewayForbiddenHeaders(request *http.Request) bool {
	for name := range request.Header {
		lower := strings.ToLower(name)
		if lower == "x-forwarded-host" || lower == "x-forwarded-proto" {
			continue
		}
		if lower == "authorization" || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "x-real-ip" || lower == "x-organization-id" || lower == "x-user-id" || lower == "x-roles" ||
			strings.HasPrefix(lower, "x-pqcscan-identity") {
			return true
		}
	}
	return false
}

func exactHost(request *http.Request, rawOrigin string) bool {
	origin, err := url.Parse(rawOrigin)
	return err == nil && request.Host == origin.Host &&
		(request.URL.Scheme == "" || request.URL.Scheme == "https") &&
		(request.URL.Host == "" || request.URL.Host == origin.Host)
}

func hasAuthorityHeaders(request *http.Request) bool {
	for name := range request.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "x-real-ip" || lower == "x-organization-id" || lower == "x-user-id" || lower == "x-roles" ||
			strings.HasPrefix(lower, "x-pqcscan-identity") {
			return true
		}
	}
	return false
}

func crossPlaneCookie(request *http.Request, plane identityprofile.AccessPlane) bool {
	for _, header := range request.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			name, _, found := strings.Cut(strings.TrimSpace(part), "=")
			if !found {
				continue
			}
			if plane == identityprofile.PlaneUser && (name == "__Host-pqcscan-session" || name == "__Host-pqcscan-csrf" ||
				name == "__Host-pqcscan-login" || name == "__Host-pqcscan-local-form" ||
				strings.HasPrefix(name, "__Host-pqcscan-admin-directory-")) {
				return true
			}
			if plane == identityprofile.PlaneAdministration && (strings.HasPrefix(name, "__Host-pqcscan-user-") ||
				strings.HasPrefix(name, "__Host-pqcscan-user-directory-")) {
				return true
			}
		}
	}
	return false
}

func setClosedHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
}

func writeClosed(writer http.ResponseWriter, status int) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, `{"error":{"code":"request_unavailable","message":"the request could not be completed"}}`)
}

func handlerIsNil(handler http.Handler) bool {
	if handler == nil {
		return true
	}
	value := reflect.ValueOf(handler)
	return !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
		value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
		value.Kind() == reflect.Chan) && value.IsNil())
}
