package webbff

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProviderManagementHandlerSchemaVersion = "1.0.0"

var providerReadID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

type ProviderReadAuthority interface {
	AuthorizeProviderRead(context.Context, webaccess.OpaqueValue, time.Time) (providermanagement.Authority, error)
}

type ProviderReader interface {
	List(context.Context, providermanagement.Authority, identityprofile.AccessPlane) ([]providermanagement.Candidate, error)
	Get(context.Context, providermanagement.Authority, string) (providermanagement.Candidate, error)
}

type ProviderBindingReader interface {
	Read(context.Context, providermanagement.Authority, identityprofile.AccessPlane) (providermanagement.BindingState, error)
}

type ProviderRuntimeStatusReader interface {
	ReadProviderRuntimeStatus(context.Context, providermanagement.Authority, providermanagement.Candidate, time.Time) (providermanagement.RuntimeCapabilityStatus, error)
}

type ProviderManagementHandlerConfig struct {
	SchemaVersion     string
	PrivateOrigin     string
	OrganizationID    string
	PrivateOnly       bool
	MaximumConcurrent int
}

type ProviderManagementHandler struct {
	config    ProviderManagementHandlerConfig
	authority ProviderReadAuthority
	reader    ProviderReader
	binding   ProviderBindingReader
	runtime   ProviderRuntimeStatusReader
	now       func() time.Time
	slots     chan struct{}
}

func NewProviderManagementHandler(config ProviderManagementHandlerConfig, authority ProviderReadAuthority,
	reader ProviderReader, now func() time.Time) (*ProviderManagementHandler, error) {
	return newProviderManagementHandler(config, authority, reader, nil, nil, now)
}

func NewProviderManagementHandlerWithBinding(config ProviderManagementHandlerConfig, authority ProviderReadAuthority,
	reader ProviderReader, binding ProviderBindingReader, now func() time.Time) (*ProviderManagementHandler, error) {
	if binding == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return newProviderManagementHandler(config, authority, reader, binding, nil, now)
}

func NewProviderManagementHandlerWithBindingAndRuntime(config ProviderManagementHandlerConfig, authority ProviderReadAuthority,
	reader ProviderReader, binding ProviderBindingReader, runtime ProviderRuntimeStatusReader,
	now func() time.Time) (*ProviderManagementHandler, error) {
	if binding == nil || runtime == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return newProviderManagementHandler(config, authority, reader, binding, runtime, now)
}

func newProviderManagementHandler(config ProviderManagementHandlerConfig, authority ProviderReadAuthority,
	reader ProviderReader, binding ProviderBindingReader, runtime ProviderRuntimeStatusReader,
	now func() time.Time) (*ProviderManagementHandler, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || config.SchemaVersion != ProviderManagementHandlerSchemaVersion || origin.Scheme != "https" ||
		origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || !config.PrivateOnly ||
		config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 || authority == nil || reader == nil || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProviderManagementHandler{config: config, authority: authority, reader: reader, binding: binding, runtime: runtime, now: now,
		slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

func (handler *ProviderManagementHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || !handler.validTransport(request) || request.Method != http.MethodGet || administrationRequestDeclaresBody(request) ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") ||
		request.Header.Get("Origin") != "" && request.Header.Get("Origin") != handler.config.PrivateOrigin {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "provider_management_unavailable")
		return
	}
	cookie, err := exactCookie(request, sessionCookieName)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	session, err := webaccess.ParseOpaqueValue(cookie.Value)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	authority, err := handler.authority.AuthorizeProviderRead(request.Context(), session, handler.now().UTC().Truncate(time.Second))
	if err != nil || providermanagement.ValidateAuthority(authority) != nil ||
		authority.Principal.OrganizationID != handler.config.OrganizationID {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if administrationRequestHasBody(request) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if request.URL.Path == "/admin/api/identity-providers" {
		handler.list(writer, request, authority)
		return
	}
	if request.URL.Path == "/admin/api/identity-provider-binding" {
		handler.bindingState(writer, request, authority)
		return
	}
	const runtimePrefix = "/admin/api/identity-provider-runtime/"
	if strings.HasPrefix(request.URL.Path, runtimePrefix) {
		handler.runtimeStatus(writer, request, authority, strings.TrimPrefix(request.URL.Path, runtimePrefix))
		return
	}
	const prefix = "/admin/api/identity-providers/"
	if !strings.HasPrefix(request.URL.Path, prefix) {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	providerID := strings.TrimPrefix(request.URL.Path, prefix)
	if request.URL.RawQuery != "" || !providerReadID.MatchString(providerID) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	candidate, err := handler.reader.Get(request.Context(), authority, providerID)
	if err != nil || providermanagement.ValidateCandidate(candidate) != nil || candidate.OrganizationID != handler.config.OrganizationID || candidate.ProviderID != providerID {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	writeProviderJSON(writer, http.StatusOK, candidate)
}

func (handler *ProviderManagementHandler) runtimeStatus(writer http.ResponseWriter, request *http.Request,
	authority providermanagement.Authority, providerID string) {
	if handler.runtime == nil {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	if request.URL.RawQuery != "" || !providerReadID.MatchString(providerID) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	candidate, err := handler.reader.Get(request.Context(), authority, providerID)
	if err != nil || providermanagement.ValidateCandidate(candidate) != nil ||
		candidate.OrganizationID != handler.config.OrganizationID || candidate.ProviderID != providerID {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	status, err := handler.runtime.ReadProviderRuntimeStatus(request.Context(), authority, candidate, authority.RequestedAt)
	if err != nil || providermanagement.ValidateRuntimeCapabilityStatusForCandidate(status, candidate, authority.RequestedAt) != nil {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	writeProviderJSON(writer, http.StatusOK, status)
}

func (handler *ProviderManagementHandler) bindingState(writer http.ResponseWriter, request *http.Request,
	authority providermanagement.Authority) {
	if handler.binding == nil {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	plane, ok := providerReadPlane(request.URL.RawQuery)
	if !ok {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	state, err := handler.binding.Read(request.Context(), authority, plane)
	if err != nil || providermanagement.ValidateBindingState(state) != nil ||
		state.OrganizationID != handler.config.OrganizationID || state.Plane != plane ||
		state.ObservedAt != authority.RequestedAt {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	writeProviderJSON(writer, http.StatusOK, state)
}

func (handler *ProviderManagementHandler) list(writer http.ResponseWriter, request *http.Request,
	authority providermanagement.Authority) {
	plane, ok := providerReadPlane(request.URL.RawQuery)
	if !ok {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	candidates, err := handler.reader.List(request.Context(), authority, plane)
	if err != nil || len(candidates) > 64 {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	for i, candidate := range candidates {
		if providermanagement.ValidateCandidate(candidate) != nil || candidate.OrganizationID != handler.config.OrganizationID ||
			candidate.Plane != plane || (i > 0 && candidates[i-1].ProviderID >= candidate.ProviderID) {
			writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
			return
		}
	}
	if candidates == nil {
		candidates = []providermanagement.Candidate{}
	}
	writeProviderJSON(writer, http.StatusOK, struct {
		SchemaVersion string                         `json:"schema_version"`
		Candidates    []providermanagement.Candidate `json:"candidates"`
	}{providermanagement.SchemaVersion, candidates})
}

func providerReadPlane(rawQuery string) (identityprofile.AccessPlane, bool) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values) != 1 || len(values["plane"]) != 1 {
		return "", false
	}
	plane := identityprofile.AccessPlane(values.Get("plane"))
	return plane, plane == identityprofile.PlaneAdministration || plane == identityprofile.PlaneUser
}

// The direct private TLS profile does not trust proxy or caller identity headers.
func (handler *ProviderManagementHandler) validTransport(request *http.Request) bool {
	origin, _ := url.Parse(handler.config.PrivateOrigin)
	if request.TLS == nil || request.Host != origin.Host || request.URL == nil ||
		(request.URL.Scheme != "" && request.URL.Scheme != "https") ||
		(request.URL.Host != "" && request.URL.Host != origin.Host) ||
		request.URL.RawPath != "" || request.URL.Path != path.Clean(request.URL.Path) ||
		len(request.URL.Path) > 180 || len(request.URL.RawQuery) > 64 {
		return false
	}
	for name := range request.Header {
		lower := strings.ToLower(name)
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "authorization" || lower == "x-real-ip" || lower == "x-organization-id" ||
			lower == "x-user-id" || lower == "x-roles" || strings.HasPrefix(lower, "x-pqcscan-") {
			return false
		}
	}
	if len(request.Header.Values("Origin")) > 1 || len(request.Header.Values("Sec-Fetch-Site")) > 1 {
		return false
	}
	return true
}

func writeProviderJSON(writer http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "provider_management_unavailable")
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}

func NewPrivateProviderManagementMux(handler *ProviderManagementHandler) (http.Handler, error) {
	if handler == nil || !handler.config.PrivateOnly {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	mux.Handle("/admin/api/identity-providers", handler)
	mux.Handle("/admin/api/identity-providers/", handler)
	if handler.runtime != nil {
		mux.Handle("/admin/api/identity-provider-runtime/", handler)
	}
	if handler.binding != nil {
		mux.Handle("/admin/api/identity-provider-binding", handler)
	}
	return mux, nil
}
