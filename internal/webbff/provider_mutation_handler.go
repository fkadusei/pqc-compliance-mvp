package webbff

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type ProviderMutationWorkflow interface {
	ProviderOrganizationID() string
	IssueProviderConfirmation(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (webaccess.OpaqueValue, time.Time, error)
	ExecuteProviderConfirmation(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Result, error)
}
type ProviderMutationHandler struct {
	boundary *ProviderManagementHandler
	workflow ProviderMutationWorkflow
	now      func() time.Time
	slots    chan struct{}
}

func NewProviderMutationHandler(config ProviderManagementHandlerConfig, workflow ProviderMutationWorkflow, now func() time.Time) (*ProviderMutationHandler, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || config.SchemaVersion != ProviderManagementHandlerSchemaVersion || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || !config.PrivateOnly || config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 || workflow == nil || workflow.ProviderOrganizationID() != config.OrganizationID || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProviderMutationHandler{boundary: &ProviderManagementHandler{config: config}, workflow: workflow, now: now, slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

// NewPrivateProviderMutationMux creates an isolated private route set.
// It does not accept a public mux or open a listener.
func NewPrivateProviderMutationMux(handler *ProviderMutationHandler) (*http.ServeMux, error) {
	if handler == nil {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	for _, operation := range []string{"confirm", "execute"} {
		for _, action := range []string{"create", "test", "enable", "rollback"} {
			mux.Handle("/admin/api/identity-providers/"+operation+"/"+action, handler)
		}
	}
	return mux, nil
}

// NewPrivateProviderAPIMux combines the read and write contracts only when
// their tenant and direct private origin agree. It never accepts a public mux.
func NewPrivateProviderAPIMux(read *ProviderManagementHandler, mutations *ProviderMutationHandler) (*http.ServeMux, error) {
	return newPrivateProviderAPIMux(read, mutations, nil)
}

func NewPrivateProviderAPIMuxWithPolicy(read *ProviderManagementHandler, mutations *ProviderMutationHandler,
	policy *ProviderPolicyHandler) (*http.ServeMux, error) {
	if policy == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return newPrivateProviderAPIMux(read, mutations, policy)
}

func newPrivateProviderAPIMux(read *ProviderManagementHandler, mutations *ProviderMutationHandler,
	policy *ProviderPolicyHandler) (*http.ServeMux, error) {
	if read == nil || mutations == nil || !read.config.PrivateOnly || read.config.PrivateOrigin != mutations.boundary.config.PrivateOrigin || read.config.OrganizationID != mutations.boundary.config.OrganizationID {
		return nil, webaccess.ErrInvalidContract
	}
	if policy != nil && (policy.boundary.config.PrivateOrigin != read.config.PrivateOrigin ||
		policy.boundary.config.OrganizationID != read.config.OrganizationID) {
		return nil, webaccess.ErrInvalidContract
	}
	mux, err := NewPrivateProviderMutationMux(mutations)
	if err != nil {
		return nil, err
	}
	mux.Handle("/admin/api/identity-providers", read)
	mux.Handle("/admin/api/identity-providers/", read)
	if read.runtime != nil {
		mux.Handle("/admin/api/identity-provider-runtime/", read)
	}
	if read.binding != nil {
		mux.Handle("/admin/api/identity-provider-binding", read)
	}
	if policy != nil {
		for _, route := range []string{providerPolicyPath, providerPolicyProposalsPath, providerPolicyHistoryPath,
			providerPolicyApprovePath, providerPolicyApplyPath, providerPolicyWithdrawPath, providerPolicyInitializePath} {
			mux.Handle(route, policy)
		}
	}
	return mux, nil
}

func (handler *ProviderMutationHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || !handler.boundary.validTransport(request) || request.Method != http.MethodPost || request.URL.RawQuery != "" ||
		len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != handler.boundary.config.PrivateOrigin || request.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		len(request.Header.Values("Content-Type")) != 1 || request.Header.Get("Content-Type") != "application/json" || len(request.Header.Values("Content-Encoding")) != 0 ||
		len(request.TransferEncoding) > 0 || request.ContentLength > providermanagement.MaximumRequestBytes || request.Body == nil {
		writeError(writer, 400, "invalid_request")
		return
	}
	parts := strings.Split(strings.TrimPrefix(request.URL.Path, "/admin/api/identity-providers/"), "/")
	if len(parts) != 2 || (parts[0] != "confirm" && parts[0] != "execute") {
		writeError(writer, 404, "not_found")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writeError(writer, 429, "provider_management_unavailable")
		return
	}
	sessionCookie, err := exactCookie(request, sessionCookieName)
	if err != nil {
		writeError(writer, 401, "unauthenticated")
		return
	}
	csrfCookie, err := exactCookie(request, csrfCookieName)
	if err != nil || len(request.Header.Values("X-CSRF-Token")) != 1 {
		writeError(writer, 401, "unauthenticated")
		return
	}
	session, err := webaccess.ParseOpaqueValue(sessionCookie.Value)
	if err != nil {
		writeError(writer, 401, "unauthenticated")
		return
	}
	csrf, err := webaccess.ParseOpaqueValue(csrfCookie.Value)
	if err != nil {
		writeError(writer, 401, "unauthenticated")
		return
	}
	headerCSRF, err := webaccess.ParseOpaqueValue(request.Header.Get("X-CSRF-Token"))
	digest, _ := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF)
	if err != nil || !webaccess.MatchCorrelation(headerCSRF, digest) {
		writeError(writer, 401, "unauthenticated")
		return
	}
	var confirmation webaccess.OpaqueValue
	if parts[0] == "execute" {
		if len(request.Header.Values("X-Provider-Confirmation")) != 1 {
			writeError(writer, 400, "invalid_request")
			return
		}
		confirmation, err = webaccess.ParseOpaqueValue(request.Header.Get("X-Provider-Confirmation"))
		if err != nil {
			writeError(writer, 400, "invalid_request")
			return
		}
	} else if len(request.Header.Values("X-Provider-Confirmation")) != 0 {
		writeError(writer, 400, "invalid_request")
		return
	}
	controller := http.NewResponseController(writer)
	deadline := time.Now().Add(30 * time.Second)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		writeError(writer, 503, "provider_management_unavailable")
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	body, err := io.ReadAll(io.LimitReader(request.Body, providermanagement.MaximumRequestBytes+1))
	defer clear(body)
	if err != nil || len(body) > providermanagement.MaximumRequestBytes {
		writeError(writer, 400, "invalid_request")
		return
	}
	command, err := providermanagement.ParseBrowserCommand(parts[1], body)
	if err != nil {
		writeError(writer, 400, "invalid_request")
		return
	}
	at := handler.now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithDeadline(request.Context(), deadline)
	defer cancel()
	if parts[0] == "confirm" {
		value, expires, err := handler.workflow.IssueProviderConfirmation(ctx, session, csrf, command, at)
		if err != nil {
			providerMutationError(writer, err)
			return
		}
		if _, err := webaccess.ParseOpaqueValue(value.Reveal()); err != nil || !expires.After(at) || expires.After(at.Add(5*time.Minute)) {
			writeError(writer, 503, "provider_management_unavailable")
			return
		}
		writeProviderJSON(writer, 200, struct {
			SchemaVersion string    `json:"schema_version"`
			Confirmation  string    `json:"confirmation"`
			ExpiresAt     time.Time `json:"expires_at"`
		}{"1.0.0", value.Reveal(), expires})
		return
	}
	result, err := handler.workflow.ExecuteProviderConfirmation(ctx, session, csrf, confirmation, command, at)
	if err != nil {
		providerMutationError(writer, err)
		return
	}
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != handler.boundary.config.OrganizationID || result.Candidate.ProviderID != command.ProviderID() {
		writeError(writer, 503, "provider_management_unavailable")
		return
	}
	for _, candidate := range []*providermanagement.Candidate{result.ReplacedCandidate, result.RestoredCandidate} {
		if candidate != nil && (providermanagement.ValidateCandidate(*candidate) != nil || candidate.OrganizationID != handler.boundary.config.OrganizationID) {
			writeError(writer, 503, "provider_management_unavailable")
			return
		}
	}
	if result.Binding != nil && (providermanagement.ValidateBinding(*result.Binding) != nil || result.Binding.OrganizationID != handler.boundary.config.OrganizationID) {
		writeError(writer, 503, "provider_management_unavailable")
		return
	}
	writeProviderJSON(writer, 200, result)
}

func providerMutationError(writer http.ResponseWriter, err error) {
	switch err {
	case providermanagement.ErrForbidden:
		writeError(writer, 403, "forbidden")
	case providermanagement.ErrConflict:
		writeError(writer, 409, "conflict")
	case providermanagement.ErrInvalidContract:
		writeError(writer, 400, "invalid_request")
	default:
		writeError(writer, 503, "provider_management_unavailable")
	}
}
