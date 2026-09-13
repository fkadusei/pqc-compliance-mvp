package webbff

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/directorytestflow"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type DirectoryProviderTestWorkflow interface {
	ProviderOrganizationID() string
	DeploymentMode() webaccess.DeploymentMode
	Test(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue,
		providermanagement.BrowserCommand, string, *directory.Password, string) (providermanagement.Result, error)
}

type DirectoryProviderTestHandler struct {
	boundary *ProviderManagementHandler
	flow     DirectoryProviderTestWorkflow
	slots    chan struct{}
}

func NewDirectoryProviderTestHandler(config ProviderManagementHandlerConfig, flow DirectoryProviderTestWorkflow) (*DirectoryProviderTestHandler, error) {
	return NewEvaluationDirectoryProviderTestHandler(config, flow)
}

func NewEvaluationDirectoryProviderTestHandler(config ProviderManagementHandlerConfig, flow DirectoryProviderTestWorkflow) (*DirectoryProviderTestHandler, error) {
	return newDirectoryProviderTestHandler(webaccess.ModeEvaluation, config, flow)
}

func NewProductionDirectoryProviderTestHandler(config ProviderManagementHandlerConfig, flow DirectoryProviderTestWorkflow) (*DirectoryProviderTestHandler, error) {
	return newDirectoryProviderTestHandler(webaccess.ModeProduction, config, flow)
}

func newDirectoryProviderTestHandler(mode webaccess.DeploymentMode, config ProviderManagementHandlerConfig, flow DirectoryProviderTestWorkflow) (*DirectoryProviderTestHandler, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || config.SchemaVersion != ProviderManagementHandlerSchemaVersion || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || !config.PrivateOnly ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 ||
		flow == nil || flow.DeploymentMode() != mode || flow.ProviderOrganizationID() != config.OrganizationID ||
		(mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) {
		return nil, webaccess.ErrInvalidContract
	}
	return &DirectoryProviderTestHandler{boundary: &ProviderManagementHandler{config: config}, flow: flow,
		slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

func NewPrivateDirectoryProviderTestMux(handler *DirectoryProviderTestHandler) (*http.ServeMux, error) {
	if handler == nil {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	mux.Handle("/admin/api/identity-providers/test/directory", handler)
	return mux, nil
}

func (handler *DirectoryProviderTestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	if handler == nil || !handler.boundary.validTransport(request) || request.Method != http.MethodPost ||
		request.URL.Path != "/admin/api/identity-providers/test/directory" || request.URL.RawQuery != "" ||
		len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != handler.boundary.config.PrivateOrigin ||
		request.Header.Get("Sec-Fetch-Site") != "same-origin" || len(request.Header.Values("Content-Type")) != 1 ||
		request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(request.Header.Values("Content-Encoding")) != 0 ||
		len(request.TransferEncoding) > 0 || request.ContentLength > directorytestflow.MaximumFormBytes || request.Body == nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writeError(writer, http.StatusTooManyRequests, "provider_management_unavailable")
		return
	}
	sessionCookie, sessionErr := exactCookie(request, sessionCookieName)
	csrfCookie, csrfErr := exactCookie(request, csrfCookieName)
	if sessionErr != nil || csrfErr != nil || len(request.Header.Values("X-CSRF-Token")) != 1 ||
		len(request.Header.Values("X-Provider-Confirmation")) != 1 {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	session, sessionErr := webaccess.ParseOpaqueValue(sessionCookie.Value)
	csrf, csrfErr := webaccess.ParseOpaqueValue(csrfCookie.Value)
	headerCSRF, headerErr := webaccess.ParseOpaqueValue(request.Header.Get("X-CSRF-Token"))
	confirmation, confirmationErr := webaccess.ParseOpaqueValue(request.Header.Get("X-Provider-Confirmation"))
	csrfDigest, _ := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil || headerErr != nil || confirmationErr != nil || !webaccess.MatchCorrelation(headerCSRF, csrfDigest) {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	sourceDigest, err := directoryTestSource(request.RemoteAddr)
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	controller := http.NewResponseController(writer)
	deadline := time.Now().Add(30 * time.Second)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	body, err := io.ReadAll(io.LimitReader(request.Body, directorytestflow.MaximumFormBytes+1))
	defer clear(body)
	if err != nil || len(body) > directorytestflow.MaximumFormBytes {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	submission, err := directorytestflow.ParseSubmission(body)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	defer submission.Destroy()
	ctx, cancel := context.WithDeadline(request.Context(), deadline)
	defer cancel()
	result, err := handler.flow.Test(ctx, session, csrf, confirmation, submission.Command, submission.Login, submission.Password, sourceDigest)
	if err != nil {
		directoryProviderTestError(writer, err)
		return
	}
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != handler.flow.ProviderOrganizationID() ||
		result.Candidate.ProviderID != submission.Command.ProviderID() || result.Candidate.State != providermanagement.StateTested {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	writeProviderJSON(writer, http.StatusOK, result.Candidate)
}

func directoryProviderTestError(writer http.ResponseWriter, err error) {
	switch {
	case err == directorytestflow.ErrAuthenticationFailed:
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
	case err == providermanagement.ErrForbidden:
		writeError(writer, http.StatusForbidden, "forbidden")
	case err == providermanagement.ErrConflict:
		writeError(writer, http.StatusConflict, "conflict")
	case err == providermanagement.ErrInvalidContract:
		writeError(writer, http.StatusBadRequest, "invalid_request")
	default:
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
	}
}

func directoryTestSource(remoteAddress string) (string, error) {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "", webaccess.ErrUnauthenticated
	}
	return directory.DigestAuthenticationSource(address)
}
