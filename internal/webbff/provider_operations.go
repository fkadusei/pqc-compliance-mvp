package webbff

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	MinimumProductionProviderRequestTimeout = 2 * time.Second
	MaximumProductionProviderRequestTimeout = 30 * time.Second
)

type ProductionProviderBoundaryConfig struct {
	PrivateOrigin  string
	OrganizationID string
	RequestTimeout time.Duration
}

// ProductionProviderBoundary applies one deployment-owned deadline and one
// authenticated distributed admission decision before private provider APIs.
// It opens no listener and does not make a network route private.
type ProductionProviderBoundary struct {
	config     ProductionProviderBoundaryConfig
	transport  *ProviderManagementHandler
	admission  providermanagement.ProviderIngressAdmission
	descriptor webaccess.AdapterDescriptor
	next       http.Handler
	now        func() time.Time
}

func NewProductionProviderBoundary(config ProductionProviderBoundaryConfig,
	admission providermanagement.ProviderIngressAdmission, next http.Handler,
	now func() time.Time) (*ProductionProviderBoundary, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" ||
		origin.RawQuery != "" || origin.Fragment != "" || webaccess.ValidateOrganizationID(config.OrganizationID) != nil ||
		config.RequestTimeout < MinimumProductionProviderRequestTimeout || config.RequestTimeout > MaximumProductionProviderRequestTimeout ||
		providerIngressAdmissionIsNil(admission) || next == nil || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	descriptor := admission.Descriptor()
	if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Class != webaccess.ClassProduction {
		return nil, webaccess.ErrUnavailable
	}
	transport := &ProviderManagementHandler{config: ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: config.PrivateOrigin, OrganizationID: config.OrganizationID, PrivateOnly: true, MaximumConcurrent: 1}}
	return &ProductionProviderBoundary{config: config, transport: transport, admission: admission,
		descriptor: descriptor, next: next, now: now}, nil
}

func (boundary *ProductionProviderBoundary) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	if boundary == nil || request == nil {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	if boundary.admission.Descriptor() != boundary.descriptor {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	operation, static, ok := classifyProductionProviderRequest(request)
	if !ok {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	transportRequest := request
	if static {
		transportRequest = request.Clone(request.Context())
		transportRequest.URL.RawQuery = ""
	}
	if !boundary.transport.validTransport(transportRequest) || (!static && request.Method == http.MethodPost &&
		(len(request.Header.Values("Origin")) != 1 || request.Header.Get("Origin") != boundary.config.PrivateOrigin ||
			request.Header.Get("Sec-Fetch-Site") != "same-origin")) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	deadline := time.Now().Add(boundary.config.RequestTimeout)
	controller := http.NewResponseController(writer)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(request.Context(), boundary.config.RequestTimeout)
	defer cancel()
	if static {
		boundary.next.ServeHTTP(writer, request.WithContext(ctx))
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
	at := boundary.now().UTC().Truncate(time.Second)
	decision, err := boundary.admission.AdmitProviderIngress(ctx, session, operation, at)
	if err != nil || providermanagement.ValidateIngressDecision(decision) != nil {
		if err == providermanagement.ErrForbidden {
			writeError(writer, http.StatusUnauthorized, "unauthenticated")
			return
		}
		writeError(writer, http.StatusServiceUnavailable, "provider_management_unavailable")
		return
	}
	if !decision.Allowed {
		writer.Header().Set("Retry-After", strconv.FormatInt(int64(decision.RetryAfter/time.Second), 10))
		writeError(writer, http.StatusTooManyRequests, "provider_management_unavailable")
		return
	}
	boundary.next.ServeHTTP(writer, request.WithContext(ctx))
}

func classifyProductionProviderRequest(request *http.Request) (providermanagement.IngressOperation, bool, bool) {
	if request.Method == http.MethodGet && (request.URL.Path == "/admin/provider-test/callback" ||
		request.URL.Path == "/admin/provider-test/callback.js") {
		return "", true, true
	}
	if request.URL.RawQuery != "" && request.Method != http.MethodGet {
		return "", false, false
	}
	switch request.URL.Path {
	case "/admin/api/identity-providers/test/start":
		return providermanagement.IngressProviderTestStart, false, request.Method == http.MethodPost
	case "/admin/api/identity-providers/test/complete":
		return providermanagement.IngressProviderTestSave, false, request.Method == http.MethodPost
	case "/admin/api/identity-providers/test/directory":
		return providermanagement.IngressDirectoryTest, false, request.Method == http.MethodPost
	case providerPolicyPath, providerPolicyProposalsPath, providerPolicyHistoryPath:
		if request.Method == http.MethodGet {
			return providermanagement.IngressPolicyRead, false, true
		}
		return providermanagement.IngressPolicyMutation, false, request.Method == http.MethodPost
	case providerPolicyApprovePath, providerPolicyApplyPath, providerPolicyWithdrawPath, providerPolicyInitializePath:
		return providermanagement.IngressPolicyMutation, false, request.Method == http.MethodPost
	case "/admin/api/identity-providers", "/admin/api/identity-provider-binding":
		return providermanagement.IngressProviderRead, false, request.Method == http.MethodGet
	}
	if strings.HasPrefix(request.URL.Path, "/admin/api/identity-provider-runtime/") ||
		strings.HasPrefix(request.URL.Path, "/admin/api/identity-providers/") {
		if request.Method == http.MethodGet {
			return providermanagement.IngressProviderRead, false, true
		}
		if request.Method == http.MethodPost && (strings.Contains(request.URL.Path, "/confirm/") ||
			strings.Contains(request.URL.Path, "/execute/")) {
			return providermanagement.IngressProviderMutation, false, true
		}
	}
	return "", false, false
}

// IsProductionProviderPath identifies every private provider-management path
// that must pass through ProductionProviderBoundary before dispatch. It grants
// no route or operation authority by itself.
func IsProductionProviderPath(value string) bool {
	if value == "/admin/provider-test/callback" || value == "/admin/provider-test/callback.js" ||
		value == providerPolicyPath || value == providerPolicyProposalsPath || value == providerPolicyHistoryPath ||
		value == providerPolicyApprovePath || value == providerPolicyApplyPath || value == providerPolicyWithdrawPath ||
		value == providerPolicyInitializePath || value == "/admin/api/identity-provider-binding" {
		return true
	}
	return value == "/admin/api/identity-providers" || strings.HasPrefix(value, "/admin/api/identity-providers/") ||
		strings.HasPrefix(value, "/admin/api/identity-provider-runtime/")
}

func (boundary *ProductionProviderBoundary) MatchesPrivateAuthority(origin, organizationID string) bool {
	return boundary != nil && boundary.config.PrivateOrigin == origin &&
		boundary.config.OrganizationID == organizationID && boundary.descriptor.Class == webaccess.ClassProduction
}

func providerIngressAdmissionIsNil(admission providermanagement.ProviderIngressAdmission) bool {
	if admission == nil {
		return true
	}
	value := reflect.ValueOf(admission)
	return !value.IsValid() || ((value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface ||
		value.Kind() == reflect.Map || value.Kind() == reflect.Slice || value.Kind() == reflect.Func ||
		value.Kind() == reflect.Chan) && value.IsNil())
}
