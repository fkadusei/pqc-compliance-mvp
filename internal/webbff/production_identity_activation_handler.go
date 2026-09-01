package webbff

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	ProductionIdentityActivationHandlerSchemaVersion = "1.0.0"
	ProductionIdentityActivationPath                 = "/setup/production-identity/activate"
)

type ProductionIdentityActivationWorkflow interface {
	Descriptor() webaccess.AdapterDescriptor
	Activate(context.Context, string, webaccess.OpaqueValue, time.Time) (identityactivation.Result, error)
}

type ProductionIdentityActivationHandlerConfig struct {
	SchemaVersion     string
	PrivateOrigin     string
	OrganizationID    string
	PrivateOnly       bool
	MaximumConcurrent int
}

type ProductionIdentityActivationHandler struct {
	config   ProductionIdentityActivationHandlerConfig
	workflow ProductionIdentityActivationWorkflow
	now      func() time.Time
	slots    chan struct{}
}

func NewProductionIdentityActivationHandler(config ProductionIdentityActivationHandlerConfig,
	workflow ProductionIdentityActivationWorkflow, now func() time.Time) (*ProductionIdentityActivationHandler, error) {
	origin, err := url.Parse(config.PrivateOrigin)
	if err != nil || config.SchemaVersion != ProductionIdentityActivationHandlerSchemaVersion || origin.Scheme != "https" ||
		origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || !config.PrivateOnly || config.MaximumConcurrent < 1 ||
		config.MaximumConcurrent > localmanaged.MaximumConcurrentVerifications || workflow == nil || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	descriptor := workflow.Descriptor()
	if webaccess.ValidateAdapterDescriptor(descriptor) != nil || descriptor.Name != localmanaged.AdapterName ||
		descriptor.Class != webaccess.ClassProduction {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionIdentityActivationHandler{config: config, workflow: workflow, now: now,
		slots: make(chan struct{}, config.MaximumConcurrent)}, nil
}

func (handler *ProductionIdentityActivationHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(writer.Header())
	if request.Method != http.MethodPost || request.URL.Path != ProductionIdentityActivationPath {
		writeError(writer, http.StatusNotFound, "not_found")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "activation_unavailable")
		return
	}
	capability, ok := handler.consumeCapability(writer, request)
	if !ok {
		return
	}
	result, err := handler.workflow.Activate(request.Context(), handler.config.OrganizationID, capability, handler.canonicalNow())
	if err != nil || identityactivation.ValidateResult(result) != nil || result.Replayed ||
		result.OrganizationID != handler.config.OrganizationID {
		if errors.Is(err, identityactivation.ErrUnavailable) {
			writeError(writer, http.StatusServiceUnavailable, "activation_unavailable")
			return
		}
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (handler *ProductionIdentityActivationHandler) consumeCapability(writer http.ResponseWriter, request *http.Request) (webaccess.OpaqueValue, bool) {
	if request.URL.RawQuery != "" || request.ContentLength <= 0 || request.ContentLength > maximumLocalFormBytes ||
		request.Header.Get("Origin") != handler.config.PrivateOrigin ||
		(request.Header.Get("Sec-Fetch-Site") != "" && request.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return webaccess.OpaqueValue{}, false
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(parameters) != 0 {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return webaccess.OpaqueValue{}, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, maximumLocalFormBytes+1))
	if err != nil || len(body) == 0 || len(body) > maximumLocalFormBytes {
		zeroBytes(body)
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return webaccess.OpaqueValue{}, false
	}
	values, err := url.ParseQuery(string(body))
	zeroBytes(body)
	if err != nil || !exactForm(values, []string{"activation_token"}) {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return webaccess.OpaqueValue{}, false
	}
	raw := values.Get("activation_token")
	values.Set("activation_token", "")
	capability, err := webaccess.ParseOpaqueValue(raw)
	raw = ""
	if err != nil {
		writeError(writer, http.StatusUnauthorized, "authentication_failed")
		return webaccess.OpaqueValue{}, false
	}
	return capability, true
}

func (handler *ProductionIdentityActivationHandler) canonicalNow() time.Time {
	now := handler.now()
	if now.Location() != time.UTC {
		return now.UTC()
	}
	return now
}

func NewPrivateProductionIdentityActivationMux(handler *ProductionIdentityActivationHandler) (http.Handler, error) {
	if handler == nil || !handler.config.PrivateOnly {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	mux.Handle(ProductionIdentityActivationPath, handler)
	return mux, nil
}
