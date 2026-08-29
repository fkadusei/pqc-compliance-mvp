package webapp

import (
	"context"
	"net/http"
	"strings"
	"time"
)

type ReadyFunc func(context.Context) bool

type Handler struct {
	bff    http.Handler
	static http.Handler
	ready  ReadyFunc
}

func New(bff, static http.Handler, ready ReadyFunc) (*Handler, error) {
	if bff == nil || static == nil || ready == nil {
		return nil, errInvalidComposition
	}
	return &Handler{bff: bff, static: static, ready: ready}, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/livez" || request.URL.Path == "/readyz" {
		handler.probe(writer, request)
		return
	}
	if request.URL.Path == "/auth" || strings.HasPrefix(request.URL.Path, "/auth/") ||
		request.URL.Path == "/admin" || strings.HasPrefix(request.URL.Path, "/admin/") ||
		request.URL.Path == "/v1" || strings.HasPrefix(request.URL.Path, "/v1/") {
		handler.bff.ServeHTTP(writer, request)
		return
	}
	handler.static.ServeHTTP(writer, request)
}

func (handler *Handler) probe(writer http.ResponseWriter, request *http.Request) {
	setBrowserHeaders(writer.Header())
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	if request.Method != http.MethodGet || request.URL.RawQuery != "" || request.ContentLength > 0 {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write([]byte(`{"status":"invalid"}`))
		return
	}
	healthy := true
	if request.URL.Path == "/readyz" {
		ctx, cancel := context.WithTimeout(request.Context(), time.Second)
		defer cancel()
		healthy = handler.ready(ctx)
	}
	if !healthy {
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte(`{"status":"unavailable"}`))
		return
	}
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte(`{"status":"ok"}`))
}

type compositionError string

func (value compositionError) Error() string { return string(value) }

const errInvalidComposition = compositionError("web composition: dependencies are required")
