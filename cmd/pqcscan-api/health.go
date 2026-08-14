package main

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

type databasePinger interface {
	PingContext(context.Context) error
}

type serviceHandler struct {
	api       http.Handler
	pinger    databasePinger
	mutex     sync.Mutex
	checkedAt time.Time
	ready     bool
}

func newServiceHandler(api http.Handler, pinger databasePinger) http.Handler {
	return &serviceHandler{api: api, pinger: pinger}
}

func (handler *serviceHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case "/healthz", "/livez":
		handler.probe(writer, request, true, "live")
	case "/readyz":
		ready := handler.databaseReady(request.Context())
		handler.probe(writer, request, ready, map[bool]string{true: "ready", false: "unavailable"}[ready])
	case "/metrics":
		handler.metrics(writer, request)
	default:
		handler.api.ServeHTTP(writer, request)
	}
}

func (handler *serviceHandler) probe(writer http.ResponseWriter, request *http.Request, healthy bool, status string) {
	if !allowProbeMethod(writer, request) {
		return
	}
	secureProbeHeaders(writer)
	writer.Header().Set("Content-Type", "application/json")
	if !healthy {
		writer.WriteHeader(http.StatusServiceUnavailable)
	}
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, `{"status":"`+status+`"}`+"\n")
	}
}

func (handler *serviceHandler) metrics(writer http.ResponseWriter, request *http.Request) {
	if !allowProbeMethod(writer, request) {
		return
	}
	ready := handler.databaseReady(request.Context())
	secureProbeHeaders(writer)
	writer.Header().Set("Content-Type", "text/plain; version=0.0.4")
	if request.Method != http.MethodHead {
		value := "0"
		if ready {
			value = "1"
		}
		_, _ = io.WriteString(writer, "# TYPE pqcscan_api_ready gauge\npqcscan_api_ready "+value+"\n")
	}
}

func (handler *serviceHandler) databaseReady(parent context.Context) bool {
	handler.mutex.Lock()
	defer handler.mutex.Unlock()
	if !handler.checkedAt.IsZero() && time.Since(handler.checkedAt) < time.Second {
		return handler.ready
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	handler.ready = handler.pinger != nil && handler.pinger.PingContext(ctx) == nil
	handler.checkedAt = time.Now()
	return handler.ready
}

func allowProbeMethod(writer http.ResponseWriter, request *http.Request) bool {
	if request.Method == http.MethodGet || request.Method == http.MethodHead {
		return true
	}
	secureProbeHeaders(writer)
	writer.Header().Set("Allow", "GET, HEAD")
	http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func secureProbeHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
}
