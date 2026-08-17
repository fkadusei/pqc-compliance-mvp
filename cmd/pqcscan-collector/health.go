package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	collectorworker "github.com/example/pqcscan/internal/collector"
)

type collectorMonitor struct {
	live  atomic.Bool
	ready atomic.Bool
}

func (monitor *collectorMonitor) Observe(event collectorworker.LifecycleEvent) {
	switch event.Code {
	case "collector_started", "no_run", "run_completed":
		monitor.ready.Store(true)
	case "cycle_failed", "failure_limit_reached", "collector_stopped":
		monitor.ready.Store(false)
	}
}

type collectorJSONObserver struct{ encoder *json.Encoder }

func (observer collectorJSONObserver) Observe(event collectorworker.LifecycleEvent) {
	level := "info"
	if event.Code == "cycle_failed" || event.Code == "failure_limit_reached" {
		level = "error"
	}
	_ = observer.encoder.Encode(struct {
		Timestamp         time.Time `json:"timestamp"`
		Level             string    `json:"level"`
		Event             string    `json:"event"`
		ConsecutiveErrors int       `json:"consecutive_errors,omitempty"`
		NextDelayMS       int64     `json:"next_delay_ms,omitempty"`
	}{time.Now().UTC(), level, event.Code, event.ConsecutiveErrors, event.NextDelay.Milliseconds()})
}

type collectorObserverGroup []collectorworker.LifecycleObserver

func (group collectorObserverGroup) Observe(event collectorworker.LifecycleEvent) {
	for _, observer := range group {
		observer.Observe(event)
	}
}

func newCollectorMonitor() *collectorMonitor {
	monitor := &collectorMonitor{}
	monitor.live.Store(true)
	return monitor
}

func (monitor *collectorMonitor) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	probeHeaders(writer)
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", "GET, HEAD")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch request.URL.Path {
	case "/livez":
		writeCollectorProbe(writer, request, monitor.live.Load(), "live")
	case "/readyz":
		writeCollectorProbe(writer, request, monitor.ready.Load(), "ready")
	default:
		http.NotFound(writer, request)
	}
}

func probeHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeCollectorProbe(writer http.ResponseWriter, request *http.Request, available bool, success string) {
	status := success
	if !available {
		status = "unavailable"
		writer.WriteHeader(http.StatusServiceUnavailable)
	}
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, `{"status":"`+status+`"}`+"\n")
	}
}

func validateCollectorHealthListenAddress(address string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("repository collector health: listen address must be host:port")
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && !allowNonLoopback {
		return errors.New("repository collector health: non-loopback binding requires explicit allow_non_loopback")
	}
	return nil
}

func runCollectorServices(ctx context.Context, supervisor *collectorworker.Supervisor, health healthFileConfig, output ...io.Writer) error {
	address := health.ListenAddress
	if address == "" {
		address = "127.0.0.1:9092"
	}
	if err := validateCollectorHealthListenAddress(address, health.AllowNonLoopback); err != nil {
		return err
	}
	monitor := newCollectorMonitor()
	writer := io.Discard
	if len(output) > 0 && output[0] != nil {
		writer = output[0]
	}
	supervisor.SetObserver(collectorObserverGroup{monitor, collectorJSONObserver{encoder: json.NewEncoder(writer)}})
	server := &http.Server{Addr: address, Handler: monitor, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	serviceContext, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		component string
		err       error
	}
	outcomes := make(chan outcome, 2)
	go func() { outcomes <- outcome{component: "collector", err: supervisor.Serve(serviceContext)} }()
	go func() {
		monitor.ready.Store(true)
		outcomes <- outcome{component: "health", err: server.ListenAndServe()}
	}()
	result := <-outcomes
	monitor.ready.Store(false)
	cancel()
	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = server.Shutdown(shutdownContext)
	if result.component == "health" && !errors.Is(result.err, http.ErrServerClosed) {
		return fmt.Errorf("repository collector health: serve probes: %w", result.err)
	}
	return result.err
}
