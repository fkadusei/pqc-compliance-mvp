package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/controller"
)

type controllerMonitor struct {
	mutex             sync.RWMutex
	live, ready       bool
	consecutiveErrors int
	events            map[string]uint64
}

func newControllerMonitor() *controllerMonitor {
	return &controllerMonitor{live: true, events: make(map[string]uint64)}
}

func (monitor *controllerMonitor) Observe(event controller.LifecycleEvent) {
	code := metricEventCode(event.Code)
	monitor.mutex.Lock()
	defer monitor.mutex.Unlock()
	monitor.events[code]++
	monitor.consecutiveErrors = event.ConsecutiveErrors
	switch event.Code {
	case "controller_started":
		monitor.ready = true
	case "cycle_failed":
		monitor.ready = false
	case "no_transition", "transition_recorded":
		monitor.ready = true
	case "shutdown_started", "controller_stopped", "failure_limit_reached", "shutdown_timeout":
		monitor.ready = false
	}
}

func metricEventCode(code string) string {
	switch code {
	case "controller_started", "controller_stopped", "no_transition", "transition_recorded", "cycle_failed", "failure_limit_reached", "shutdown_started", "shutdown_cancelled_active_cycle", "shutdown_timeout":
		return code
	default:
		return "other"
	}
}

func (monitor *controllerMonitor) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		probeHeaders(writer)
		writer.Header().Set("Allow", "GET, HEAD")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	monitor.mutex.RLock()
	live, ready, consecutive := monitor.live, monitor.ready, monitor.consecutiveErrors
	events := make(map[string]uint64, len(monitor.events))
	for code, count := range monitor.events {
		events[code] = count
	}
	monitor.mutex.RUnlock()
	probeHeaders(writer)
	switch request.URL.Path {
	case "/livez":
		writeProbe(writer, request, live, "live", "unavailable")
	case "/readyz":
		writeProbe(writer, request, ready, "ready", "unavailable")
	case "/metrics":
		writer.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if request.Method == http.MethodHead {
			return
		}
		_, _ = io.WriteString(writer, "# TYPE pqcscan_discovery_controller_ready gauge\npqcscan_discovery_controller_ready "+boolMetric(ready)+"\n")
		_, _ = io.WriteString(writer, "# TYPE pqcscan_discovery_controller_consecutive_errors gauge\npqcscan_discovery_controller_consecutive_errors "+strconv.Itoa(consecutive)+"\n")
		keys := make([]string, 0, len(events))
		for code := range events {
			keys = append(keys, code)
		}
		sort.Strings(keys)
		_, _ = io.WriteString(writer, "# TYPE pqcscan_discovery_controller_events_total counter\n")
		for _, code := range keys {
			_, _ = fmt.Fprintf(writer, "pqcscan_discovery_controller_events_total{event=%q} %d\n", code, events[code])
		}
	default:
		http.NotFound(writer, request)
	}
}

func writeProbe(writer http.ResponseWriter, request *http.Request, healthy bool, success, failure string) {
	writer.Header().Set("Content-Type", "application/json")
	status := success
	if !healthy {
		status = failure
		writer.WriteHeader(http.StatusServiceUnavailable)
	}
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, `{"status":"`+status+`"}`+"\n")
	}
}
func boolMetric(value bool) string {
	if value {
		return "1"
	}
	return "0"
}
func probeHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
}

func validateHealthListenAddress(address string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("discovery controller health: listen address must be host:port")
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && !allowNonLoopback {
		return errors.New("discovery controller health: non-loopback binding requires explicit allow_non_loopback")
	}
	return nil
}

type serviceOutcome struct {
	component string
	err       error
}

func runControllerServices(ctx context.Context, supervisor *controller.Supervisor, health healthFileConfig, monitor *controllerMonitor) error {
	address := health.ListenAddress
	if address == "" {
		address = "127.0.0.1:9091"
	}
	if err := validateHealthListenAddress(address, health.AllowNonLoopback); err != nil {
		return err
	}
	serviceContext, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{Addr: address, Handler: monitor, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	outcomes := make(chan serviceOutcome, 2)
	go func() { outcomes <- serviceOutcome{component: "controller", err: supervisor.Serve(serviceContext)} }()
	go func() { outcomes <- serviceOutcome{component: "health", err: server.ListenAndServe()} }()
	outcome := <-outcomes
	cancel()
	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = server.Shutdown(shutdownContext)
	if outcome.component == "health" && !errors.Is(outcome.err, http.ErrServerClosed) {
		return fmt.Errorf("discovery controller health: serve probes: %w", outcome.err)
	}
	return outcome.err
}
