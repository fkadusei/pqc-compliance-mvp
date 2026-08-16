package discovery

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultIngressMaxInFlight = 32
	defaultIngressRateLimit   = 120
	defaultIngressRateWindow  = time.Minute
	maxIngressRateKeys        = 10000
)

type IngressConfig struct {
	Adapters      map[string]ProviderAdapter
	Store         DurableObservationStore
	Clock         func() time.Time
	MaxInFlight   int
	RateLimit     int
	RateWindow    time.Duration
	RateAuthority RateAuthority
}

type ingressWindow struct {
	startedAt time.Time
	count     int
}

type IngressStats struct {
	Accepted             uint64 `json:"accepted"`
	Replayed             uint64 `json:"replayed"`
	Unchanged            uint64 `json:"unchanged"`
	AuthenticationFailed uint64 `json:"authentication_failed"`
	Rejected             uint64 `json:"rejected"`
	RateLimited          uint64 `json:"rate_limited"`
	Busy                 uint64 `json:"busy"`
	Unavailable          uint64 `json:"unavailable"`
}

// HTTPIngress is the bounded provider-authenticated observation boundary. Raw
// bodies and signatures live only for the duration of ServeHTTP and are never
// placed in statistics, responses, durable records, or logs.
type HTTPIngress struct {
	adapters      map[string]ProviderAdapter
	store         DurableObservationStore
	clock         func() time.Time
	inFlight      chan struct{}
	rateLimit     int
	rateWindow    time.Duration
	rateAuthority RateAuthority
	accepted      atomic.Uint64
	replayed      atomic.Uint64
	unchanged     atomic.Uint64
	authFailed    atomic.Uint64
	rejected      atomic.Uint64
	rateLimited   atomic.Uint64
	busy          atomic.Uint64
	unavailable   atomic.Uint64
}

func NewHTTPIngress(config IngressConfig) (*HTTPIngress, error) {
	if config.Store == nil || len(config.Adapters) < 1 || len(config.Adapters) > 16 {
		return nil, errors.New("discovery ingress: store and between 1 and 16 provider adapters are required")
	}
	adapters := make(map[string]ProviderAdapter, len(config.Adapters))
	for name, adapter := range config.Adapters {
		if name == "" || len(name) > 32 || strings.ToLower(name) != name || adapter == nil {
			return nil, errors.New("discovery ingress: provider adapter name is invalid")
		}
		adapters[name] = adapter
	}
	if config.Clock == nil {
		config.Clock = func() time.Time { return time.Now().UTC() }
	}
	if config.MaxInFlight == 0 {
		config.MaxInFlight = defaultIngressMaxInFlight
	}
	if config.RateLimit == 0 {
		config.RateLimit = defaultIngressRateLimit
	}
	if config.RateWindow == 0 {
		config.RateWindow = defaultIngressRateWindow
	}
	if config.MaxInFlight < 1 || config.MaxInFlight > 1024 || config.RateLimit < 1 || config.RateLimit > 10000 ||
		config.RateWindow < time.Second || config.RateWindow > time.Hour {
		return nil, errors.New("discovery ingress: concurrency or rate bounds are invalid")
	}
	if config.RateAuthority == nil {
		return nil, errors.New("discovery ingress: distributed or explicit evaluation rate authority is required")
	}
	return &HTTPIngress{adapters: adapters, store: config.Store, clock: config.Clock,
		inFlight: make(chan struct{}, config.MaxInFlight), rateLimit: config.RateLimit,
		rateWindow: config.RateWindow, rateAuthority: config.RateAuthority}, nil
}

func (ingress *HTTPIngress) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	select {
	case ingress.inFlight <- struct{}{}:
		defer func() { <-ingress.inFlight }()
	default:
		ingress.busy.Add(1)
		writeIngressError(writer, http.StatusServiceUnavailable, "ingress_busy")
		return
	}
	provider := request.PathValue("provider")
	adapter, found := ingress.adapters[provider]
	if !found {
		ingress.authFailed.Add(1)
		writeIngressError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		ingress.rejected.Add(1)
		writeIngressError(writer, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}
	if request.ContentLength > MaxEventBytes {
		ingress.rejected.Add(1)
		writeIngressError(writer, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}
	limited := http.MaxBytesReader(writer, request.Body, MaxEventBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var sizeError *http.MaxBytesError
		ingress.rejected.Add(1)
		if errors.As(err, &sizeError) {
			writeIngressError(writer, http.StatusRequestEntityTooLarge, "payload_too_large")
		} else {
			writeIngressError(writer, http.StatusBadRequest, "event_rejected")
		}
		return
	}
	defer zeroBytes(body)
	if len(body) == 0 {
		ingress.rejected.Add(1)
		writeIngressError(writer, http.StatusBadRequest, "event_rejected")
		return
	}
	delivery, ok := ingress.deliveryFromRequest(request, body)
	if !ok {
		ingress.authFailed.Add(1)
		writeIngressError(writer, http.StatusUnauthorized, "authentication_failed")
		return
	}
	receivedAt := ingress.clock().UTC()
	authenticated, err := adapter.AuthenticateAndMap(request.Context(), delivery, receivedAt)
	if err != nil {
		if errors.Is(err, ErrProviderAuthentication) {
			ingress.authFailed.Add(1)
			writeIngressError(writer, http.StatusUnauthorized, "authentication_failed")
		} else if errors.Is(err, request.Context().Err()) || errors.Is(err, ErrWebhookSecretUnavailable) {
			ingress.unavailable.Add(1)
			writeIngressError(writer, http.StatusServiceUnavailable, "ingress_unavailable")
		} else {
			ingress.rejected.Add(1)
			writeIngressError(writer, http.StatusBadRequest, "event_rejected")
		}
		return
	}
	// Authentication deliberately precedes tenant rate accounting. Invalid
	// traffic cannot spend another tenant's authenticated quota.
	decision, err := ingress.rateAuthority.Allow(request.Context(), authenticated.Identity, receivedAt, ingress.rateLimit, ingress.rateWindow)
	if err != nil {
		ingress.unavailable.Add(1)
		writeIngressError(writer, http.StatusServiceUnavailable, "ingress_unavailable")
		return
	}
	if !decision.Allowed {
		if decision.RetryAfter < time.Second || decision.RetryAfter > time.Hour {
			ingress.unavailable.Add(1)
			writeIngressError(writer, http.StatusServiceUnavailable, "ingress_unavailable")
			return
		}
		ingress.rateLimited.Add(1)
		retrySeconds := int64((decision.RetryAfter + time.Second - 1) / time.Second)
		if retrySeconds < 1 {
			retrySeconds = 1
		}
		writer.Header().Set("Retry-After", strconv.FormatInt(retrySeconds, 10))
		writeIngressError(writer, http.StatusTooManyRequests, "rate_limited")
		return
	}
	observation, err := ObservationFromAuthenticated(authenticated, delivery.ID)
	if err != nil {
		ingress.rejected.Add(1)
		writeIngressError(writer, http.StatusBadRequest, "event_rejected")
		return
	}
	result, err := ingress.store.AcceptAssetObservation(request.Context(), authenticated.Identity.OrganizationID, observation, receivedAt)
	if err != nil {
		switch {
		case errors.Is(err, ErrReplayConflict), errors.Is(err, ErrOutOfOrder), errors.Is(err, ErrObservationConflict):
			ingress.rejected.Add(1)
			writeIngressError(writer, http.StatusConflict, "observation_conflict")
		case errors.Is(err, ErrAssetRetired):
			ingress.rejected.Add(1)
			writeIngressError(writer, http.StatusConflict, "asset_retired")
		default:
			ingress.unavailable.Add(1)
			writeIngressError(writer, http.StatusServiceUnavailable, "ingress_unavailable")
		}
		return
	}
	status := http.StatusAccepted
	if result.Acceptance.Replay {
		status = http.StatusOK
		ingress.replayed.Add(1)
	} else if result.Acceptance.Record.Lifecycle == LifecycleUnchanged {
		status = http.StatusOK
		ingress.unchanged.Add(1)
	} else {
		ingress.accepted.Add(1)
	}
	writeIngressJSON(writer, status, map[string]any{
		"status":         "accepted",
		"replay":         result.Acceptance.Replay,
		"lifecycle":      result.Acceptance.Record.Lifecycle,
		"intent_created": result.Intent != nil,
	})
}

func (ingress *HTTPIngress) deliveryFromRequest(request *http.Request, body []byte) (ProviderDelivery, bool) {
	if request.PathValue("provider") != "github" {
		return ProviderDelivery{}, false
	}
	delivery := ProviderDelivery{RouteID: request.PathValue("hook_id"), ID: request.Header.Get("X-GitHub-Delivery"),
		EventType: request.Header.Get("X-GitHub-Event"), Signature: request.Header.Get("X-Hub-Signature-256"), Body: body}
	if !identityPattern.MatchString(delivery.RouteID) || len(delivery.Signature) > 128 || len(delivery.EventType) > 32 {
		return ProviderDelivery{}, false
	}
	return delivery, true
}

func (ingress *HTTPIngress) Snapshot() IngressStats {
	return IngressStats{Accepted: ingress.accepted.Load(), Replayed: ingress.replayed.Load(), Unchanged: ingress.unchanged.Load(),
		AuthenticationFailed: ingress.authFailed.Load(), Rejected: ingress.rejected.Load(),
		RateLimited: ingress.rateLimited.Load(), Busy: ingress.busy.Load(), Unavailable: ingress.unavailable.Load()}
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func writeIngressError(writer http.ResponseWriter, status int, code string) {
	writeIngressJSON(writer, status, map[string]any{"error": map[string]string{"code": code}})
}

func writeIngressJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
