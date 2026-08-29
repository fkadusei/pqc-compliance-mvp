package webapp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCompositionKeepsBFFAndStaticRoutesSeparate(t *testing.T) {
	bff := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	static := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusAccepted) })
	handler, err := New(bff, static, func(context.Context) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/auth/login": http.StatusTeapot, "/auth/unknown": http.StatusTeapot, "/admin/local/administrators": http.StatusTeapot, "/admin/unknown": http.StatusTeapot, "/v1/dashboard/assets": http.StatusTeapot, "/v1/unknown": http.StatusTeapot, "/": http.StatusAccepted, "/assets/item": http.StatusAccepted, "/livez": http.StatusOK, "/readyz": http.StatusOK} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != want {
			t.Fatalf("path=%s status=%d want=%d", path, response.Code, want)
		}
	}
}

func TestReadinessClosesAndProbeRejectsMutation(t *testing.T) {
	handler, _ := New(http.NotFoundHandler(), http.NotFoundHandler(), func(context.Context) bool { return false })
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/livez", nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("mutation status=%d", response.Code)
	}
}
