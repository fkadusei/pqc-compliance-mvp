package webbff

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type ProviderTestWorkflow interface {
	ProviderOrganizationID() string
	DeploymentMode() webaccess.DeploymentMode
	Start(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand) (webaccess.AuthorizationPlan, error)
	Complete(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.OpaqueValue, webaccess.CallbackPayload) (providermanagement.Result, error)
}
type ProviderTestHandler struct {
	boundary *ProviderManagementHandler
	flow     ProviderTestWorkflow
	slots    chan struct{}
}

// This constructor deliberately limits evaluation browser flow to loopback.
func NewEvaluationProviderTestHandler(config ProviderManagementHandlerConfig, flow ProviderTestWorkflow) (*ProviderTestHandler, error) {
	return newProviderTestHandler(webaccess.ModeEvaluation, config, flow)
}

// NewProductionProviderTestHandler exposes the same closed private route shape
// for a production-class ceremony flow. Listener and gateway reachability are
// deliberately supplied by the later deployment composition; this constructor
// cannot make a public endpoint private.
func NewProductionProviderTestHandler(config ProviderManagementHandlerConfig, flow ProviderTestWorkflow) (*ProviderTestHandler, error) {
	return newProviderTestHandler(webaccess.ModeProduction, config, flow)
}

func newProviderTestHandler(mode webaccess.DeploymentMode, config ProviderManagementHandlerConfig, flow ProviderTestWorkflow) (*ProviderTestHandler, error) {
	u, err := url.Parse(config.PrivateOrigin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		!config.PrivateOnly || config.SchemaVersion != ProviderManagementHandlerSchemaVersion || flow == nil || flow.DeploymentMode() != mode ||
		flow.ProviderOrganizationID() != config.OrganizationID || webaccess.ValidateOrganizationID(config.OrganizationID) != nil || config.MaximumConcurrent < 1 || config.MaximumConcurrent > 16 ||
		(mode == webaccess.ModeEvaluation && u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback()) ||
		(mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProviderTestHandler{&ProviderManagementHandler{config: config}, flow, make(chan struct{}, config.MaximumConcurrent)}, nil
}
func NewPrivateProviderTestMux(handler *ProviderTestHandler) (*http.ServeMux, error) {
	if handler == nil {
		return nil, webaccess.ErrInvalidContract
	}
	mux := http.NewServeMux()
	for _, path := range []string{"/admin/api/identity-providers/test/start", "/admin/api/identity-providers/test/complete", "/admin/provider-test/callback", "/admin/provider-test/callback.js"} {
		mux.Handle(path, handler)
	}
	return mux, nil
}
func (handler *ProviderTestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	copy := r.Clone(r.Context())
	copy.URL.RawQuery = ""
	if !handler.boundary.validTransport(copy) || len(r.URL.RawQuery) > 4096 {
		writeError(w, 400, "invalid_request")
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/admin/provider-test/callback" || r.URL.Path == "/admin/provider-test/callback.js") {
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			writeError(w, 400, "invalid_request")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if r.URL.Path == "/admin/provider-test/callback.js" {
			if r.URL.RawQuery != "" {
				writeError(w, 400, "invalid_request")
				return
			}
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			io.WriteString(w, providerTestCallbackJS)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, providerTestCallbackHTML)
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != handler.boundary.config.PrivateOrigin || r.Header.Get("Sec-Fetch-Site") != "same-origin" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) > 0 || r.ContentLength > 8192 || r.Body == nil {
		writeError(w, 400, "invalid_request")
		return
	}
	start := r.URL.Path == "/admin/api/identity-providers/test/start"
	if !start && r.URL.Path != "/admin/api/identity-providers/test/complete" {
		writeError(w, 404, "not_found")
		return
	}
	wantMedia := "application/json"
	if !start {
		wantMedia = "application/x-www-form-urlencoded"
	}
	if r.Header.Get("Content-Type") != wantMedia {
		writeError(w, 400, "invalid_request")
		return
	}
	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		writeError(w, 429, "provider_management_unavailable")
		return
	}
	sc, se := exactCookie(r, sessionCookieName)
	cc, ce := exactCookie(r, csrfCookieName)
	if se != nil || ce != nil || len(r.Header.Values("X-CSRF-Token")) != 1 {
		writeError(w, 401, "unauthenticated")
		return
	}
	session, se := webaccess.ParseOpaqueValue(sc.Value)
	csrf, ce := webaccess.ParseOpaqueValue(cc.Value)
	header, he := webaccess.ParseOpaqueValue(r.Header.Get("X-CSRF-Token"))
	digest, _ := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF)
	if se != nil || ce != nil || he != nil || !webaccess.MatchCorrelation(header, digest) {
		writeError(w, 401, "unauthenticated")
		return
	}
	controller := http.NewResponseController(w)
	deadline := time.Now().Add(30 * time.Second)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		writeError(w, 503, "provider_management_unavailable")
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	defer clear(body)
	if err != nil || len(body) > 8192 {
		writeError(w, 400, "invalid_request")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if start {
		command, err := providermanagement.ParseBrowserCommand("test", body)
		if err != nil {
			writeError(w, 400, "invalid_request")
			return
		}
		plan, err := handler.flow.Start(ctx, session, csrf, command)
		if err != nil {
			providerTestError(w, err)
			return
		}
		if webaccess.ValidateAuthorizationPlan(plan) != nil {
			writeError(w, 503, "provider_management_unavailable")
			return
		}
		writeProviderJSON(w, 200, struct {
			AuthorizationURL string `json:"authorization_url"`
		}{plan.AuthorizationURL.Reveal()})
		return
	}
	values, err := url.ParseQuery(string(body))
	if err != nil || len(values) != 2 || len(values["state"]) != 1 || len(values["code"]) != 1 || len(values.Get("code")) > 2048 {
		writeError(w, 400, "invalid_request")
		return
	}
	state, err := webaccess.ParseOpaqueValue(values.Get("state"))
	if err != nil {
		writeError(w, 400, "invalid_request")
		return
	}
	code, err := webaccess.NewCallbackPayload(values.Get("code"))
	if err != nil {
		writeError(w, 400, "invalid_request")
		return
	}
	result, err := handler.flow.Complete(ctx, session, csrf, state, code)
	if err != nil {
		providerTestError(w, err)
		return
	}
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != handler.flow.ProviderOrganizationID() || result.Candidate.State != providermanagement.StateTested {
		writeError(w, 503, "provider_management_unavailable")
		return
	}
	writeProviderJSON(w, 200, struct {
		Status string `json:"status"`
	}{"TESTED"})
}
func providerTestError(w http.ResponseWriter, err error) {
	status := 503
	code := "provider_management_unavailable"
	if err == providermanagement.ErrForbidden {
		status = 403
		code = "forbidden"
	}
	if err == providermanagement.ErrConflict {
		status = 409
		code = "conflict"
	}
	if err == providermanagement.ErrInvalidContract {
		status = 400
		code = "invalid_request"
	}
	writeError(w, status, code)
}

const providerTestCallbackHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Provider test</title><script src="/admin/provider-test/callback.js" defer></script></head><body><main><h1>Provider test</h1><p id="status" role="status">Completing your provider test…</p><button id="retry" hidden>Retry saving result</button><p><a href="/admin/identity-providers">Return to identity providers</a></p></main></body></html>`
const providerTestCallbackJS = `"use strict";
(() => {
 let query=new URLSearchParams(location.search);history.replaceState(null,"",location.pathname);
 const status=document.getElementById("status"),retry=document.getElementById("retry");
 let payload=query.toString();query=null;
 async function complete(){
  retry.hidden=true;
  try{
   const values=new URLSearchParams(payload);
   if(values.size!==2||values.getAll("state").length!==1||values.getAll("code").length!==1)throw Error();
   const csrf=document.cookie.split(";").map(v=>v.trim()).filter(v=>v.startsWith("__Host-pqcscan-csrf="));
   if(csrf.length!==1)throw Error();
   const response=await fetch("/admin/api/identity-providers/test/complete",{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",headers:{"Content-Type":"application/x-www-form-urlencoded","X-CSRF-Token":csrf[0].slice("__Host-pqcscan-csrf=".length)},body:payload,signal:AbortSignal.timeout(30000)});
   if(response.status===503){status.textContent="The result could not be saved. You may retry while this test remains valid.";retry.hidden=false;return;}
   if(!response.ok)throw Error();
   const result=await response.json();if(result.status!=="TESTED")throw Error();
   payload="";status.textContent="Provider test passed. The provider remains inactive.";
  }catch{payload="";status.textContent="The test could not be completed. Return to identity providers and start a new test.";}
 }
 retry.addEventListener("click",complete);void complete();
})();`
