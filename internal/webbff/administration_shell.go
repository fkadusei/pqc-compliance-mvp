package webbff

import (
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"

	"github.com/example/pqcscan/internal/administration"
	"github.com/example/pqcscan/internal/webaccess"
)

var administrationShellPage = template.Must(template.New("administration-shell").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Administration | PQCScan</title></head><body><main><h1>Administration</h1><p>Scope: {{.ScopeLabel}}</p>{{if .OrganizationID}}<p>Organization: {{.OrganizationID}}</p>{{end}}<p>Identity profile: {{.ProviderID}}</p><nav aria-label="Administration"><ul>{{if .LocalAdministrators}}<li><a href="` + LocalAdministratorsPath + `">Administrators</a></li>{{end}}<li>Identity and access — planned</li><li>Integrations and schedules — planned</li><li>Policies and evidence — planned</li><li>Audit and user activity — planned</li><li>Diagnostic logging and sink health — planned</li></ul></nav><h2>Configuration and health</h2>{{if .StatusAvailable}}<table><thead><tr><th>Area</th><th>Configuration</th><th>Health</th><th>Reason</th></tr></thead><tbody>{{range .Records}}<tr><td>{{.Label}}</td><td>{{.Configuration}}</td><td>{{.Health}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table><p><a href="` + AdministrationStatusPath + `">View the strict JSON projection</a></p>{{else}}<p>Administration status is unavailable. No health inference has been made.</p>{{end}}<p>No secret values are exposed by this page.</p></main></body></html>`))

type administrationShellView struct {
	ScopeLabel, OrganizationID, ProviderID string
	LocalAdministrators                    bool
	StatusAvailable                        bool
	Records                                []administrationStatusView
}

type administrationStatusView struct {
	Label, Configuration, Health, Reason string
}

func (handler *Handler) administrationShell(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || administrationRequestDeclaresBody(request) || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil {
		clearSessionCookies(writer)
		http.Redirect(writer, request, LoginPath+"?return_route="+AdministrationReturnRoute, http.StatusSeeOther)
		return
	}
	if administrationRequestHasBody(request) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) && !principalHasRole(principal, webaccess.RolePlatformOperator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	scope, organizationID := administrationScope(principal)
	view := administrationShellView{ScopeLabel: "Deployment operations", ProviderID: record.ProviderID}
	if scope == administration.ScopeOrganization {
		view.ScopeLabel = "Organization administration"
		view.OrganizationID = organizationID
		view.LocalAdministrators = handler.localProvider != nil
	}
	if snapshot, readErr := handler.readAdministrationStatus(request, principal); readErr == nil {
		view.StatusAvailable = true
		view.Records = administrationStatusViews(snapshot.Records)
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = administrationShellPage.Execute(writer, view)
}

func (handler *Handler) administrationStatus(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || administrationRequestDeclaresBody(request) || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	_, principal, err := handler.authenticate(request)
	if err != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if administrationRequestHasBody(request) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) && !principalHasRole(principal, webaccess.RolePlatformOperator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	snapshot, err := handler.readAdministrationStatus(request, principal)
	if err != nil {
		writeError(writer, http.StatusServiceUnavailable, "administration_unavailable")
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(writer).Encode(snapshot)
}

func (handler *Handler) readAdministrationStatus(request *http.Request, principal webaccess.GovernedPrincipal) (administration.StatusSnapshot, error) {
	if handler.administration == nil {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	scope, organizationID := administrationScope(principal)
	read := AdministrationReadRequest{SchemaVersion: AdministrationReadSchemaVersion, Scope: scope, OrganizationID: organizationID}
	snapshot, err := handler.administration.Read(request.Context(), principal, read)
	if err != nil || administration.ValidateStatusSnapshot(snapshot) != nil || snapshot.Scope != scope || snapshot.OrganizationID != organizationID {
		return administration.StatusSnapshot{}, webaccess.ErrUnavailable
	}
	return snapshot.DefensiveCopy(), nil
}

func administrationScope(principal webaccess.GovernedPrincipal) (administration.Scope, string) {
	if principalHasRole(principal, webaccess.RoleOrganizationAdministrator) {
		return administration.ScopeOrganization, principal.OrganizationID
	}
	return administration.ScopePlatform, ""
}

func administrationStatusViews(records []administration.StatusRecord) []administrationStatusView {
	views := make([]administrationStatusView, 0, len(records))
	for _, record := range records {
		views = append(views, administrationStatusView{Label: administrationAreaLabel(record.Area), Configuration: string(record.ConfigurationState),
			Health: string(record.HealthState), Reason: string(record.ReasonCode)})
	}
	return views
}

func administrationAreaLabel(area administration.Area) string {
	switch area {
	case administration.AreaAuditDelivery:
		return "Audit delivery"
	case administration.AreaCollectors:
		return "Collectors"
	case administration.AreaControlPlane:
		return "Control plane"
	case administration.AreaDiagnosticLogging:
		return "Diagnostic logging"
	case administration.AreaIdentityProvider:
		return "Identity provider"
	case administration.AreaIntegrations:
		return "Integrations"
	case administration.AreaNotifications:
		return "Notifications"
	case administration.AreaPolicies:
		return "Policies"
	case administration.AreaPostgreSQL:
		return "PostgreSQL"
	case administration.AreaSchedules:
		return "Schedules"
	case administration.AreaSecurityAudit:
		return "Security audit"
	case administration.AreaWebBFF:
		return "Web BFF"
	case administration.AreaWorkers:
		return "Workers"
	default:
		return "Unknown"
	}
}

func administrationRequestHasBody(request *http.Request) bool {
	if administrationRequestDeclaresBody(request) {
		return true
	}
	if request.Body == nil || request.Body == http.NoBody {
		return false
	}
	// HTTP/2 may represent a bodyless navigation with an unknown content
	// length and a non-NoBody stream. Probe one bounded byte so an immediate
	// EOF stays bodyless while any content or reader failure closes the request.
	var probe [1]byte
	read, err := request.Body.Read(probe[:])
	probe[0] = 0
	return read != 0 || !errors.Is(err, io.EOF)
}

func administrationRequestDeclaresBody(request *http.Request) bool {
	return request.ContentLength > 0 || len(request.TransferEncoding) != 0
}
