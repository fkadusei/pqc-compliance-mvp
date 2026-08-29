package webbff

import (
	"html/template"
	"net/http"

	"github.com/example/pqcscan/internal/webaccess"
)

var administrationShellPage = template.Must(template.New("administration-shell").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Administration | PQCScan</title></head><body><main><h1>Administration</h1><p>Organization: {{.OrganizationID}}</p><p>Identity profile: {{.ProviderID}}</p><nav aria-label="Administration"><ul>{{if .LocalAdministrators}}<li><a href="` + LocalAdministratorsPath + `">Administrators</a></li>{{end}}<li>Identity and access — planned</li><li>Integrations and schedules — planned</li><li>Policies and evidence — planned</li><li>Audit and user activity — planned</li><li>Diagnostic logging and sink health — planned</li></ul></nav><p>No secret values are exposed by this page.</p></main></body></html>`))

type administrationShellView struct {
	OrganizationID, ProviderID string
	LocalAdministrators        bool
}

func (handler *Handler) administrationShell(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.ContentLength > 0 || request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	record, principal, err := handler.authenticate(request)
	if err != nil {
		clearSessionCookies(writer)
		writeError(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !principalHasRole(principal, webaccess.RoleOrganizationAdministrator) && !principalHasRole(principal, webaccess.RolePlatformOperator) {
		writeError(writer, http.StatusForbidden, "forbidden")
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_ = administrationShellPage.Execute(writer, administrationShellView{OrganizationID: record.OrganizationID,
		ProviderID: record.ProviderID, LocalAdministrators: handler.localProvider != nil})
}
