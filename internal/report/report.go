package report

import (
	"encoding/json"
	"html/template"
	"os"
	"path/filepath"

	"github.com/example/pqcscan/internal/model"
)

func JSON(path string, report model.Report) error {
	if report.Findings == nil {
		report.Findings = []model.Finding{}
	}
	if report.CBOM == nil {
		report.CBOM = []model.Component{}
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err = ValidateJSON(body); err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o644)
}

var page = template.Must(template.New("report").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>PQC readiness report</title>
<style>
body{font:15px system-ui;margin:2rem;color:#172033;background:#fafbfc}main{max-width:1100px;margin:auto;background:white;padding:2rem;border-radius:.75rem;box-shadow:0 1px 4px #0001}
.badge{display:inline-block;padding:.35rem .7rem;border-radius:1rem;color:white;background:#687386}.RED{background:#b42318}.YELLOW{background:#b7791f}.GREEN{background:#16803a}.GRAY{background:#687386}.SUPPRESSED{background:#475467}
.alert{border:2px solid #b42318;background:#fff4f2;padding:1rem 1.2rem;border-radius:.6rem;margin:1rem 0}.alert h2{color:#b42318;margin:.1rem 0 .4rem}.coverage{display:flex;gap:1rem;flex-wrap:wrap}.metric{padding:.7rem 1rem;background:#f4f6f8;border-radius:.5rem}
table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{padding:.65rem;text-align:left;border-bottom:1px solid #ddd;vertical-align:top}code{font-size:.85rem;overflow-wrap:anywhere}small,.muted{color:#667085}
</style></head><body><main>
<h1>PQC readiness: <span class="badge {{.Status}}">{{.Status}}</span></h1>
<p><strong>Target:</strong> {{.Target}}<br>
<strong>Asset:</strong> {{.Asset.Name}} ({{.Asset.Type}}){{if .Asset.Platform}}<br><strong>Platform:</strong> {{.Asset.Platform}}{{end}}
{{with .Asset.Owner}}<br><strong>Owner:</strong> {{if .Name}}{{.Name}}{{end}}{{if .Team}}{{if .Name}} · {{end}}{{.Team}}{{end}}{{if .Email}} · {{.Email}}{{end}}{{end}}<br>
<strong>Last scanned:</strong> {{.Asset.LastScanned.Format "2006-01-02 15:04:05 UTC"}}<br>
<small>Schema {{.SchemaVersion}} · pqcscan {{.ToolVersion}}</small></p>

{{if .Conclusion}}<section><h2>Assessment</h2><p>{{.Conclusion}}</p></section>{{end}}

{{if .Errors}}<section class="alert"><h2>Scan incomplete</h2>
<p>No readiness conclusion can be made for portions of this target because collection failed.</p>
<table><thead><tr><th>Scanner</th><th>Target</th><th>Error</th></tr></thead><tbody>{{range .Errors}}<tr><td>{{.Scanner}}</td><td><code>{{.Target}}</code></td><td>{{.Message}}</td></tr>{{end}}</tbody></table>
</section>{{end}}

<h2>{{if eq .Asset.Type "tls-endpoint"}}Endpoint collection{{else}}Coverage{{end}}</h2>
<div class="coverage">
{{if eq .Asset.Type "tls-endpoint"}}
<span class="metric">Endpoints attempted: {{.Coverage.FilesDiscovered}}</span><span class="metric">Handshakes completed: {{.Coverage.FilesScanned}}</span><span class="metric">Failed: {{.Coverage.FilesFailed}}</span>
{{else}}
<span class="metric">Discovered: {{.Coverage.FilesDiscovered}}</span><span class="metric">Scanned: {{.Coverage.FilesScanned}}</span><span class="metric">Skipped: {{.Coverage.FilesSkipped}}</span><span class="metric">Unsupported: {{.Coverage.FilesUnsupported}}</span><span class="metric">Failed: {{.Coverage.FilesFailed}}</span>
{{end}}
</div>
{{if .Coverage.UnsupportedExtensions}}<p><small>Unsupported extensions: {{range .Coverage.UnsupportedExtensions}}{{.}} {{end}}</small></p>{{end}}

<h2>Findings ({{len .Findings}})</h2>
<table><thead><tr><th>Status</th><th>Algorithm</th><th>Rule and detector</th><th>Location</th><th>Evidence and facts</th><th>Remediation</th></tr></thead><tbody>
{{range .Findings}}<tr><td>{{if .Suppressed}}<span class="badge SUPPRESSED">SUPPRESSED</span><br><small>{{.SuppressionID}}</small>{{else}}<span class="badge {{.Status}}">{{.Status}}</span>{{end}}</td><td>{{.Algorithm}}<br><small>{{.Use}}</small></td><td><code>{{.RuleID}}@{{.RuleVersion}}</code><br><small>{{.Detector}} · {{.EvidenceKind}} · {{.Confidence}}</small></td><td>{{if .Locations}}{{range .Locations}}<code>{{.File}}:{{.Line}}</code><br>{{end}}{{else}}<code>{{.Location.File}}{{if .Location.Line}}:{{.Location.Line}}{{end}}</code>{{end}}</td><td><code>{{.Evidence}}</code>{{if .SemanticFacts}}<br>{{range .SemanticFacts}}<small><code>{{.}}</code></small><br>{{end}}{{end}}</td><td>{{.Remediation}}</td></tr>
{{else}}<tr><td colspan="6">{{if .Errors}}No findings are shown because collection did not complete.{{else}}No recognized cryptography was found; absence of evidence is not evidence of readiness.{{end}}</td></tr>{{end}}
</tbody></table>

{{if .Suppressions}}<h2>Suppressions ({{len .Suppressions}})</h2><table><tr><th>State</th><th>ID / rule</th><th>Target</th><th>Governance</th></tr>{{range .Suppressions}}<tr><td>{{if .Used}}Used{{else}}Unused{{end}}</td><td><code>{{.ID}}</code><br><small>{{.RuleID}}</small></td><td><code>{{.Path}}{{if .Line}}:{{.Line}}{{end}}</code></td><td>{{.Owner}}<br>{{.Justification}}<br><small>Expires {{.Expires}}</small></td></tr>{{end}}</table>{{end}}

{{if .CBOM}}<h2>CBOM ({{len .CBOM}})</h2><table><tr><th>Component</th><th>Algorithms</th></tr>{{range .CBOM}}<tr><td><code>{{.Path}}</code></td><td>{{range .Algorithms}}<span>{{.}} </span>{{end}}</td></tr>{{end}}</table>{{end}}
</main></body></html>`))

func HTML(path string, report model.Report) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return page.Execute(file, report)
}

func EnsureDir(path string) error { return os.MkdirAll(filepath.Clean(path), 0o755) }
