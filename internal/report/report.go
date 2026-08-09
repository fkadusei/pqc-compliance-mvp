package report

import (
	"encoding/json"
	"github.com/example/pqcscan/internal/model"
	"html/template"
	"os"
	"path/filepath"
)

func JSON(path string, r model.Report) error {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = ValidateJSON(b); e != nil {
		return e
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}

var page = template.Must(template.New("report").Parse(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PQC readiness report</title><style>body{font:15px system-ui;margin:2rem;color:#172033}main{max-width:1100px;margin:auto}.badge{display:inline-block;padding:.35rem .7rem;border-radius:1rem;color:white;background:#687386}.RED{background:#b42318}.YELLOW{background:#b7791f}.GREEN{background:#16803a}.GRAY{background:#687386}.SUPPRESSED{background:#475467}.coverage{display:flex;gap:1rem;flex-wrap:wrap}.metric{padding:.7rem 1rem;background:#f4f6f8;border-radius:.5rem}table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{padding:.65rem;text-align:left;border-bottom:1px solid #ddd;vertical-align:top}code{font-size:.85rem}small{color:#667085}</style></head><body><main><h1>PQC readiness: <span class="badge {{.Status}}">{{.Status}}</span></h1><p><strong>Target:</strong> {{.Target}}<br><small>Generated {{.GeneratedAt}} · schema {{.SchemaVersion}}</small></p><h2>Coverage</h2><div class="coverage"><span class="metric">Discovered: {{.Coverage.FilesDiscovered}}</span><span class="metric">Scanned: {{.Coverage.FilesScanned}}</span><span class="metric">Unsupported: {{.Coverage.FilesUnsupported}}</span><span class="metric">Failed: {{.Coverage.FilesFailed}}</span></div><p><small>Unsupported extensions: {{range .Coverage.UnsupportedExtensions}}{{.}} {{end}}</small></p><h2>Findings ({{len .Findings}})</h2><table><thead><tr><th>Status</th><th>Algorithm</th><th>Rule and detector</th><th>Location</th><th>Evidence</th></tr></thead><tbody>{{range .Findings}}<tr><td>{{if .Suppressed}}<span class="badge SUPPRESSED">SUPPRESSED</span><br><small>{{.SuppressionID}}</small>{{else}}<span class="badge {{.Status}}">{{.Status}}</span>{{end}}</td><td>{{.Algorithm}}<br><small>{{.Use}}</small></td><td><code>{{.RuleID}}@{{.RuleVersion}}</code><br><small>{{.Detector}} · {{.EvidenceKind}} · {{.Confidence}}</small></td><td>{{if .Locations}}{{range .Locations}}<code>{{.File}}:{{.Line}}</code><br>{{end}}{{else}}<code>{{.Location.File}}:{{.Location.Line}}</code>{{end}}</td><td><code>{{.Evidence}}</code></td></tr>{{else}}<tr><td colspan="5">No recognized crypto found; status is GRAY because absence of evidence is not evidence of readiness.</td></tr>{{end}}</tbody></table>{{if .Suppressions}}<h2>Suppressions ({{len .Suppressions}})</h2><table><tr><th>State</th><th>ID / rule</th><th>Target</th><th>Governance</th></tr>{{range .Suppressions}}<tr><td>{{if .Used}}Used{{else}}Unused{{end}}</td><td><code>{{.ID}}</code><br><small>{{.RuleID}}</small></td><td><code>{{.Path}}{{if .Line}}:{{.Line}}{{end}}</code></td><td>{{.Owner}}<br>{{.Justification}}<br><small>Expires {{.Expires}}</small></td></tr>{{end}}</table>{{end}}<h2>CBOM ({{len .CBOM}})</h2><table><tr><th>Component</th><th>Algorithms</th></tr>{{range .CBOM}}<tr><td><code>{{.Path}}</code></td><td>{{range .Algorithms}}<span>{{.}} </span>{{end}}</td></tr>{{end}}</table></main></body></html>`))

func HTML(path string, r model.Report) error {
	f, e := os.Create(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return page.Execute(f, r)
}
func EnsureDir(path string) error { return os.MkdirAll(filepath.Clean(path), 0755) }
