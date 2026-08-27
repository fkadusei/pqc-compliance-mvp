package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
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
	return writeAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(append(body, '\n'))
		return err
	})
}

var page = template.Must(template.New("report").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Cryptographic posture report</title>
<style>
:root{color-scheme:light;--page:#fafbfc;--panel:#fff;--text:#172033;--muted:#667085;--soft:#f4f6f8;--line:#ddd;--shadow:#0001;--alert-bg:#fff4f2;--alert:#b42318}
:root[data-theme="dark"]{color-scheme:dark;--page:#0d1117;--panel:#161b22;--text:#e6edf3;--muted:#9da7b3;--soft:#21262d;--line:#30363d;--shadow:#0008;--alert-bg:#321c1c;--alert:#ff7b72}
body{font:15px system-ui;margin:2rem;color:var(--text);background:var(--page)}main{max-width:1100px;margin:auto;background:var(--panel);padding:2rem;border-radius:.75rem;box-shadow:0 1px 4px var(--shadow)}
.badge{display:inline-block;padding:.35rem .7rem;border-radius:1rem;color:white;background:#687386}.RED,.DISALLOWED{background:#b42318}.YELLOW,.DEPRECATED,.LEGACY_USE{background:#b7791f}.GREEN,.ACCEPTABLE{background:#16803a}.GRAY,.REVIEW_REQUIRED,.NOT_APPLICABLE{background:#687386}.SUPPRESSED{background:#475467}
.toolbar{display:flex;justify-content:flex-end}.theme-toggle{border:1px solid var(--line);background:var(--soft);color:var(--text);padding:.5rem .75rem;border-radius:.5rem;cursor:pointer}.theme-toggle:focus-visible{outline:3px solid #58a6ff;outline-offset:2px}
.alert{border:2px solid var(--alert);background:var(--alert-bg);padding:1rem 1.2rem;border-radius:.6rem;margin:1rem 0}.alert h2{color:var(--alert);margin:.1rem 0 .4rem}.coverage{display:flex;gap:1rem;flex-wrap:wrap}.metric{padding:.7rem 1rem;background:var(--soft);border-radius:.5rem}
.posture{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem;margin:1.25rem 0}.posture-card{background:var(--soft);padding:1rem;border-radius:.6rem}.posture-card h2{font-size:1rem;margin:0 0 .65rem}.posture-card p{margin:.75rem 0 0}
table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{padding:.65rem;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}code{font-size:.85rem;overflow-wrap:anywhere}small,.muted{color:var(--muted)}
</style></head><body><main>
<div class="toolbar"><button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to dark mode" aria-pressed="false">Dark mode</button></div>
<h1>Cryptographic posture</h1>
<div class="posture">
<section class="posture-card"><h2>PQC readiness</h2><span class="badge {{.Status}}">{{.Status}}</span>{{if .Conclusion}}<p>{{.Conclusion}}</p>{{end}}</section>
{{with .Classical}}<section class="posture-card"><h2>Classical security</h2><span class="badge {{.Status}}">{{.Status}}</span><p>{{.Conclusion}}</p></section>{{end}}
{{with .Standards}}<section class="posture-card"><h2>Standards compliance</h2><span class="badge {{.Status}}">{{.Status}}</span><p>{{.Profile}} · {{.Version}}</p><p>{{.Conclusion}}</p></section>{{end}}
</div>
<p class="muted"><small>PQC readiness, classical security, and standards compliance are independent decisions. A classical algorithm can meet today's minimum strength and still be quantum-vulnerable.</small></p>
<p><strong>Target:</strong> {{.Target}}<br>
<strong>Asset:</strong> {{.Asset.Name}} ({{.Asset.Type}}){{if .Asset.Platform}}<br><strong>Platform:</strong> {{.Asset.Platform}}{{end}}
{{with .Asset.Owner}}<br><strong>Owner:</strong> {{if .Name}}{{.Name}}{{end}}{{if .Team}}{{if .Name}} · {{end}}{{.Team}}{{end}}{{if .Email}} · {{.Email}}{{end}}{{end}}<br>
<strong>Last scanned:</strong> {{.Asset.LastScanned.Format "2006-01-02 15:04:05 UTC"}}<br>
<small>Schema {{.SchemaVersion}} · pqcscan {{.ToolVersion}}</small></p>

{{if .Conclusion}}<section><h2>Assessment: PQC readiness</h2><p>{{.Conclusion}}</p></section>{{end}}

{{if .Errors}}<section class="alert"><h2>Scan incomplete</h2>
<p>No readiness conclusion can be made for portions of this target because collection failed.</p>
<table><thead><tr><th>Scanner</th><th>Target</th><th>Error</th></tr></thead><tbody>{{range .Errors}}<tr><td>{{.Scanner}}</td><td><code>{{.Target}}</code></td><td>{{.Message}}</td></tr>{{end}}</tbody></table>
</section>{{end}}

<h2>{{if eq .Asset.Type "tls-endpoint"}}Endpoint collection{{else}}Coverage{{end}}</h2>
<div class="coverage">
{{if eq .Asset.Type "tls-endpoint"}}
<span class="metric">Endpoints attempted: {{.Coverage.FilesDiscovered}}</span><span class="metric">Handshakes completed: {{.Coverage.FilesScanned}}</span><span class="metric">Failed: {{.Coverage.FilesFailed}}</span>
{{else}}
<span class="metric">Files discovered: {{.Coverage.FilesDiscovered}}</span><span class="metric">Source files analyzed: {{.Coverage.FilesScanned}}</span><span class="metric">Manifests analyzed: {{.Coverage.ManifestsAnalyzed}}</span><span class="metric">Certificates analyzed: {{.Coverage.CertificatesAnalyzed}}</span><span class="metric">Intentionally ignored: {{.Coverage.FilesIgnored}}</span><span class="metric">Unsupported: {{.Coverage.FilesUnsupported}}</span><span class="metric">Source analysis failures: {{.Coverage.FilesFailed}}</span><span class="metric">Manifest failures: {{.Coverage.ManifestsFailed}}</span><span class="metric">Certificate failures: {{.Coverage.CertificatesFailed}}</span><span class="metric">Certificate candidates not parsed: {{.Coverage.CertificatesIgnored}}</span>
{{end}}
</div>
{{if ne .Asset.Type "tls-endpoint"}}<p class="muted"><small>Files discovered counts files outside excluded dependency, build, and version-control directories. Source, dependency-manifest, and public-certificate analysis are reported separately; collector counts can overlap and must not be added together. Intentionally ignored documentation and build metadata do not affect readiness; unsupported files, unparsed certificate candidates, or analysis failures prevent complete coverage.</small></p>{{end}}
{{if .Coverage.UnsupportedExtensions}}<p><small>Unsupported extensions: {{range .Coverage.UnsupportedExtensions}}{{.}} {{end}}</small></p>{{end}}

<h2>Findings ({{len .Findings}})</h2>
<table><thead><tr><th>Posture</th><th>Algorithm</th><th>Rule and detector</th><th>Location</th><th>Evidence and facts</th><th>Remediation</th></tr></thead><tbody>
{{range .Findings}}<tr><td>{{if .Suppressed}}<span class="badge SUPPRESSED">SUPPRESSED</span><br><small>{{.SuppressionID}} · excluded from aggregate decisions</small><br>{{end}}<small>PQC</small><br><span class="badge {{.Status}}">{{.Status}}</span>{{with .Classical}}<br><small>Classical</small><br><span class="badge {{.Status}}">{{.Status}}</span><br><small>{{.Reason}}{{if .StrengthBits}} · {{.StrengthBits}}-bit strength{{end}}</small>{{if .Operation}}<br><small>Operation: <code>{{.Operation}}</code>{{if .OperationConfidence}} · {{.OperationConfidence}} confidence{{end}}</small>{{end}}{{end}}{{range .Standards}}<br><small>{{.Profile}} · {{.Reference}}</small><br><span class="badge {{.Status}}">{{.Status}}</span><br><small>{{.Reason}}</small>{{end}}</td><td>{{.Algorithm}}<br><small>{{.Use}}</small>{{with .Parameters}}{{if .KeySizeBits}}<br><small>Key size: {{.KeySizeBits}} bits</small>{{end}}{{if .EstimatedSecurityStrengthBits}}<br><small>Estimated strength: {{.EstimatedSecurityStrengthBits}} bits</small>{{end}}{{if .Curve}}<br><small>Curve: {{.Curve}}</small>{{end}}{{if .CipherMode}}<br><small>Mode: {{.CipherMode}}</small>{{end}}{{if .Padding}}<br><small>Padding: {{.Padding}}</small>{{end}}{{if .Digest}}<br><small>Digest: {{.Digest}}</small>{{end}}{{if .ProtocolVersion}}<br><small>Protocol: {{.ProtocolVersion}}</small>{{end}}{{if .KeyEstablishmentGroup}}<br><small>Group: {{.KeyEstablishmentGroup}}</small>{{end}}{{end}}</td><td><code>{{.RuleID}}@{{.RuleVersion}}</code><br><small>{{.Detector}} · {{.EvidenceKind}} · {{.Confidence}}</small></td><td>{{if .Locations}}{{range .Locations}}<code>{{.File}}:{{.Line}}</code><br>{{end}}{{else}}<code>{{.Location.File}}{{if .Location.Line}}:{{.Location.Line}}{{end}}</code>{{end}}</td><td><code>{{.Evidence}}</code>{{if .SemanticFacts}}<br>{{range .SemanticFacts}}<small><code>{{.}}</code></small><br>{{end}}{{end}}</td><td>{{.Remediation}}</td></tr>
{{else}}<tr><td colspan="6">{{if .Errors}}No findings are shown because collection did not complete.{{else}}No recognized cryptography was found; absence of evidence is not evidence of readiness.{{end}}</td></tr>{{end}}
</tbody></table>

{{if .Suppressions}}<h2>Suppressions ({{len .Suppressions}})</h2><table><tr><th>State</th><th>ID / rule</th><th>Target</th><th>Governance</th></tr>{{range .Suppressions}}<tr><td>{{if .Used}}Used{{else}}Unused{{end}}</td><td><code>{{.ID}}</code><br><small>{{.RuleID}}</small></td><td><code>{{.Path}}{{if .Line}}:{{.Line}}{{end}}</code></td><td>{{.Owner}}<br>{{.Justification}}<br><small>Expires {{.Expires}}</small></td></tr>{{end}}</table>{{end}}

{{if .CBOM}}<h2>CBOM ({{len .CBOM}})</h2><table><tr><th>Component</th><th>Type</th><th>Version / scope</th><th>Algorithms</th></tr>{{range .CBOM}}<tr><td><strong>{{.Name}}</strong><br><code>{{.Path}}</code></td><td>{{.Type}}{{if .Ecosystem}}<br><small>{{.Ecosystem}}</small>{{end}}</td><td>{{.Version}}{{if .DependencyType}}<br><small>{{.DependencyType}}</small>{{end}}</td><td>{{range .Algorithms}}<span>{{.}} </span>{{else}}<span class="muted">Declared library; usage not inferred</span>{{end}}</td></tr>{{end}}</table>{{end}}
</main><script>
(function(){
  var root=document.documentElement,button=document.getElementById('theme-toggle'),stored='';
  try{stored=localStorage.getItem('pqcscan-theme')||'';}catch(e){}
  var dark=stored?stored==='dark':window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches;
  function apply(){root.dataset.theme=dark?'dark':'light';button.textContent=dark?'Light mode':'Dark mode';button.setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');button.setAttribute('aria-pressed',String(dark));}
  button.addEventListener('click',function(){dark=!dark;try{localStorage.setItem('pqcscan-theme',dark?'dark':'light');}catch(e){}apply();});
  apply();
})();
</script></body></html>`))

func HTML(path string, report model.Report) error {
	return writeAtomic(path, func(writer io.Writer) error { return page.Execute(writer, report) })
}

func EnsureDir(path string) error {
	clean := filepath.Clean(path)
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("output directory must not be a symbolic link")
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return err
	}
	return os.Chmod(clean, 0o700)
}

func RefuseExisting(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("report output already exists: %s; choose a new --output directory or use --overwrite", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func writeAtomic(path string, write func(io.Writer) error) (err error) {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".pqcscan-report-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { temporary.Close(); os.Remove(temporaryPath) }()
	if err = temporary.Chmod(0o600); err != nil {
		return err
	}
	if err = write(temporary); err != nil {
		return err
	}
	if err = temporary.Sync(); err != nil {
		return err
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
