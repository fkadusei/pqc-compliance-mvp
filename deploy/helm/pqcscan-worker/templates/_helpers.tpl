{{- define "pqcscan-worker.name" -}}
pqcscan-worker
{{- end -}}

{{- define "pqcscan-worker.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "pqcscan-worker.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-worker.labels" -}}
app.kubernetes.io/name: {{ include "pqcscan-worker.name" . }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/part-of: pqcscan
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "pqcscan-worker.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pqcscan-worker.name" . }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
