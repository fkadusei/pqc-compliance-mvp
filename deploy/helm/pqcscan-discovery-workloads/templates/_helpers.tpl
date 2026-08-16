{{- define "pqcscan-discovery.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/part-of: pqcscan
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "pqcscan-discovery.controllerName" -}}
{{- printf "%s-pqcscan-controller" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.collectorName" -}}
{{- printf "%s-pqcscan-collector" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.brokerName" -}}
{{- printf "%s-pqcscan-collector-broker" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.controllerPolicyName" -}}
{{- printf "%s-%s-controller-identity" .Release.Namespace .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.collectorPolicyName" -}}
{{- printf "%s-%s-collector-identity" .Release.Namespace .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.brokerClientPolicyName" -}}
{{- printf "%s-%s-broker-client" .Release.Namespace .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-discovery.brokerServerPolicyName" -}}
{{- printf "%s-%s-broker-server" .Release.Namespace .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
