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

{{- define "pqcscan-worker.brokerName" -}}
pqcscan-credential-broker
{{- end -}}

{{- define "pqcscan-worker.brokerFullname" -}}
{{- printf "%s-%s" .Release.Name (include "pqcscan-worker.brokerName" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-worker.brokerLabels" -}}
app.kubernetes.io/name: {{ include "pqcscan-worker.brokerName" . }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/part-of: pqcscan
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "pqcscan-worker.brokerSelectorLabels" -}}
app.kubernetes.io/name: {{ include "pqcscan-worker.brokerName" . }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "pqcscan-worker.validate" -}}
{{- if or (eq .Values.identity.workerClientSecretProviderClass .Values.identity.brokerClientSecretProviderClass) (eq .Values.identity.workerClientSecretProviderClass .Values.identity.brokerServerSecretProviderClass) (eq .Values.identity.brokerClientSecretProviderClass .Values.identity.brokerServerSecretProviderClass) -}}
{{- fail "worker client, broker client, and broker server identity provider classes must be distinct" -}}
{{- end -}}
{{- if or (eq .Values.config.existingConfigMap .Values.broker.config.existingConfigMap) (eq .Values.config.existingConfigMap .Values.broker.publicTrust.existingConfigMap) (eq .Values.broker.config.existingConfigMap .Values.broker.publicTrust.existingConfigMap) -}}
{{- fail "worker config, broker config, and broker public trust ConfigMaps must be distinct" -}}
{{- end -}}
{{- end -}}
