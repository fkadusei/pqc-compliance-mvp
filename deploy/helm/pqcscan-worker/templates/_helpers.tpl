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

{{- define "pqcscan-worker.workerCertificatePolicyName" -}}
{{- printf "%s-%s-worker-client-cert" .Release.Name (sha256sum .Release.Namespace | trunc 8) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-worker.brokerClientCertificatePolicyName" -}}
{{- printf "%s-%s-worker-broker-client-cert" .Release.Name (sha256sum .Release.Namespace | trunc 8) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-worker.brokerServerCertificatePolicyName" -}}
{{- printf "%s-%s-worker-broker-server-cert" .Release.Name (sha256sum .Release.Namespace | trunc 8) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pqcscan-worker.validate" -}}
{{- if and (eq .Values.identity.mode "secretsStore") (or (eq .Values.identity.workerClientSecretProviderClass .Values.identity.brokerClientSecretProviderClass) (eq .Values.identity.workerClientSecretProviderClass .Values.identity.brokerServerSecretProviderClass) (eq .Values.identity.brokerClientSecretProviderClass .Values.identity.brokerServerSecretProviderClass)) -}}
{{- fail "worker client, broker client, and broker server identity provider classes must be distinct" -}}
{{- end -}}
{{- if and (ne .Values.identity.mode "secretsStore") (ne .Values.identity.mode "certManagerCSI") -}}
{{- fail "identity.mode must be secretsStore or certManagerCSI" -}}
{{- end -}}
{{- if eq .Values.identity.mode "certManagerCSI" -}}
{{- $issuerName := required "identity.certManager.issuerName is required in certManagerCSI mode" .Values.identity.certManager.issuerName -}}
{{- $serverIssuerName := required "identity.certManager.brokerServerIssuerName is required in certManagerCSI mode" .Values.identity.certManager.brokerServerIssuerName -}}
{{- if eq $issuerName $serverIssuerName }}{{ fail "client and broker server issuers must be distinct" }}{{ end -}}
{{- $organizationID := required "identity.certManager.organizationID is required in certManagerCSI mode" .Values.identity.certManager.organizationID -}}
{{- if ne .Values.platformProfile "kubernetes" }}{{ fail "certManagerCSI mode is not qualified for the OpenShift profile" }}{{ end -}}
{{- end -}}
{{- if or (eq .Values.config.existingConfigMap .Values.broker.config.existingConfigMap) (eq .Values.config.existingConfigMap .Values.broker.publicTrust.existingConfigMap) (eq .Values.broker.config.existingConfigMap .Values.broker.publicTrust.existingConfigMap) -}}
{{- fail "worker config, broker config, and broker public trust ConfigMaps must be distinct" -}}
{{- end -}}
{{- end -}}
