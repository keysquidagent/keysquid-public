{{- define "keysquid-operator.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "keysquid-operator.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "keysquid-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "keysquid-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "keysquid-operator.labels" -}}
{{ include "keysquid-operator.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "keysquid-operator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "keysquid-operator.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "keysquid-operator.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* Least-privilege rules shared by the ClusterRole and the per-namespace Roles. */}}
{{- define "keysquid-operator.rules" -}}
- apiGroups: [secrets.keysquid.com]
  resources: [keysquidsecrets]
  verbs: [get, list, watch]
- apiGroups: [secrets.keysquid.com]
  resources: [keysquidsecrets/status]
  verbs: [get, patch]
# By name only: no list/watch (can't enumerate Secrets), no delete (owner references handle cleanup).
- apiGroups: [""]
  resources: [secrets]
  verbs: [get, create, update]
- apiGroups: [""]
  resources: [serviceaccounts/token]
  verbs: [create]
- apiGroups: [apps]
  resources: [deployments, statefulsets, daemonsets]
  verbs: [patch]
{{- end -}}
