{{- define "oa.labels" -}}
app.kubernetes.io/name: open-approval
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}

{{- define "oa.image" -}}
{{- if .Values.image.digest -}}
{{- if .Values.image.tag }}{{ fail "Choose either image.tag or image.digest" }}{{ end -}}
{{ printf "%s@%s" .Values.image.repository .Values.image.digest | quote }}
{{- else -}}
{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) | quote }}
{{- end }}
{{- end }}

{{- define "oa.pod" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  seccompProfile:
    type: RuntimeDefault
{{- end }}

{{- define "oa.container" -}}
image: {{ include "oa.image" . }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
{{- end }}

{{- define "oa.probes" -}}
livenessProbe:
  httpGet: {path: /healthz, port: metrics}
readinessProbe:
  httpGet: {path: /readyz, port: metrics}
  timeoutSeconds: 3
{{- end }}
