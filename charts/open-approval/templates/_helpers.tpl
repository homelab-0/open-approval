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

{{/* Keep each role intact, including on long release names. */}}
{{- define "oa.role" -}}
{{- $release := (index . 0).Release.Name -}}
{{- $role := index . 1 -}}
{{- if gt (len (printf "oa-%s-%s" $release $role)) 63 -}}
{{- $release = printf "%s-%s" (trunc 34 $release | trimSuffix "-") (sha256sum $release | trunc 8) -}}
{{- end -}}
{{- printf "oa-%s-%s" $release $role -}}
{{- end }}

{{- define "oa.workloadMount" -}}
- {name: workload-api, mountPath: /spiffe-workload-api, readOnly: true}
{{- end }}

{{- define "oa.workloadVolume" -}}
- name: workload-api
  csi:
    driver: csi.spiffe.io
    readOnly: true
{{- end }}

{{- define "oa.workloadEnv" -}}
{{- $root := index . 0 -}}
{{- $role := index . 1 -}}
{{- $gate := eq $role "protected-gate" -}}
{{- $domain := $root.Values.workload.trustDomain -}}
{{- $prefix := printf "spiffe://%s/ns/%s/sa/" $domain $root.Release.Namespace -}}
{{- $peers := list (printf "%s%s" $prefix (include "oa.role" (list $root "protected-gate"))) -}}
{{- if $gate -}}
{{- $peers = list -}}
{{- range $root.Values.workload.clients -}}
{{- $peers = append $peers (printf "spiffe://%s/ns/%s/sa/%s" $domain .namespace .serviceAccount) -}}
{{- end -}}
{{- end -}}
- name: SPIFFE_ENDPOINT_SOCKET
  value: unix:///spiffe-workload-api/spire-agent.sock
- name: OA_WORKLOAD_ADDR
  value: {{ ternary ":8443" ":8444" $gate | quote }}
- name: OA_SPIFFE_ID
  value: {{ printf "%s%s" $prefix (include "oa.role" (list $root $role)) | quote }}
- name: OA_SPIFFE_PEERS
  value: {{ join "," $peers | quote }}
{{- if $gate }}
- name: OA_SPIFFE_SERVICE_ID
  value: {{ printf "%s%s" $prefix (include "oa.role" (list $root "service")) | quote }}
- name: OA_WORKLOAD_SERVICE_URL
  value: {{ printf "https://%s:8444" (include "oa.role" (list $root "protected-api")) | quote }}
{{- else }}
{{- with $root.Values.workload.sessionAuthority }}
- name: OA_SESSION_AUTHORITY_ID
  value: {{ printf "spiffe://%s/ns/%s/sa/%s" $domain .namespace .serviceAccount | quote }}
- name: OA_SESSION_AUTHORITY_URL
  value: {{ .url | quote }}
{{- end }}
{{- end }}
{{- end }}
