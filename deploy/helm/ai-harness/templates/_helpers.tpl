{{- define "ai-harness.image" -}}
{{- if contains "REPLACE_ME" .Values.image.digest -}}
{{- fail "image.digest must be set to an immutable sha256 digest before installing" -}}
{{- end -}}
{{- if contains "example.invalid" .Values.endpoints.policyBaseUrl -}}
{{- fail "endpoints.policyBaseUrl contains an unconfigured placeholder" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- end -}}

{{- define "ai-harness.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "ai-harness.containerSecurityContext" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end -}}
