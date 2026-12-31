{{- define "ai-harness.validate" -}}
{{- if contains "example.invalid" .Values.image.repository -}}
{{- fail "image.repository contains an unconfigured example.invalid placeholder" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be set to an immutable 64-hex sha256 digest (sha256:...)" -}}
{{- end -}}
{{- range $name, $url := dict "policyBaseUrl" .Values.endpoints.policyBaseUrl "inferenceBaseUrl" .Values.endpoints.inferenceBaseUrl "connectorBaseUrl" .Values.endpoints.connectorBaseUrl -}}
{{- if contains "example.invalid" $url -}}
{{- fail (printf "endpoints.%s contains an unconfigured example.invalid placeholder" $name) -}}
{{- end -}}
{{- if not (hasPrefix "https://" $url) -}}
{{- fail (printf "endpoints.%s must use https://" $name) -}}
{{- end -}}
{{- end -}}
{{- if contains "example.invalid" .Values.postgres.host -}}
{{- fail "postgres.host contains an unconfigured example.invalid placeholder" -}}
{{- end -}}
{{- if ge (int .Values.api.pdbMinAvailable) (int .Values.api.minReplicas) -}}
{{- fail "api.pdbMinAvailable must be strictly less than api.minReplicas to allow rolling updates" -}}
{{- end -}}
{{- if ge (int .Values.worker.pdbMinAvailable) (int .Values.worker.replicas) -}}
{{- fail "worker.pdbMinAvailable must be strictly less than worker.replicas to allow rolling updates" -}}
{{- end -}}
{{- end -}}

{{- define "ai-harness.image" -}}
{{- include "ai-harness.validate" . -}}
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
