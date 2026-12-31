{{- define "netra.name" -}}netra{{- end -}}
{{- define "netra.labels" -}}
app.kubernetes.io/name: {{ include "netra.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "netra.authSecretName" -}}
{{- if .Values.auth.existingSecret -}}
{{ .Values.auth.existingSecret }}
{{- else -}}
netra-auth
{{- end -}}
{{- end -}}
{{/* The keys of the netra-auth Secret, decided once per render so the Secret and the pods' checksum annotations agree: the value if set, else what the Secret already holds, else generated. The API key is also the dashboard password, so it is 16 characters; the agent key is a machine credential and stays 64. */}}
{{- define "netra.authKeys" -}}
{{- if not (hasKey .Values "_authKeys") -}}
{{- $apiKey := .Values.auth.apiKey | default "" | toString -}}
{{- $agentKey := .Values.auth.agentKey | default "" | toString -}}
{{- if not .Values.auth.allowUnauthenticated -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace "netra-auth" -}}
{{- $data := dict -}}
{{- if and $existing $existing.data -}}{{- $data = $existing.data -}}{{- end -}}
{{- if not $apiKey -}}
{{- $apiKey = ternary (index $data "api-key" | default "" | b64dec) (randAlphaNum 16) (hasKey $data "api-key") -}}
{{- end -}}
{{- if not $agentKey -}}
{{- $agentKey = ternary (index $data "agent-key" | default "" | b64dec) (randAlphaNum 64) (hasKey $data "agent-key") -}}
{{- end -}}
{{- end -}}
{{- $_ := set .Values "_authKeys" (dict "apiKey" $apiKey "agentKey" $agentKey) -}}
{{- end -}}
{{- end -}}
{{/* Pod annotations that change when a key changes, because the keys reach the pods as environment variables, which only a restart re-reads. With auth.existingSecret the Secret is looked up, so the next helm upgrade after a rotation restarts the pods. The controller's hash covers all the keys together, so the random agent key also protects a short, hand-chosen API key from being guessed from the hash. */}}
{{- define "netra.controllerKeysChecksum" -}}
{{- if .Values.auth.existingSecret -}}
{{- $s := lookup "v1" "Secret" .Release.Namespace .Values.auth.existingSecret -}}
{{- if $s -}}{{- toJson $s.data | sha256sum -}}{{- else -}}{{- "" | sha256sum -}}{{- end -}}
{{- else -}}
{{- include "netra.authKeys" . -}}
{{- $k := index .Values "_authKeys" -}}
{{- printf "%s\n%s\n%s" $k.apiKey $k.agentKey (.Values.auth.metricsToken | default "" | toString) | sha256sum -}}
{{- end -}}
{{- end -}}
{{- define "netra.agentKeyChecksum" -}}
{{- if .Values.auth.existingSecret -}}
{{- $s := lookup "v1" "Secret" .Release.Namespace .Values.auth.existingSecret -}}
{{- $d := dict -}}
{{- if and $s $s.data -}}{{- $d = $s.data -}}{{- end -}}
{{- index $d "agent-key" | default "" | sha256sum -}}
{{- else -}}
{{- include "netra.authKeys" . -}}
{{- (index .Values "_authKeys").agentKey | sha256sum -}}
{{- end -}}
{{- end -}}
{{- define "netra.lokiLabels" -}}
{{- $pairs := list -}}
{{- range $k, $v := .Values.loki.labels -}}
{{- $pairs = append $pairs (printf "%s=%s" $k ($v | toString)) -}}
{{- end -}}
{{- join "," $pairs -}}
{{- end -}}
{{- define "netra.mtlsMode" -}}
{{- $m := (.Values.mtls.mode | default "off" | toString | lower) -}}
{{- if not (has $m (list "off" "optional" "required")) -}}
{{- fail (printf "mtls.mode=%q: want off, optional or required" $m) -}}
{{- end -}}
{{- if and (ne $m "off") (not .Values.tls.enabled) -}}
{{- fail "mtls.mode needs tls.enabled=true (a client certificate cannot be requested over plain HTTP)" -}}
{{- end -}}
{{- if and (ne $m "off") (not (include "netra.mtlsSecret" .)) -}}
{{- fail "mtls.mode needs mtls.secretName (a Secret with ca.crt, tls.crt, tls.key) or mtls.certManager.enabled with an issuerRef" -}}
{{- end -}}
{{- $m -}}
{{- end -}}
{{- define "netra.mtlsSecret" -}}
{{- if .Values.mtls.secretName -}}
{{ .Values.mtls.secretName }}
{{- else if .Values.mtls.certManager.enabled -}}
netra-agent-mtls
{{- end -}}
{{- end -}}

{{/* The Secret that holds the controller's serving certificate: the one the operator names, else the chart's own stable one, else empty (a cert minted per pod start). */}}
{{- define "netra.tlsSecret" -}}
{{- if .Values.tls.existingSecret -}}
{{- .Values.tls.existingSecret -}}
{{- else if .Values.tls.persistCert -}}
netra-tls
{{- end -}}
{{- end -}}
