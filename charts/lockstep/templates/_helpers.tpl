{{/* Names */}}
{{- define "lockstep.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "lockstep.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "lockstep.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "lockstep.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "lockstep.selectorLabels" -}}
app.kubernetes.io/name: {{ include "lockstep.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "lockstep.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "lockstep.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "lockstep.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{- define "lockstep.sessionSecretName" -}}
{{- default (printf "%s-session" (include "lockstep.fullname" .)) .Values.session.existingSecret }}
{{- end }}

{{- define "lockstep.sessionSecretKey" -}}
{{- if .Values.session.existingSecret }}{{ .Values.session.existingSecretKey }}{{ else }}session-key{{ end }}
{{- end }}

{{/* Mount the service account token only when Kubernetes auth needs it, unless forced. */}}
{{- define "lockstep.automountToken" -}}
{{- $a := .Values.serviceAccount.automountToken }}
{{- if eq (toString $a) "auto" }}{{ .Values.kubernetesAuth.enabled }}{{ else }}{{ $a }}{{ end }}
{{- end }}

{{/* Preset Vault connections as the JSON the app expects. */}}
{{- define "lockstep.presets" -}}
{{- if and .Values.managedState.configMap .Values.managedState.secret }}{{ fail "managedState: set configMap or secret, not both" }}{{ end }}
{{- $out := list }}
{{- range .Values.vaults }}
{{- if not (and .name .url) }}{{ fail "each entry in vaults needs a name and a url" }}{{ end }}
{{- $v := dict "name" .name "url" .url }}
{{- with .browserUrl }}{{ $_ := set $v "browser_url" . }}{{ end }}
{{- with .namespace }}{{ $_ := set $v "namespace" . }}{{ end }}
{{- if hasKey . "writable" }}{{ $_ := set $v "writable" .writable }}{{ end }}
{{- if hasKey . "allowDestroy" }}{{ $_ := set $v "allow_destroy" .allowDestroy }}{{ end }}
{{- with .writePaths }}{{ $_ := set $v "write_paths" . }}{{ end }}
{{- with .denyPaths }}{{ $_ := set $v "deny_paths" . }}{{ end }}
{{- with .approvals }}{{ $_ := set $v "approvals" . }}{{ end }}
{{- with .approverPolicies }}{{ $_ := set $v "approver_policies" . }}{{ end }}
{{- with .exportMode }}{{ $_ := set $v "export" . }}{{ end }}
{{- with .exportProtection }}{{ $_ := set $v "export_protection" . }}{{ end }}
{{- with .managedBy }}{{ $_ := set $v "managed_by" . }}{{ end }}
{{- with .managedState }}
{{- if not (or $.Values.managedState.configMap $.Values.managedState.secret) }}{{ fail "vaults[].managedState needs managedState.configMap or managedState.secret" }}{{ end }}
{{- $files := list }}{{ range . }}{{ $files = append $files (printf "/etc/lockstep/managed/%s" .) }}{{ end }}
{{- $_ := set $v "managed_state" $files }}
{{- end }}
{{- with .managedWrites }}{{ $_ := set $v "managed_writes" . }}{{ end }}
{{- $out = append $out $v }}
{{- end }}
{{- toJson $out }}
{{- end }}

{{/* Shared comparison profiles as the JSON the app expects (camelCase values -> snake_case). */}}
{{- define "lockstep.profiles" -}}
{{- $out := list }}
{{- range .Values.profiles }}
{{- $p := dict "name" .name }}
{{- with .description }}{{ $_ := set $p "description" . }}{{ end }}
{{- with .leftMount }}{{ $_ := set $p "left_mount" . }}{{ end }}
{{- with .leftPrefix }}{{ $_ := set $p "left_prefix" . }}{{ end }}
{{- with .rightMount }}{{ $_ := set $p "right_mount" . }}{{ end }}
{{- with .rightPrefix }}{{ $_ := set $p "right_prefix" . }}{{ end }}
{{- $r := .rules | default dict }}
{{- $keys := list }}
{{- range $r.ignoreKeys }}{{ $keys = append $keys (dict "key" .key "path" (.path | default "**")) }}{{ end }}
{{- $_ := set $p "rules" (dict "mappings" ($r.mappings | default list) "ignore_keys" $keys "ignore_paths" ($r.ignorePaths | default list) "rewrites" ($r.rewrites | default list)) }}
{{- $out = append $out $p }}
{{- end }}
{{- toJson $out }}
{{- end }}

{{/* Sanity checks that would otherwise only show up at runtime. */}}
{{- define "lockstep.validate" -}}
{{- if and .Values.kubernetesAuth.enabled (eq (include "lockstep.automountToken" .) "false") }}
{{- fail "kubernetesAuth.enabled needs the service account token: set serviceAccount.automountToken to auto or true" }}
{{- end }}
{{- if and (not .Values.vaults) (not .Values.allowCustomConnections) }}
{{- fail "configure at least one entry in vaults, or set allowCustomConnections: true" }}
{{- end }}
{{- $names := list }}
{{- range .Values.profiles }}
{{- if has .name $names }}{{ fail (printf "profiles: the name %q is used twice" .name) }}{{ end }}
{{- $names = append $names .name }}
{{- end }}
{{- if and .Values.vaultTls.caBundle.configMap .Values.vaultTls.caBundle.secret }}
{{- fail "vaultTls.caBundle: set configMap or secret, not both" }}
{{- end }}
{{- with .Values.driftCheck }}
{{- if .enabled }}
{{- range $which, $s := dict "left" .left "right" .right }}
{{- if or (not $s.addr) (not $s.mount) }}
{{- fail (printf "driftCheck.%s needs addr and mount" $which) }}
{{- end }}
{{- if and (not $s.role) (not $s.tokenSecret.name) }}
{{- fail (printf "driftCheck.%s: set role (kubernetes auth) or tokenSecret.name" $which) }}
{{- end }}
{{- end }}
{{- if and .baseline .baselineConfigMap.name }}
{{- fail "driftCheck: set baseline or baselineConfigMap, not both" }}
{{- end }}
{{- if and (has .failOn (list "new" "changed")) (not (or .baseline .baselineConfigMap.name)) }}
{{- fail (printf "driftCheck.failOn %s needs a baseline" .failOn) }}
{{- end }}
{{- end }}
{{- end }}
{{- with .Values.configDrift }}
{{- if .enabled }}
{{- if not .vault.addr }}
{{- fail "configDrift.vault needs addr" }}
{{- end }}
{{- if and (not .vault.role) (not .vault.tokenSecret.name) }}
{{- fail "configDrift.vault: set role (kubernetes auth) or tokenSecret.name" }}
{{- end }}
{{- if not .state.files }}
{{- fail "configDrift.state.files: name the state files to compare with" }}
{{- end }}
{{- if eq (empty .state.configMap) (empty .state.secret) }}
{{- fail "configDrift.state: set configMap or secret (one of them)" }}
{{- end }}
{{- if and (or .baselines.config .baselines.policies) (not .baselines.configMap) }}
{{- fail "configDrift.baselines: set configMap, which holds the baselines" }}
{{- end }}
{{- if and .requireSigned (or (not .waivers) .baselines.config .baselines.policies) }}
{{- fail "configDrift.requireSigned checks the waivers: set waivers, and no baselines (they can't be signed)" }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{- define "lockstep.driftName" -}}
{{- printf "%s-drift-check" (include "lockstep.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "lockstep.driftServiceAccountName" -}}
{{- if .Values.driftCheck.serviceAccount.create }}
{{- default (include "lockstep.driftName" .) .Values.driftCheck.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.driftCheck.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "lockstep.driftSelectorLabels" -}}
app.kubernetes.io/name: {{ include "lockstep.name" . }}-drift-check
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: drift-check
{{- end }}

{{- define "lockstep.configDriftName" -}}
{{- printf "%s-config-drift" (include "lockstep.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "lockstep.configDriftServiceAccountName" -}}
{{- if .Values.configDrift.serviceAccount.create }}
{{- default (include "lockstep.configDriftName" .) .Values.configDrift.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.configDrift.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "lockstep.configDriftSelectorLabels" -}}
app.kubernetes.io/name: {{ include "lockstep.name" . }}-config-drift
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: config-drift
{{- end }}
