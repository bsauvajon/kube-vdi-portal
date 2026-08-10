{{- define "kube-vdi-workload-agent.name" -}}
kube-vdi-workload-agent
{{- end -}}

{{- define "kube-vdi-workload-agent.labels" -}}
app.kubernetes.io/name: {{ include "kube-vdi-workload-agent.name" . }}
app.kubernetes.io/part-of: kube-vdi
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version | replace "+" "_" }}
{{- end -}}
