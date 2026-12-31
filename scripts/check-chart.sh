#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/open-approval
helm lint --strict "$chart"
helm template check "$chart" | kubeconform -strict -summary

server='networkPolicy.gatedServers[0]'
selector="$server.name=crm,$server.podLabels.run=crm,$server.port=8000"
digest="sha256:$(printf '%064d' 1)"
# Render the operator's exact values without running the installation commands.
awk -v digest="$digest" '
  /^cat > values.yaml <<EOF$/ { capture=1; next }
  capture && /^EOF$/ { exit }
  capture { found += sub(/[$]image_digest/, digest); print }
  END { if (found != 1) exit 1 }
' docs/deployment.md |
  helm template approval "$chart" -f - | kubeconform -strict -summary

expanded=$(helm template check "$chart" \
  --set replicaCount=2,gate.enabled=true,networkPolicy.enabled=true \
  --set networkPolicy.integrationNamespace=agents,ingress.enabled=true \
  --set ingress.tlsSecret=inbox-tls,policy.existingSecret=tenant-policy \
  --set discord.clientId=demo --set "$selector" --set-string image.digest="$digest")
kubeconform -strict -summary <<<"$expanded"
test "$(grep -Fc "image: \"ghcr.io/homelab-0/open-approval@$digest\"" <<<"$expanded")" -eq 3
test "$(grep -c '^kind: NetworkPolicy$' <<<"$expanded")" -eq 2
test "$(grep -c '^kind: PodDisruptionBudget$' <<<"$expanded")" -eq 1
if grep -q '^kind: Secret$' <<<"$expanded"; then
  echo 'The chart must only reference existing Secrets' >&2
  exit 1
fi

# Allow no chart ingress for externally managed inbox and metrics ports.
helm template check "$chart" --set-json 'networkPolicy={"enabled":true,"inboxSources":[],"metricsSources":[]}' |
  kubeconform -strict -summary
for key in inboxSources metricsSources; do
  src="networkPolicy.$key[0]"
  for bad in "$src.namespace=edge,$src.podLabels.app=edge" "networkPolicy.enabled=true,$src.namespace=edge" \
    "networkPolicy.enabled=true,$src.podLabels.app=edge" "networkPolicy.enabled=true,$src.namespace=wrong.name,$src.podLabels.app=edge"; do
    if helm template check "$chart" --set "$bad" >/dev/null 2>&1; then
      echo "Expected Helm to reject $bad" >&2
      exit 1
    fi
  done
done

# HTTPRoute and ServiceMonitor need CRDs provided by the operator.
helm template check "$chart" --set httpRoute.enabled=true,httpRoute.gatewayName=edge \
  --set serviceMonitor.enabled=true --set-string 'policy.inline=tenant: synthetic' >/dev/null

enabled='networkPolicy.enabled=true,gate.enabled=true'
for bad in 'replicaCount=0' 'migration.existingSecret=open-approval-service' \
  'dnsConfig.protectedGate.options[0].name=timeout,dnsConfig.protectedGate.options[0].value=1' \
  'dnsConfig.service.options[0].value=invalid' 'dnsConfig.gate.unrecognized=true' \
  'gate.enabled=true,gate.existingSecret=open-approval-owner' \
  'policy.existingConfigMap=one,policy.existingSecret=two' 'httpRoute.enabled=true' \
  'image.digest=sha256:bad' "image.tag=dev,image.digest=$digest" \
  "networkPolicy.enabled=true,$selector" "gate.enabled=true,$selector" \
  "$enabled,$server.name=crm,$server.port=8000" "$enabled,$selector,$server.port=0" \
  "$enabled,$selector,${selector//\[0\]/[1]}"; do
  if helm template check "$chart" --set "$bad" >/dev/null 2>&1; then
    echo "Expected Helm to reject $bad" >&2
    exit 1
  fi
done

# The protected listener requires an immutable image, its own peer bindings
# and ingress isolation, independently of the compatibility Gate.
workload='workload.enabled=true,workload.trustDomain=example.org'
client='workload.clients[0]'
caller="$client.namespace=agents,$client.serviceAccount=research,$client.podLabels.app=research"
protected="$workload,networkPolicy.enabled=true,image.digest=$digest"
for mode in true false; do
  helm template approval "$chart" -n approvals --set "$protected,$caller,gate.enabled=$mode" \
    --set-string 'dnsConfig.protectedGate.options[0].name=timeout,dnsConfig.protectedGate.options[0].value=1' | kubeconform -strict -summary
done
# Only the service can query the independently authenticated chat backend.
sa=workload.sessionAuthority
chat="$sa.namespace=chat,$sa.serviceAccount=sessions,$sa.url=https://sessions.chat.svc:8443"
rendered=$(helm template approval "$chart" -n approvals --set "$protected,$caller,$chat,gate.enabled=true")
test "$(grep -Fc 'name: OA_SESSION_AUTHORITY_' <<<"$rendered")" = 2
grep -Fq 'spiffe://example.org/ns/chat/sa/sessions' <<<"$rendered"
grep -Fq 'https://sessions.chat.svc:8443' <<<"$rendered"
kubeconform -strict -summary <<<"$rendered"
for bad in "$chat" "$protected,$caller,$sa.namespace=chat" \
  "$protected,$caller,$chat,$sa.url=http://chat.example.org" \
  "$protected,$caller,$chat,$sa.namespace=agents,$sa.serviceAccount=research" \
  "$protected,$caller,$chat,$sa.namespace=approvals,$sa.serviceAccount=oa-approval-protected-gate"; do
  if helm template approval "$chart" -n approvals --set "$bad" >/dev/null 2>&1; then
    echo "Invalid Session Authority configuration rendered" >&2
    exit 1
  fi
done
long=$(printf 'a%.0s' {1..53})
helm template "$long" "$chart" --set "$protected,$caller" | kubeconform -strict -summary
# An upgrade must preserve the existing metrics Service, even at Helm's length limit.
helm template "$long" "$chart" --set serviceMonitor.enabled=true --show-only templates/services.yaml |
  grep -Fx "  name: oa-$long-metric" >/dev/null
for bad in "$workload,$caller" "$protected" "$workload,$caller,networkPolicy.enabled=true" \
  "$workload,$caller,image.digest=$digest" "$protected,$caller,workload.trustDomain=" \
  "$protected,$caller,workload.trustDomain=spiffe://example.org" \
  "$protected,$client.namespace=agents,$client.serviceAccount=research" \
  "$protected,$caller,$client.serviceAccount=default" \
  "$protected,$caller,$client.namespace=approvals,$client.serviceAccount=oa-approval-service" \
  "$protected,$caller,$client.namespace=approvals,$client.serviceAccount=oa-approval-protected-gate" \
  "$protected,$caller,$client.namespace=approvals,$client.serviceAccount=oa-approval-gate" \
  "$protected,$caller,${caller//\[0\]/[1]}"; do
  if helm template approval "$chart" -n approvals --set "$bad" >/dev/null 2>&1; then
    echo "Expected Helm to reject $bad" >&2
    exit 1
  fi
done
# Activation adds one isolated downstream and switches to operation readiness.
provider="workload.servers[0].name=crm,workload.servers[0].port=8000,workload.servers[0].podLabels.app=crm"
routes="workload.existingSecret=protected-routes"
helm template approval "$chart" -n approvals --set "$protected,$caller,$provider,$routes" | kubeconform -strict -summary
# Identical pod labels in different namespaces select different pods.
remote="$protected,$caller,$provider,$routes,gate.enabled=true,$selector,$server.name=legacy"
helm template approval "$chart" -n approvals --set "$remote,workload.servers[0].namespace=records" | kubeconform -strict -summary
for bad in "$remote,workload.servers[0].namespace=approvals" "$remote,workload.servers[0].namespace=" \
  "$remote,workload.servers[0].namespace=wrong.name" "$enabled,$selector,$server.namespace=records" \
  "$provider,$routes" "$protected,$caller,$provider" "$protected,$caller,$routes" \
  "$protected,$caller,$provider,workload.existingSecret=open-approval-service" \
  "$protected,$caller,$provider,gate.enabled=true,workload.existingSecret=open-approval-gate" \
  "$protected,$caller,$provider,$routes,gate.enabled=true,$selector,$server.name=legacy"; do
  if helm template approval "$chart" -n approvals --set "$bad" >/dev/null 2>&1; then
    echo "Expected Helm to reject $bad" >&2
    exit 1
  fi
done
go test -tags helm -count=1 -run '^TestChart' ./internal/ci
