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

# HTTPRoute and ServiceMonitor need CRDs provided by the operator.
helm template check "$chart" --set httpRoute.enabled=true,httpRoute.gatewayName=edge \
  --set serviceMonitor.enabled=true --set-string 'policy.inline=tenant: synthetic' >/dev/null

enabled='networkPolicy.enabled=true,gate.enabled=true'
for bad in 'replicaCount=0' 'migration.existingSecret=open-approval-service' \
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
