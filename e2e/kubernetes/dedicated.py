"""Operations on the single disposable kind cluster created by verify."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys
import uuid

from cluster import (chart_values, dependencies, digest, image, kube, namespace,
                     run, secret, sql, subjects, wait_for, work)

gate = "oa-approval-protected-gate"
service = "oa-approval-service"
agents = ["kubectl", "-n", "agents"]
spire = ["kubectl", "-n", "spire"]
server_cli = [*spire, "exec", "spire-server-0", "-c", "spire-server", "--", "/opt/spire/bin/spire-server"]
clients = {"research": "research", "reuse": "research", "other": "other", "unregistered": "unregistered"}
labels = {"app": "research"}
origin = "spiffe://example.org/ns/agents/sa/research"
protected = "app.kubernetes.io/component=protected-gate"


def server(*args):
    return run(*server_cli, *args)


def parent():
    node, = json.loads(run("kubectl", "get", "nodes", "-ojson"))["items"]
    path = "/spire/agent/k8s_psat/dedicated/" + node["metadata"]["uid"]
    # The SPIRE CLI writes --version to stderr.
    version = subprocess.check_output([*server_cli, "--version"], stderr=subprocess.STDOUT,
                                      text=True, timeout=15).strip()
    if version != os.environ["OA_SPIRE_VERSION"]:
        raise RuntimeError("unexpected SPIRE version")

    # Helm readiness can precede PSAT registration on a newly created node.
    # Wait only for an empty list. Never retry conflicting evidence.
    def attested():
        listed = json.loads(server("agent", "list", "-output", "json"))["agents"]
        if listed == []:
            return False
        if not isinstance(listed, list) or len(listed) != 1:
            raise RuntimeError("expected exactly one SPIRE agent")
        agent = listed[0]
        if (agent["agent_version"] != version
                or agent["id"] != {"trust_domain": "example.org", "path": path}
                or agent["attestation_type"] != "k8s_psat" or agent["banned"] is not False):
            raise RuntimeError("unexpected SPIRE node attestation")
        return True

    wait_for(attested, "SPIRE node attestation")
    return "spiffe://example.org" + path


def register(node, ns, account, container, ref, uid=None):
    selectors = ["ns:" + ns, "sa:" + account, "container-name:" + container, "container-image:" + ref]
    if uid:
        selectors.append("pod-uid:" + uid)
    entry = str(uuid.uuid4())
    server("entry", "create", "-entryID", entry, "-parentID", node,
           "-spiffeID", f"spiffe://example.org/ns/{ns}/sa/{account}", "-x509SVIDTTL", "80",
           *(item for sel in selectors for item in ["-selector", "k8s:" + sel]))
    return entry


def probe(name, *args):
    return run(*agents, "exec", name, "--", "/probe", *args)


def callers(keys):
    node = parent()
    register(node, namespace, service, "open-approval", image)
    register(node, namespace, gate, "protected-gate", image)
    run(*agents, "create", "namespace", "agents")
    run(*agents, "label", "namespace", "agents", "pod-security.kubernetes.io/enforce=restricted")
    for account in sorted(set(clients.values())):
        run(*agents, "create", "serviceaccount", account)
    run(*agents, "create", "configmap", "public", "--from-file=ca.pem=/dev/stdin",
        data=server("bundle", "show", "-format", "pem") + "\n")
    run(*agents, "create", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "Secret", "metadata": {"name": "copied"},
        "stringData": {"FIXTURE_BEARER": keys["legacy"]}}))
    ref = (work / "client-ref").read_text().strip()
    for name, account in clients.items():
        container = {
            "name": "runtime", "image": ref, "imagePullPolicy": "Never",
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "env": [{"name": "ACCOUNT", "value": account},
                    {"name": "SPIFFE_ENDPOINT_SOCKET", "value": "unix:///spiffe-workload-api/spire-agent.sock"}],
            "envFrom": [{"secretRef": {"name": "copied"}}],
            "volumeMounts": [{"name": "api", "mountPath": "/spiffe-workload-api", "readOnly": True},
                             {"name": "public", "mountPath": "/public", "readOnly": True}]}
        run(*agents, "create", "-f", "-", data=json.dumps({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": labels},
            "spec": {"serviceAccountName": account, "automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                         "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [container],
                     "volumes": [{"name": "api", "csi": {"driver": "csi.spiffe.io", "readOnly": True}},
                                 {"name": "public", "configMap": {"name": "public"}}]}}))
    run(*agents, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=90s")
    uid = run(*agents, "get", "pod/research", "-o", "jsonpath={.metadata.uid}")
    # Keep the Pod fixed and change only its registered image. A second,
    # distinct valid identity is a positive control for agent synchronization.
    wrong = register(node, "agents", "research", "runtime", image, uid)
    register(node, "agents", "other", "runtime", ref)
    wait_for(lambda: issued("other"), "control identity")
    if probe("research", "unissued") != "denied":
        raise RuntimeError("image restriction failed")
    server("entry", "delete", "-entryID", wrong)
    register(node, "agents", "research", "runtime", ref, uid)
    wait_for(lambda: issued("research"), "dedicated identity")
    for name in ["unregistered", "reuse"]:
        if probe(name, "unissued") != "denied":
            raise RuntimeError("unexpected workload identity")


def issued(name):
    return subprocess.run([*agents, "exec", name, "--", "/probe", "expiry"],
                          capture_output=True, timeout=15).returncode == 0


def network(before):
    provider = kube("get", "pod/crm", "-o", "jsonpath={.status.podIP}") + ":8000"
    direct = ["crm.approvals:8000", provider]
    legacy = "oa-approval-gate.approvals:8090"

    if not before:
        service_ip = kube("get", "pods", "-l", "app.kubernetes.io/component=service",
                          "-o", "jsonpath={.items[0].status.podIP}")

    def check(name):
        if before:
            if probe(name, "network", *direct).splitlines() != ["connected"] * 2:
                raise RuntimeError("missing provider baseline")
        elif probe(name, "network", *direct, legacy, "oa-approval-api.approvals:8081",
                   "oa-approval-protected-api.approvals:8444", "oa-approval-inbox.approvals:8080",
                   service_ip + ":9090").splitlines() != [
                       "blocked", "blocked", "connected", "blocked", "blocked", "blocked", "blocked"]:
            raise RuntimeError("unexpected chart network isolation")

    with ThreadPoolExecutor(max_workers=len(clients)) as pool:
        list(pool.map(check, clients))
    if before:
        return

    # The operator owns agent egress. Allow only DNS and the protected Gate.
    def target(ns, match):
        return {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns}},
                "podSelector": {"matchLabels": match}}

    run(*agents, "create", "-f", "-", data=json.dumps({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "runtime"},
        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [
            {"to": [target("kube-system", {"k8s-app": "kube-dns"})],
             "ports": [{"port": 53, "protocol": p} for p in ["TCP", "UDP"]]},
            {"to": [target(namespace, {"app.kubernetes.io/component": "protected-gate"})],
             "ports": [{"port": 8443, "protocol": "TCP"}]}]}}))

    def isolated(name):
        if probe(name, "network", legacy, *direct).splitlines() != ["blocked"] * 3:
            raise RuntimeError("unexpected connectivity after Runtime egress policy")

    with ThreadPoolExecutor(max_workers=len(clients)) as pool:
        list(pool.map(isolated, clients))


binding = {"spiffe_id": origin, "binding_id": "reports", "assignment_revision": 1, "route": "fakecrm"}


def install(keys):
    network(True)
    # A real v1 credential for a separate Runtime, with no protected provider access.
    token = digest(keys["legacy"])
    legacy = {"service": {"url": "http://oa-approval-api:8081", "token_file": "integration", "wait": 0},
              "servers": {"fallback": {"url": "http://unused:8000/mcp", "account": "unused",
                                       "credential_file": "unused", "tools": {"lookup": {"permission": "read"}}}},
              "runtimes": {"legacy": {"token_sha256": [token]}}}
    secret("open-approval-gate", **{"gate.yaml": json.dumps(legacy)},
           integration=keys["integration"], unused=keys["unused"])
    action = "fakecrm.contacts.read"
    runtimes = {
        "mcp-gate": {"legacy": {"type": "automation",
                                "credential_ids": [digest("open-approval/gate-credential/v1:" + token)]}},
        "tools": {"alice-personal": {"type": "personal", "person": "alice",
                                     "workload": dict(binding, account="synthetic", actions=[action], ceiling="read")}},
    }
    doc = {"tenant": "lab", "admins": ["sam"],
           "people": {name: {"subject": sub} for name, sub in subjects.items()},
           "integrations": {"mcp-gate": {"token_sha256": [digest(keys["integration"])]},
                            "tools": {"gate_spiffe_id": "spiffe://example.org/ns/approvals/sa/" + gate}},
           "runtime_revision": 1, "runtimes": runtimes,
           "rules": [{"match": {"integration": "tools", "runtime": "alice-personal", "action": action},
                      "max_shape": "exact", "allow_reusable": False, "requirements": [["sam"]]}]}
    secret("tenant-policy", **{"lab.yaml": json.dumps(doc)})
    values = chart_values()
    values["workload"] = {"enabled": True, "trustDomain": "example.org",
                          "clients": [{"namespace": "agents", "serviceAccount": "research", "podLabels": labels}],
                          "existingSecret": "protected-routes",
                          "servers": [{"name": "crm", "port": 8000, "podLabels": {"run": "crm"}}]}
    # The protected Gate's Secret is deliberately absent until the proposal exists.
    run("helm", "install", "approval", os.environ["OA_CHART"], "-n", namespace, "-f", "-",
        "--timeout", "4m", data=json.dumps(values))
    for name in ["oa-approval", "oa-approval-gate"]:
        kube("rollout", "status", "deployment/" + name, "--timeout=120s")


def bind(reference):
    routes = {"bindings": {"alice-personal": dict(binding, delegation_id=str(uuid.UUID(reference)))},
              "servers": {"fakecrm": {"url": "http://crm:8000/mcp", "credential_file": "provider",
                                      "account": "synthetic", "tools": {"contacts.read": {"permission": "read"}}}}}
    secret("protected-routes", **{"routes.yaml": json.dumps(routes)},
           provider=json.loads((work / "keys").read_text())["provider"])
    kube("wait", "pods", "-l", protected, "--for=jsonpath={.status.phase}=Running", "--timeout=120s")
    return kube("get", "pods", "-l", protected, "-o", "jsonpath={.items[0].status.podIP}")


def audit(path, reference):
    request = uuid.UUID(path.removeprefix("/requests/"))
    ref = uuid.UUID(reference)
    row = sql(f"""
        SELECT owner.handle, admin.handle, d.reviewer
        FROM approval_requests r
        JOIN protected_requests p ON p.request_id=r.id
        JOIN standing_delegations s ON s.id=p.delegation_id
        JOIN people owner ON owner.person_id=s.person_id
        JOIN people admin ON admin.person_id=s.administrator
        JOIN workload_bindings b ON (b.integration,b.runtime_id)=(r.integration,r.runtime_id)
        JOIN protected_integrations i ON i.integration=b.integration
        JOIN decisions d ON d.approval_request_id=r.id
        JOIN grants g ON g.approval_request_id=r.id
        JOIN authorizations a ON a.grant_id=g.id
        JOIN protected_operations op ON op.authorization_id=a.id
        WHERE r.id='{request}' AND s.id='{ref}' AND s.state='active'
          AND r.integration='tools' AND r.runtime_id='alice-personal' AND r.represented_user=owner.handle
          AND r.action_id='fakecrm.contacts.read' AND r.effective_permission='read'
          AND r.account_id='synthetic' AND NOT r.account_verified AND r.connection_id='fakecrm'
          AND (s.integration,s.runtime_id,s.binding_id,s.assignment_revision)=
              (b.integration,b.runtime_id,b.binding_id,b.assignment_revision)
          AND b.binding_id='reports' AND b.assignment_revision=1 AND b.origin='{origin}'
          AND i.gate_id='spiffe://example.org/ns/approvals/sa/{gate}'
          AND d.verdict='approve' AND d.shape='exact' AND d.via='inbox' AND d.decided_at>s.accepted_at
          AND g.one_time AND g.digest=r.digest AND a.digest=r.digest AND op.dispatched_at IS NOT NULL;
    """)
    if row != "alice|sam|sam":
        raise RuntimeError("unexpected protected read authority")

    events = sql(f"""
        SELECT type, event->'actor'->>'id', event->'data'->>'trust'
        FROM audit_events
        WHERE event->'data'->>'delegation_id'='{ref}'
          AND event->'data'->>'mode'='standing' AND event->'data'->>'binding_id'='reports'
          AND event->'data'->>'assignment_revision'='1' AND event->>'integration'='tools'
          AND event->>'requester'='alice-personal' AND event->>'represented_user'='alice'
          AND (type IN ('assignment.authorized','delegation.accepted')
               OR (approval_request_id='{request}' AND type IN ('approval_request.created','authorization.allowed')))
        ORDER BY seq;
    """)
    if events.splitlines() != ["assignment.authorized|sam|", "delegation.accepted|alice|",
                               "approval_request.created|alice-personal|workload",
                               "authorization.allowed|alice-personal|workload"]:
        raise RuntimeError("incomplete or misattributed protected Audit Trail")


def main(action, *args):
    # Never fall back to a developer's current context.
    cluster = (work / "name").read_text().strip()
    if (not cluster.startswith("oa-") or os.environ["KUBECONFIG"] != str(work / "kubeconfig")
            or run("kubectl", "config", "current-context") != "kind-" + cluster):
        raise RuntimeError("expected a disposable kind cluster")
    if action == "install":
        keys = dependencies(connector=False)
        callers(keys)
        install(keys)
    elif action == "network":
        network(False)
    elif action == "bind":
        print(bind(*args))
    elif action == "ready":
        kube("wait", "pods", "-l", protected, "--for=condition=Ready", "--timeout=120s")
    elif action == "down":
        run(*spire, "scale", "statefulset/spire-server", "--replicas=0")
        run(*spire, "wait", "--for=delete", "pod/spire-server-0", "--timeout=60s")
    elif action == "expired":
        kube("wait", "pods", "-l", protected, "--for=condition=Ready=false", "--timeout=130s")
        if run(*spire, "get", "pod", "spire-server-0", "--ignore-not-found", "-o", "name"):
            raise RuntimeError("unexpected SPIRE server during outage")
    elif action == "up":
        run(*spire, "scale", "statefulset/spire-server", "--replicas=1")
        run(*spire, "rollout", "status", "statefulset/spire-server", "--timeout=120s")
        parent()
        wait_for(lambda: issued("research"), "fresh dedicated identity")
    elif action == "revoked":
        row = sql(f"""
            SELECT state,event->'actor'->>'id'
            FROM standing_delegations s JOIN audit_events e ON e.event->'data'->>'delegation_id'=s.id::text
            WHERE s.id='{uuid.UUID(args[0])}' AND e.type='delegation.revoked';
        """)
        if row != "revoked|alice":
            raise RuntimeError("missing personal revocation")
    elif action == "audit":
        audit(*args)
    else:
        raise ValueError("unknown operation")


if __name__ == "__main__":
    main(*sys.argv[1:])
