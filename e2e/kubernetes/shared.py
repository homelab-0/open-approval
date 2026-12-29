"""Disposable shared gateway proof. All fixture state lives under WORK."""
import json
import os
import sys
import uuid

from cluster import (apply, chart_values, dependencies, digest, image, kube,
                     namespace, ops, run, secret, sql, subjects, work)
from dedicated import gate, parent, protected, register, service

prefix = "spiffe://example.org/ns/approvals/sa/"
people = ("alice", "bob")
tool = "fakecrm.contacts.read"


def client_image():
    return (work / "client-ref").read_text().strip()


def attach(spec, role, **extra):
    # Open Connector keeps its stock image and startup command. Only the
    # separate same-Pod forwarder gets a CSI socket in that Pod.
    kube("create", "serviceaccount", role)
    spec["serviceAccountName"] = role
    spec["volumes"].append({"name": "api", "csi": {"driver": "csi.spiffe.io", "readOnly": True}})
    spec["containers"].append({
        "name": "probe", "image": client_image(), "imagePullPolicy": "Never",
        "env": [{"name": k, "value": v} for k, v in dict(ROLE=role, **extra).items()],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "runAsNonRoot": True, "runAsUser": 65532, "capabilities": {"drop": ["ALL"]},
                            "seccompProfile": {"type": "RuntimeDefault"}},
        "volumeMounts": [{"name": "api", "mountPath": "/spiffe-workload-api", "readOnly": True}]
    })


def attest(node, role):
    uid = kube("get", "pod/" + role, "-o", "jsonpath={.metadata.uid}")
    register(node, namespace, role, "probe", client_image(), uid)


def fixture(node, role, **extra):
    spec = {"automountServiceAccountToken": False, "containers": [], "volumes": []}
    attach(spec, role, **extra)
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": role, "labels": {"run": role}},
        "spec": spec}))
    attest(node, role)


def isolate():
    # Only the Gate may contact the provider. Connector and the two
    # originating workloads only need DNS and the authenticated Gate.
    def net(name, spec):
        run(*ops, "create", "-f", "-", data=json.dumps({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name}, "spec": spec}))

    def target(component):
        return {"podSelector": {"matchLabels": {"app.kubernetes.io/component": component}}}

    net("connector", {"podSelector": {"matchLabels": {"run": "connector"}},
                      "policyTypes": ["Ingress"], "ingress": []})
    net("callers", {"podSelector": {"matchExpressions": [
        {"key": "run", "operator": "In", "values": [*people, "connector"]}]},
        "policyTypes": ["Egress"], "egress": [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"port": 53, "protocol": p} for p in ["TCP", "UDP"]]},
            {"to": [target("protected-gate")], "ports": [{"port": 8443}]}]})
    net("sessions", {"podSelector": {"matchLabels": {"run": "sessions"}},
                     "policyTypes": ["Ingress"], "ingress": [
                         {"from": [target("service")], "ports": [{"port": 8445}]}]})


def binding(person):
    return {"spiffe_id": prefix + person, "binding_id": person, "assignment_revision": 1,
            "route": "fakecrm", "gateway_spiffe_id": prefix + "connector", "gateway_route": person}


def install():
    def sidecar(spec):
        keys = json.loads((work / "keys").read_text())
        hashes = {p: digest(keys[p + "-personal"]) for p in people}
        attach(spec, "connector", HASHES=json.dumps(hashes))
        spec["containers"][-1]["env"].append({"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}})

    dependencies(connector_setup=sidecar)
    isolate()
    node = parent()
    register(node, namespace, service, "open-approval", image)
    register(node, namespace, gate, "protected-gate", image)
    attest(node, "connector")
    fixture(node, "sessions")
    apply("Service", "sessions", spec={"selector": {"run": "sessions"}, "ports": [{"port": 8445}]})
    runtimes = {}
    for p in people:
        chat = {"issuer": "https://dex:5556", "client_id": "chat", "subject": subjects[p],
                "authority": prefix + "sessions"}
        runtimes[p + "-personal"] = {"type": "personal", "person": p,
            "workload": dict(binding(p), interactive=chat, account="synthetic", actions=[tool], ceiling="read")}
    policy = {"tenant": "lab", "people": {p: {"subject": s} for p, s in subjects.items()}, "admins": ["sam"],
              "integrations": {"tools": {"gate_spiffe_id": prefix + gate}},
              "runtime_revision": 1, "runtimes": {"tools": runtimes},
              "rules": [{"match": {"action": tool, "integration": "tools"}, "max_shape": "exact",
                         "allow_reusable": False, "requirements": [["sam"]]}]}
    secret("tenant-policy", **{"lab.yaml": json.dumps(policy)})
    values = chart_values()
    values["gate"]["enabled"] = False
    values["workload"] = {
        "enabled": True, "trustDomain": "example.org", "existingSecret": "protected-routes",
        "clients": [{"namespace": namespace, "serviceAccount": name, "podLabels": {"run": name}}
                    for name in (*people, "connector")],
        "sessionAuthority": {"namespace": namespace, "serviceAccount": "sessions", "url": "https://sessions:8445"},
        "servers": [{"name": "crm", "port": 8000, "podLabels": {"run": "crm"}}]}
    run("helm", "install", "approval", os.environ["OA_CHART"], "-n", namespace, "-f", "-",
        "--timeout", "4m", data=json.dumps(values))
    kube("rollout", "status", "deployment/oa-approval", "--timeout=120s")


def bind(*references):
    node = parent()
    routes = {}
    for p, ref in zip(people, references, strict=True):
        ref = str(uuid.UUID(ref))
        fixture(node, p, DELEGATION=ref)
        routes[p + "-personal"] = dict(binding(p), delegation_id=ref)
    config = {"bindings": routes,
              "servers": {"fakecrm": {"url": "http://crm:8000/mcp", "credential_file": "provider",
                                      "account": "synthetic", "tools": {"contacts.read": {"permission": "read"}}}}}
    secret("protected-routes", **{"routes.yaml": json.dumps(config)},
           provider=json.loads((work / "keys").read_text())["provider"])
    kube("wait", "pods", "-l", protected, "--for=condition=Ready", "--timeout=120s")
    kube("wait", "--for=condition=Ready", "pod", "--all", "--timeout=90s")
    print(kube("get", "pod/connector", "-o", "jsonpath={.status.podIP}"))


def overlap():
    # Model a rolling update without assuming that a Service balances requests
    # across replicas. Each confirmation returns to its challenge issuer.
    for role, svc, deploy, port in [("service", "protected-api", "oa-approval", 8444),
                                     ("protected-gate", "protected-gate", "oa-approval-protected-gate", 8443)]:
        selector = "app.kubernetes.io/component=" + role
        original, = json.loads(kube("get", "pod", "-l", selector, "-ojson"))["items"]
        kube("label", "pod/" + original["metadata"]["name"], "track=original")
        first = "oa-approval-" + svc
        kube("patch", "service/" + first, "-p", json.dumps({"spec": {"selector": {"track": "original"}}}))
        template = json.loads(kube("get", "deployment/" + deploy, "-ojson"))["spec"]["template"]
        template["metadata"]["labels"]["track"] = "peer"
        name = "peer-" + svc
        spec = template["spec"]
        if role == "protected-gate":
            url, = [v for v in spec["containers"][0]["env"] if v["name"] == "OA_WORKLOAD_SERVICE_URL"]
            url["value"] = "https://peer-protected-api:8444"
        run(*ops, "create", "-f", "-", data=json.dumps({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": template["metadata"]["labels"]},
            "spec": spec}))
        apply("Service", name, spec={"selector": template["metadata"]["labels"], "ports": [{"port": port}]})
        kube("wait", "--for=condition=Ready", "pod/" + name, "--timeout=120s")
        for target, expected in [(first, original["metadata"]["name"]), (name, name)]:
            kube("wait", "endpointslice", "-l", "kubernetes.io/service-name=" + target,
                 "--for=jsonpath={.endpoints[0].conditions.ready}=true", "--timeout=45s")
            actual = kube("get", "endpointslice", "-l", "kubernetes.io/service-name=" + target,
                          "-o", "jsonpath={.items[*].endpoints[*].targetRef.name}")
            if actual != expected:
                raise RuntimeError("inconclusive routing during replica overlap")


def audit():
    rows = sql(f"""
        SELECT r.represented_user, count(*), count(DISTINCT r.originating_session),
          count(*) FILTER (WHERE x.ended_at IS NOT NULL AND a.replay_blocked),
          count(DISTINCT e.event->'data'->>'session_ref')
        FROM approval_requests r
        JOIN protected_requests p ON p.request_id=r.id
        JOIN standing_delegations s ON s.id=p.delegation_id
        JOIN people owner ON s.person_id=owner.person_id
        JOIN people admin ON s.administrator=admin.person_id
        JOIN originating_sessions x ON x.id=r.originating_session AND x.person_id=owner.person_id
        JOIN decisions d ON d.approval_request_id=r.id
        JOIN grants g ON g.approval_request_id=r.id
        JOIN authorizations a ON a.grant_id=g.id
        JOIN protected_operations op ON op.authorization_id=a.id
        JOIN audit_events e ON e.approval_request_id=r.id AND e.type='approval_request.created'
        JOIN audit_events h ON h.event->>'authorization_id'=a.id::text AND h.type='authorization.allowed'
        WHERE r.represented_user=owner.handle AND r.runtime_id=owner.handle||'-personal'
          AND s.runtime_id=r.runtime_id AND s.interactive AND s.state='active'
          AND x.authority='{prefix}sessions' AND admin.handle='sam' AND d.reviewer='sam'
          AND r.action_id='{tool}' AND r.account_id='synthetic' AND r.effective_permission='read'
          AND d.verdict='approve' AND d.shape='exact' AND d.via='inbox' AND d.decided_at>s.accepted_at
          AND g.one_time AND g.state='consumed' AND g.digest=a.digest AND r.digest=a.digest
          AND op.dispatched_at IS NOT NULL
          AND e.event->'data'->>'mode'='interactive'
          AND e.event->'data'->>'gateway'='{prefix}connector'
          AND e.event->'data'->>'gate'='{prefix}{gate}'
          AND e.event->'data'->>'origin'='{prefix}'||owner.handle
          AND e.event->'data'->>'gateway_route'=owner.handle
          AND e.event->'data'->>'session_ref'=h.event->'data'->>'session_ref'
        GROUP BY r.represented_user ORDER BY r.represented_user
    """)
    if rows.splitlines() != ["alice|2|2|1|2", "bob|1|1|0|1"]:
        raise RuntimeError("incorrect session, owner, reviewer, grant, dispatch or audit attribution")


def main(action, *args):
    cluster = (work / "name").read_text().strip()
    if (not cluster.startswith("oa-") or os.environ["KUBECONFIG"] != str(work / "kubeconfig")
            or run("kubectl", "config", "current-context") != "kind-" + cluster):
        raise RuntimeError("expected a disposable kind cluster")
    {"install": install, "bind": bind, "overlap": overlap, "audit": audit}[action](*args)


if __name__ == "__main__":
    main(*sys.argv[1:])
