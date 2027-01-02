"""Rehearse a v0.2.0 upgrade in the single-use cluster created by verify."""
import json
import os
import secrets
import sys
import uuid
from pathlib import Path

from cluster import (chart_values, dependencies, digest, image, kube, namespace, pod,
                     ops, run, secret, sql, subjects, wait_for, work)
from dedicated import binding, callers, gate, labels, protected

baseline = "ghcr.io/homelab-0/open-approval@sha256:893344d169a2e2940d4201dd581382d317981655d82a181e5fbf8a9be1f10471"
chart = "oci://ghcr.io/homelab-0/charts/open-approval@sha256:708e3c7f2062589f3f5d7a0f85e9fab0d777bac03c27524d2494ec28fe04408a"
package = "70bf3f6e2f8a7420320a4faa935633efefaedaa28dff4e0dc96ccca60215aa3c"
read, write = "fakecrm.contacts.read", "fakecrm.contacts.update"


def credential(token):
    return digest("open-approval/gate-credential/v1:" + digest(token))


def gate_secret(keys, account, token, runtime, **contract):
    config = {"service": {"url": "http://oa-approval-api:8081", "token_file": "integration", "wait": 0},
              "servers": {"fakecrm": {"url": "http://catalog:8000/mcp", "credential_file": "provider",
                                      "account": "synthetic", "tools": {"contacts.read": {"permission": "read"}}}},
              "runtimes": {runtime: {"token_sha256": [digest(keys[account])], **contract}}}
    name = account + ("-dispatch" if contract else "") + "-gate"
    secret(name, **{"gate.yaml": json.dumps(config)}, integration=keys[token], provider=keys["catalog"])
    return name


def configuration(keys, phase, revision=None, rules=None):
    # The Policy is unchanged while testing both new binaries and transport.
    # Switching the Policy Secret commits the minimum before routes exist.
    active = phase in ("activate", "operations")
    name = "current" if active else "previous"
    tools = {"type": "personal", "person": "alice"}
    if active:
        tools["workload"] = dict(binding, account="synthetic", actions=[read, write], ceiling="write")
        access = {"gate_spiffe_id": "spiffe://example.org/ns/approvals/sa/" + gate}
    else:
        tools["credential_ids"] = [credential(keys["legacy"])]
        access = {"token_sha256": [digest(keys["integration"])]}
    doc = {"tenant": "lab", "admins": ["sam"],
           "people": {name: {"subject": sub} for name, sub in subjects.items()},
           "integrations": {"tools": access, "compat": {"token_sha256": [digest(keys["compat-api"])]}},
           "runtime_revision": 2 if active else 1,
           "runtimes": {"tools": {"alice-personal": tools},
                        "compat": {"public": {"type": "automation", "credential_ids": [credential(keys["compat"])]}}},
           "rules": [{"match": {"action": action}, "max_shape": "exact", "allow_reusable": False,
                      "requirements": [["sam"]]} for action in (read, write)]}
    if revision:
        name = "activation-" + str(revision)
        doc["runtime_revision"] = revision
    if rules:
        doc["rules"] = rules
    secret(name + "-policy", **{"lab.yaml": json.dumps(doc)})
    values = chart_values()
    values["policy"]["existingSecret"] = name + "-policy"
    values["gate"]["existingSecret"] = "compat-gate"
    if phase == "baseline":
        repo, index = baseline.split("@")
        values["image"] = {"repository": repo, "digest": index, "pullPolicy": "IfNotPresent"}
        return values

    values["networkPolicy"].update(inboxSources=[], metricsSources=[])
    if phase == "credential":
        values["workload"] = {"enabled": False}
    else:
        values["workload"] = {"enabled": True, "trustDomain": "example.org",
                              "clients": [{"namespace": "agents", "serviceAccount": "research", "podLabels": labels}]}
    if phase == "operations":
        values["workload"].update(existingSecret="protected-routes",
                                  servers=[{"name": "crm", "port": 8000, "podLabels": {"run": "crm"}}])
    return values


def stage(action, path, values, expected):
    run("helm", action, "approval", path, "-n", namespace, "-f", "-", "--timeout", "4m", data=json.dumps(values))
    for name in ["oa-approval", "oa-approval-gate"]:
        kube("rollout", "status", "deployment/" + name, "--timeout=120s")
        if kube("get", "deployment/" + name, "-o", "jsonpath={.spec.template.spec.containers[0].image}") != expected:
            raise RuntimeError("wrong image after " + action)


def fixtures(chart, package):
    directory = work / "baseline"
    directory.mkdir()
    run("helm", "pull", chart, "--destination", directory)
    path, = directory.glob("*.tgz")
    if run("sha256sum", path).split()[0] != package:
        raise RuntimeError("wrong baseline package")
    keys = dependencies(connector=False, uncertain_write=True)
    keys.update({k: secrets.token_hex(32) for k in ("compat", "compat-api", "catalog")})
    (work / "keys").write_text(json.dumps(keys))
    callers(keys)
    # The compatibility provider has its own identity, credential and counter.
    # Keep the protected provider isolated even when Helm removes its policy.
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "provider-floor"},
        "spec": {"podSelector": {"matchLabels": {"run": "crm"}}, "policyTypes": ["Ingress"], "ingress": []}}))
    pod("catalog", kube("get", "pod/crm", "-o", "jsonpath={.spec.containers[0].image}"),
        8000, ["python", "/fixture/crm.py"], {"crm.py": Path("crm.py").read_text()}, {"BEARER": keys["catalog"], "CATALOG": "1"})
    kube("wait", "--for=condition=Ready", "pod/catalog", "--timeout=60s")
    gate_secret(keys, "compat", "compat-api", "public")
    return keys, path


def install():
    keys, path = fixtures(chart, package)
    gate_secret(keys, "legacy", "integration", "alice-personal")
    stage("install", path, configuration(keys, "baseline"), baseline)
    # No Service or Deployment selects these pre-upgrade replicas.
    for role, name in [("service", "oa-approval"), ("gate", "oa-approval-gate")]:
        spec = json.loads(kube("get", "deployment/" + name, "-ojson"))["spec"]["template"]["spec"]
        if role == "gate":
            # Keep a separate v1 Gate against the Integration being migrated.
            volume, = [v for v in spec["volumes"] if v["name"] == "gate"]
            volume["secret"]["secretName"] = "legacy-gate"
        run(*ops, "create", "-f", "-", data=json.dumps({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "previous-" + role, "labels": {"run": "previous-" + role}},
            "spec": spec}))
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "previous-api"},
        "spec": {"podSelector": {"matchLabels": {"app.kubernetes.io/component": "service"}},
                 "policyTypes": ["Ingress"], "ingress": [{"ports": [{"port": 8081}],
                 "from": [{"podSelector": {"matchLabels": {"run": "previous-gate"}}}]}]}}))
    kube("wait", "--for=condition=Ready", "pod/previous-service", "pod/previous-gate", "--timeout=120s")


def upgrade(phase):
    keys = json.loads((work / "keys").read_text())
    stage("upgrade", os.environ["OA_CHART"], configuration(keys, phase), image)
    if phase in ("activate", "operations"):
        floor()
    elif sql("SELECT count(*) FROM protected_integrations") != "0":
        raise RuntimeError("credential Policy raised a minimum")
    deployment = "deployment/oa-approval-protected-gate"
    if phase == "credential":
        if kube("get", deployment, "--ignore-not-found", "-o", "name"):
            raise RuntimeError("unexpected protected listener")
    elif phase in ("identity", "activate"):
        kube("rollout", "status", deployment, "--timeout=120s")
    if phase in ("identity", "activate"):
        # Start the same v0.2.0 binary on both sides of the Policy change.
        # Neither step has a routes Secret or a Standing Delegation.
        spec = json.loads(kube("get", "pod/previous-service", "-ojson"))["spec"]
        run(*ops, "create", "-f", "-", data=json.dumps({
            "apiVersion": "v1", "kind": "Pod", "spec": spec,
            "metadata": {"name": "restart-control", "labels": {"run": "restart-control"}}}))
        if phase == "identity":
            kube("wait", "--for=condition=Ready", "pod/restart-control", "--timeout=90s")
        else:
            expect_registration_refusal("run=restart-control")
        kube("delete", "pod/restart-control", "--wait=true")


def floor():
    row = sql("""
        SELECT p.minimum_api, p.minimum_trust, r.revision, w.assignment_revision
        FROM protected_integrations p JOIN integration_tenants i USING(integration)
        JOIN runtime_sets r USING(tenant) JOIN workload_bindings w USING(integration)
        WHERE p.integration='tools' AND w.runtime_id='alice-personal'
    """)
    for name in ("previous-service", "previous-gate"):
        old = json.loads(kube("get", "pod/" + name, "-ojson"))
        status, = old["status"]["containerStatuses"]
        if old["spec"]["containers"][0]["image"] != baseline or status["restartCount"] or not status["ready"]:
            raise RuntimeError("baseline control changed during rehearsal")
    if row != "2|workload|2|1":
        raise RuntimeError("protected minimum or registration changed")


def protected_secret(reference, scope, **contract):
    tools = {"contacts.read": {"permission": "read"}}
    if scope == "both":
        tools["contacts.update"] = {"permission": "write"}
    config = {"bindings": {"alice-personal": dict(binding, delegation_id=str(uuid.UUID(reference)), **contract)},
              "servers": {"fakecrm": {"url": "http://crm:8000/mcp", "credential_file": "provider",
                                      "account": "synthetic", "tools": tools}}}
    name = "dispatch-routes" if contract else "protected-routes"
    secret(name, **{"routes.yaml": json.dumps(config)},
           provider=json.loads((work / "keys").read_text())["provider"])
    return name


def routes(reference, scope):
    protected_secret(reference, scope)
    if scope == "both":
        upgrade("operations")
    else:
        kube("rollout", "restart", "deployment/oa-approval-protected-gate")
    kube("rollout", "status", "deployment/oa-approval-protected-gate", "--timeout=120s")
    # A successful health check against the retiring transport-only Gate
    # cannot establish that the Service points to the new route.
    address = gate_ip()

    def serving():
        slices = json.loads(kube("get", "endpointslice", "-l", "kubernetes.io/service-name=" + gate, "-ojson"))
        endpoints = [ep for item in slices["items"] for ep in item.get("endpoints", [])]
        return (len(endpoints) == 1 and endpoints[0]["conditions"].get("ready")
                and endpoints[0]["addresses"] == [address])

    wait_for(serving, "protected Gate endpoint cutover")
    print(address)


def gate_ip():
    pods = json.loads(kube("get", "pod", "-l", protected, "-ojson"))["items"]
    pod, = [p for p in pods if "deletionTimestamp" not in p["metadata"]]
    return pod["status"]["podIP"]


def expect_registration_refusal(selector):
    # A Helm success by itself would also pass for an unrelated crash.
    def denied():
        pods = json.loads(kube("get", "pods", "-l", selector, "-ojson"))["items"]
        if len(pods) != 1:
            return False
        pod = pods[0]
        status = pod["status"].get("containerStatuses", [{}])[0]
        if status.get("ready") or pod["spec"]["containers"][0]["image"] != baseline:
            raise RuntimeError("incompatible replica served traffic or wrong image")
        if status.get("restartCount", 0) < 1:
            return False
        message = kube("logs", pod["metadata"]["name"], "--previous")
        return 'row-level security policy for table "runtime_sets" (SQLSTATE 42501)' in message

    wait_for(denied, "v1 registration refusal")


def rollback():
    # Drain current binaries first. The extra v1 controls are outside this
    # selector, with no route from the chart Services.
    selector = "app.kubernetes.io/instance=approval"
    kube("scale", "deployment/oa-approval", "deployment/oa-approval-gate", "deployment/oa-approval-protected-gate", "--replicas=0")
    wait_for(lambda: not kube("get", "pod", "-l", selector, "-o", "name"), "drained chart")
    run("helm", "rollback", "approval", "1", "-n", namespace, "--timeout", "2m")
    kube("rollout", "status", "deployment/oa-approval-gate", "--timeout=90s")
    expect_registration_refusal("app.kubernetes.io/component=service")
    if kube("get", "deployment/oa-approval-protected-gate", "--ignore-not-found", "-o", "name"):
        raise RuntimeError("protected Gate still running")
    floor()
    check_withdrawal()


def check_withdrawal():
    row = sql("""
        SELECT count(*) FILTER (WHERE state='revoked'), count(*) FILTER (WHERE state='active')
        FROM standing_delegations WHERE integration='tools' AND runtime_id='alice-personal'
    """)
    if row != "1|0":
        raise RuntimeError("consent restored after rollback")


def recovered():
    history = json.loads(run("helm", "history", "approval", "-n", namespace, "-o", "json"))
    current = os.environ["OA_VERSION"]
    if ([str(h["revision"]) for h in history] != [str(i) for i in range(1, 8)]
            or [h["app_version"] for h in history] != ["0.2.0", current, current, current, current, "0.2.0", current]
            or history[-2]["description"] != "Rollback to 1" or history[-1]["status"] != "deployed"):
        raise RuntimeError("incomplete Helm recovery")
    check_withdrawal()
    kube("wait", "pods", "-l", protected, "--for=jsonpath={.status.phase}=Running", "--timeout=120s")
    print(gate_ip())


def settlement(authorization):
    row = sql(f"""
        SELECT a.outcome, a.settled_outcome, a.settled_by, count(*)
        FROM authorizations a JOIN audit_events e ON e.event->>'authorization_id'=a.id::text
        WHERE a.id='{uuid.UUID(authorization)}' AND a.integration='tools' AND a.action_id='{write}'
          AND a.settled_by_kind='person' AND e.type='outcome.settled'
        GROUP BY a.id
    """)
    if row != "unknown|executed|sam|1":
        raise RuntimeError("incorrect settlement after withdrawal")
    floor()


def disposable():
    cluster = (work / "name").read_text().strip()
    if (not cluster.startswith("oa-") or os.environ["KUBECONFIG"] != str(work / "kubeconfig")
            or run("kubectl", "config", "current-context") != "kind-" + cluster):
        raise RuntimeError("expected a disposable kind cluster")


def main(action, *args):
    disposable()
    if action == "install":
        install()
    elif action in ("credential", "identity", "activate", "operations"):
        upgrade(action)
    elif action == "rollback":
        rollback()
    elif action == "recovered":
        recovered()
    elif action == "settlement":
        settlement(*args)
    elif action == "routes":
        routes(*args)
    elif action == "catalog":
        if kube("get", "pod/catalog", "-o", "jsonpath={.status.containerStatuses[0].restartCount}") != "0":
            raise RuntimeError("compatibility provider restarted")
        print(kube("exec", "catalog", "--", "stat", "-c", "%s", "/tmp/calls"))
    else:
        raise ValueError("unknown recovery step")


if __name__ == "__main__":
    main(*sys.argv[1:])
