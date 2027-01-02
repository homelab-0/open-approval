"""One-way policy dispatch upgrade from the signed v0.3.1 release."""
import json
import os
import sys
import uuid

from cluster import image, kube, namespace, ops, run, sql, wait_for, work
from dedicated import gate, parent, register, service
from recovery import (configuration, disposable, fixtures, gate_ip, gate_secret,
                      protected_secret, read, stage, write)

baseline = "ghcr.io/homelab-0/open-approval@sha256:748b0e179aad9176ba44bf3413c13b2db1ec9f7ae4c0d617f69537839ce7405b"
chart = "oci://ghcr.io/homelab-0/charts/open-approval@sha256:0e7c115187b8a4ee41a971120d98f683ecc7913df516062f031b34fbe3497d53"
package = "1b319adfa23b9ae4c0607567db1e5715e021a79736befbd3fe69849eccaa6800"
deployments = ["oa-approval", "oa-approval-gate", gate]
selector = "app.kubernetes.io/instance=approval"
contract = {"authorization_contract": "policy-dispatch-v1"}


def ready(expected):
    for name in deployments:
        kube("rollout", "status", "deployment/" + name, "--timeout=120s")
        if kube("get", "deployment/" + name, "-o", "jsonpath={.spec.template.spec.containers[0].image}") != expected:
            raise RuntimeError("unexpected chart image")
    wait_for(lambda: len(json.loads(kube("get", "pods", "-l", selector, "-ojson"))["items"]) == 3,
             "retiring replicas")


def upgrade(phase, reference=None):
    previous = phase in ("install", "routes")
    enrolled = phase in ("forward", "direct", "remove", "recover")
    revision = {"direct": 2, "remove": 3, "recover": 3}.get(phase, 1)
    if phase == "install":
        keys, path = fixtures(chart, package)
        # The two exact image registrations overlap during a rolling upgrade.
        node = parent()
        for account, container in [(service, "open-approval"), (gate, "protected-gate")]:
            register(node, namespace, account, container, baseline)
    else:
        keys = json.loads((work / "keys").read_text())
        path = next((work / "baseline").glob("*.tgz")) if previous else os.environ["OA_CHART"]
    if reference:
        (work / "delegation").write_text(str(uuid.UUID(reference)))
    rules = []
    if phase == "direct":
        for integration, runtime, action, permission in [
                ("compat", "public", read, "read"), ("tools", "alice-personal", read, "read"),
                ("tools", "alice-personal", write, "write")]:
            rules.append({"id": integration + "-" + permission, "approval": "none",
                          "match": dict(integration=integration, runtime=runtime, connection="fakecrm",
                                        action=action, permission=permission)})
    values = configuration(keys, "activate" if phase == "install" else "operations", revision, rules)
    if phase != "install":
        options = contract if enrolled else {}
        values["workload"]["existingSecret"] = protected_secret((work / "delegation").read_text(), "both", **options)
        values["gate"]["existingSecret"] = gate_secret(keys, "compat", "compat-api", "public", **options)
    if previous:
        repo, index = baseline.split("@")
        values["image"] = dict(repository=repo, digest=index, pullPolicy="IfNotPresent")
    else:
        values["policyDispatch"] = True
    stage("install" if phase == "install" else "upgrade", path, values, baseline if previous else image)
    ready(baseline if previous else image)
    if phase == "routes":
        controls()
    if phase == "prepare":
        unchanged()
    if phase == "return":
        unchanged(spent=True)
    if enrolled:
        minimum(revision)


def controls():
    # Keep one released process of each kind outside all chart selectors.
    # The control Gates can still reach the current authorization service.
    for role, name in zip(["service", "gate", "protected"], deployments, strict=True):
        spec = json.loads(kube("get", "deployment/" + name, "-ojson"))["spec"]["template"]["spec"]
        run(*ops, "create", "-f", "-", data=json.dumps({
            "apiVersion": "v1", "kind": "Pod", "spec": spec,
            "metadata": {"name": "old-" + role, "labels": {"old": role}}}))
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "control-api"},
        "spec": {"podSelector": {"matchLabels": {"app.kubernetes.io/component": "service"}},
                 "policyTypes": ["Ingress"], "ingress": [{"ports": [{"port": port}],
                 "from": [{"podSelector": {"matchLabels": {"old": role}}}]}
                 for role, port in [("gate", 8081), ("protected", 8444)]]}}))
    kube("wait", "pod", "-l", "old", "--for=condition=Ready", "--timeout=90s")


# Compare stable identities and evidence across both the isolated restore
# and the pre-activation rollback. Never copy the backup out of the pod.
evidence = """
SELECT (SELECT revision FROM runtime_sets WHERE tenant='lab'),
       (SELECT fingerprint FROM runtime_sets WHERE tenant='lab'),
       (SELECT assignment_revision FROM workload_bindings WHERE integration='tools'),
       (SELECT id FROM standing_delegations WHERE state='active'),
       (SELECT string_agg(id::text, ',' ORDER BY id) FROM approval_requests WHERE state='pending'),
       (SELECT id FROM grants WHERE state='active'),
       (SELECT id FROM authorizations WHERE outcome='unknown' AND settled_outcome IS NULL),
       (SELECT encode(sha256(body),'hex') FROM idempotency_keys WHERE retry_key='old-execution' AND status=200)
"""


def backup():
    original = sql(evidence)
    fields = original.split("|")
    if len(fields) != 8 or not all(fields) or fields[0] != "1" or fields[2] != "1":
        raise RuntimeError("incomplete baseline")
    kube("exec", "postgres", "--", "pg_dump", "-U", "postgres", "-Fc", "-f", "/tmp/backup", "postgres")
    kube("exec", "postgres", "--", "createdb", "-U", "postgres", "-O", "oa_owner", "restored")
    kube("exec", "postgres", "--", "pg_restore", "-U", "postgres", "-e", "-d", "restored", "/tmp/backup")
    if kube("exec", "postgres", "--", "psql", "-U", "postgres", "-d", "restored", "-Atc", evidence) != original:
        raise RuntimeError("restored evidence differs")
    (work / "baseline-state").write_text(original)


def unchanged(spent=False, pending=()):
    expected = (work / "baseline-state").read_text().split("|")
    if spent:
        expected[4:6] = [",".join(sorted(pending)), ""]
    if sql(evidence).split("|") != expected or sql("SELECT count(*) FROM authorization_minimum") != "0":
        raise RuntimeError("reviewed evidence changed or premature activation")


def operator(*args):
    # A short-lived owner process. Neither service nor Gate gets the owner login.
    name = "operator-" + uuid.uuid4().hex[:8]
    container = {"name": "operator", "image": image, "imagePullPolicy": "IfNotPresent", "args": args,
                 "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                     "capabilities": {"drop": ["ALL"]}},
                 "env": [{"name": "OA_DATABASE_URL", "valueFrom": {"secretKeyRef":
                          {"name": "open-approval-owner", "key": "database-url"}}}]}
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                 "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                     "seccompProfile": {"type": "RuntimeDefault"}}, "containers": [container]}}))
    kube("wait", "pod/" + name, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=45s")
    result = kube("logs", name)
    kube("delete", "pod/" + name, "--wait=false")
    return result


def activate(credential, workload):
    pending = [str(uuid.UUID(path.removeprefix("/requests/"))) for path in (credential, workload)]
    unchanged(spent=True, pending=pending)
    for integration, runtime in [("tools", "alice-personal"), ("compat", "public")]:
        operator("runtime", "activate", "lab", integration, runtime, "1")
        if "revision=1 minimum=2 enrolled=true paused=false" not in operator("runtime", "status", "lab", integration, runtime):
            raise RuntimeError("activation status")
    minimum(1)
    if sql("SELECT count(*) FROM authorizations WHERE source='policy'") != "0":
        raise RuntimeError("activation required a direct call")
    pods = json.loads(kube("get", "pods", "-l", "old", "-ojson"))["items"]
    if len(pods) != 3 or any(p["status"]["containerStatuses"][0]["restartCount"] or
                            p["spec"]["containers"][0]["image"] != baseline for p in pods):
        raise RuntimeError("released controls replaced")
    print(kube("get", "pod/old-protected", "-o", "jsonpath={.status.podIP}"))


def minimum(revision):
    if sql("""SELECT minimum,revision,(SELECT count(*) FROM runtime_controls),
             (SELECT count(*) FROM audit_events WHERE type='runtime.activated'),
             (SELECT count(*) FROM authorizations WHERE outcome='unknown' AND settled_outcome IS NULL)
             FROM authorization_minimum CROSS JOIN runtime_sets""") != f"2|{revision}|2|2|1":
        raise RuntimeError("minimum, enrollment, registration or uncertain write changed")


def rollback(phase):
    if phase != "before":
        kube("scale", *["deployment/" + n for n in deployments], "--replicas=0")
        wait_for(lambda: not kube("get", "pod", "-l", selector, "-o", "name"), "drained chart")
    run("helm", "rollback", "approval", "2", "-n", namespace, "--timeout", "2m")
    if phase == "before":
        ready(baseline)
        unchanged()
        return

    def refused():
        pods = json.loads(kube("get", "pods", "-l", "app.kubernetes.io/component=service", "-ojson"))["items"]
        if len(pods) != 1:
            return False
        pod, = pods
        status = pod["status"].get("containerStatuses", [{}])[0]
        if status.get("ready") or pod["spec"]["containers"][0]["image"] != baseline:
            raise RuntimeError("incompatible rollback served traffic or wrong image")
        if not status.get("restartCount"):
            return False
        logs = kube("logs", pod["metadata"]["name"], "--previous")
        return 'row-level security policy "contract_registration" for table "runtime_sets" (SQLSTATE 42501)' in logs

    wait_for(refused, "released writer registration refusal")
    for name in deployments[1:]:
        kube("wait", "pods", "-l", "app.kubernetes.io/component=" + name.removeprefix("oa-approval-"),
             "--for=jsonpath={.status.phase}=Running", "--timeout=90s")
    minimum(1 if phase == "after" else 3)
    print(gate_ip())


def check_dispatches():
    observed = sql("""
        SELECT count(*),
               count(*) FILTER (WHERE a.integration='compat' AND a.permission='read' AND a.credential_id IS NOT NULL),
               count(*) FILTER (WHERE a.integration='tools' AND c.permission='read' AND c.withdrawn_at IS NULL),
               count(*) FILTER (WHERE a.integration='tools' AND c.permission='write' AND c.withdrawn_at IS NOT NULL)
        FROM authorizations a LEFT JOIN direct_consents c ON a.direct_consent_id=c.id
          AND a.action_id=c.action_id AND a.delegation_id=c.delegation_id AND a.person_id=c.person_id
        JOIN audit_events e ON e.type='authorization.allowed' AND e.event->>'authorization_id'=a.id::text
          AND e.event->'data'->>'source'='policy' AND e.event->'data'->>'rule_ids'=a.policy_rule_ids[1]
        WHERE a.source='policy' AND a.grant_id IS NULL AND a.permission_source='operator'
          AND a.runtime_revision=2 AND a.dispatched_at IS NOT NULL
          AND ((a.permission='read' AND a.outcome IS NULL) OR a.outcome='executed')
    """)
    if observed != "5|1|3|1" or sql("SELECT count(*) FROM grants WHERE state='active'") != "0":
        raise RuntimeError("incorrect dispatch evidence or outstanding Grants")


def main(action, *args):
    disposable()
    if action == "backup":
        backup()
    elif action == "activate":
        activate(*args)
    elif action == "rollback":
        rollback(*args)
    elif action == "ip":
        print(gate_ip())
    elif action == "evidence":
        check_dispatches()
    elif action == "verify":
        minimum(3)
        operator("audit", "verify")
        history = json.loads(run("helm", "history", "approval", "-n", namespace, "-o", "json"))
        if ([str(h["revision"]) for h in history if h["description"] == "Rollback to 2"
             and h["app_version"] == "0.3.1"] != ["4", "6", "10"]
                or history[-1]["app_version"] != os.environ["OA_VERSION"] or history[-1]["status"] != "deployed"):
            raise RuntimeError("incomplete Helm recovery")
    else:
        upgrade(action, *args)


if __name__ == "__main__":
    main(*sys.argv[1:])
