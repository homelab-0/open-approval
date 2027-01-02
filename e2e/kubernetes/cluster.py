"""Disposable fixtures and operator actions. No application checkout or registry login."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import uuid

work = Path(os.environ["WORK"])
namespace = "approvals"
image = os.environ["OA_IMAGE"]
subjects = {name: base64.urlsafe_b64encode(
    f"\x0a$00000000-0000-4000-8000-{i:012d}\x12\x05local".encode()
).decode().rstrip("=") for i, name in enumerate(["alice", "bob", "sam"], 1)}
owners = {"alice-personal": "alice", "alice-coding": "alice", "bob-personal": "bob",
          "maintenance": ""}
ops = ["kubectl", "-n", namespace]


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE if data is not None else None,
                          check=True, timeout=330).stdout.strip()


def kube(*args):
    return run(*ops, *args)


def apply(kind, name, **fields):
    manifest = dict(apiVersion="v1", kind=kind, metadata={"name": name}, **fields)
    # Secrets go only through stdin, never argv, diagnostics or step summaries.
    run(*ops, "apply", "--server-side", "-f", "-", data=json.dumps(manifest))


def secret(name, **keys):
    apply("Secret", name, data={k: base64.b64encode(v.encode()).decode() for k, v in keys.items()})


def pod(name, ref, port, args=(), files=None, env=None, configure=None):
    spec = {"name": name, "image": ref, "args": list(args),
            "readinessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 2}}
    volumes = []
    if files:
        secret(name + "-files", **files)
        volumes.append({"name": "files", "secret": {"secretName": name + "-files"}})
        spec["volumeMounts"] = [{"name": "files", "mountPath": "/fixture", "readOnly": True}]
    if env:
        secret(name + "-env", **env)
        spec["envFrom"] = [{"secretRef": {"name": name + "-env"}}]
    labels = {"run": name}
    pod_spec = {"automountServiceAccountToken": False, "containers": [spec], "volumes": volumes}
    if configure:
        configure(pod_spec)
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": labels},
        "spec": pod_spec}))
    apply("Service", name, spec={"selector": labels, "ports": [{"port": port}]})


def sql(statement):
    return run(*ops, "exec", "-i", "postgres", "--", "psql", "-U", "postgres",
               "-At", "-v", "ON_ERROR_STOP=1", data=statement)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def policy(keys, revision):
    runtimes = {}
    for name, person in owners.items():
        ids = [name]
        if name == "alice-coding" and revision >= 4:
            person = "bob"
            ids = ["reassigned"]
        if name == "alice-personal" and revision >= 5:
            ids = ["new", name] if revision == 5 else ["new"]
        row = {"type": "personal" if person else "automation",
               "credential_ids": [digest("open-approval/gate-credential/v1:" + digest(keys[i])) for i in ids]}
        if person:
            row["person"] = person
        if name == "bob-personal" and revision == 2:
            row["enabled"] = False
        runtimes[name] = row
    doc = {"tenant": "household", "admins": ["sam"],
           "people": {name: {"subject": sub} for name, sub in subjects.items()},
           "integrations": {"mcp-gate": {"token_sha256": [digest(keys["integration"])]}},
           "runtime_revision": revision, "runtimes": {"mcp-gate": runtimes},
           "floors": {"fakecrm.contacts.update": "write", "fakecrm.contacts.read": "read"},
           "rules": [{"match": {"action": action}, "max_shape": "exact",
                      "allow_reusable": False, "requirements": [["sam"]]}
                     for action in ("fakecrm.contacts.update", "fakecrm.contacts.read")]}
    secret("tenant-policy", **{"household.yaml": json.dumps(doc)})


def gate(keys, rotated=False):
    tokens = {name: {"token_sha256": [digest(keys[name])]} for name in owners}
    if rotated:
        tokens["alice-personal"]["token_sha256"] = [digest(keys["new"])]
        tokens["alice-coding"]["token_sha256"] = [digest(keys["reassigned"])]
    config = {"service": {"url": "http://oa-approval-api:8081", "token_file": "integration", "wait": 0},
              "servers": {"fakecrm": {"url": "http://crm:8000/mcp", "credential_file": "provider",
                                     "account": "synthetic", "tools": {"contacts.update": {"permission": "write"},
                                                                       "contacts.read": {"permission": "read"}}}},
              "runtimes": tokens}
    secret("open-approval-gate", **{"gate.yaml": json.dumps(config)},
           integration=keys["integration"], provider=keys["provider"])


def dependencies(connector=True, connector_setup=None, uncertain_write=False):
    kube("create", "namespace", namespace)
    credentials = [*owners, "new", "reassigned", "admin"] if connector else ["legacy", "unused"]
    keys = {name: secrets.token_hex(32) for name in
            [*credentials, "integration", "provider", "chat", "inbox", "db", "owner", "service"]}
    (work / "keys").write_text(json.dumps(keys))
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "1", "-subj", "/CN=dex", "-addext", "subjectAltName=DNS:dex",
        "-keyout", work / "tls.key", "-out", work / "ca.crt")
    cert = (work / "ca.crt").read_text()
    apply("ConfigMap", "issuer", data={"ca.crt": cert})
    dex = {"issuer": "https://dex:5556", "storage": {"type": "memory"},
           "web": {"https": "0.0.0.0:5556", "tlsCert": "/fixture/tls.crt", "tlsKey": "/fixture/tls.key"},
           "oauth2": {"skipApprovalScreen": True}, "enablePasswordDB": True,
           "staticClients": [{"id": key, "name": key, "secret": keys[key], "redirectURIs": [callback]}
                             for key, callback in [("inbox", "https://inbox.test/auth/callback"),
                                                   ("chat", "https://chat.test/callback")]],
           "staticPasswords": [{"email": name + "@example.org", "username": name,
                                "userID": f"00000000-0000-4000-8000-{i:012d}",
                                "hash": "$2a$10$PTv4bLqRZXa30xXe1MsNz.ADJ6RwYVBi9EsrjB1OjqJyzdyRttPR."}
                               for i, name in enumerate(subjects, 1)]}
    pod("dex", "ghcr.io/dexidp/dex@sha256:65b72ca0f4b0bf6d4ada84ec21da8851782563404ac7b8f926923d27ceced9ab",
        5556, ["dex", "serve", "/fixture/dex.yaml"],
        {"dex.yaml": json.dumps(dex), "tls.crt": cert, "tls.key": (work / "tls.key").read_text()})
    if connector:
        pod("connector", "ghcr.io/oomol-lab/open-connector@sha256:169643bed6fd3f78830ef649cec04dd20d29a9ad72b86e8b834739f32acd554b",
            3000, configure=connector_setup, env={"OOMOL_CONNECT_ALLOW_PRIVATE_NETWORK": "true", "OOMOL_CONNECT_ADMIN_TOKEN": keys["admin"],
                       "OOMOL_CONNECT_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
                       "OOMOL_CONNECT_ORIGIN": "https://connector.test"})
    pod("crm", "docker.io/library/python@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea",
        8000, ["python", "/fixture/crm.py"], {"crm.py": Path("crm.py").read_text()}, {
            "BEARER": keys["provider"], "UNCERTAIN_WRITE": "1" if uncertain_write else "0"})
    pod("postgres", "docker.io/library/postgres@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0",
        5432, env={"POSTGRES_PASSWORD": keys["db"]})
    kube("wait", "--for=condition=Ready", "pod", "--all", "--timeout=4m")
    sql(f"CREATE ROLE oa_owner LOGIN PASSWORD '{keys['owner']}';"
        "ALTER DATABASE postgres OWNER TO oa_owner;")
    sql(f"CREATE ROLE oa_service LOGIN PASSWORD '{keys['service']}';")
    secret("open-approval-owner", **{"database-url": f"postgres://oa_owner:{keys['owner']}@postgres/postgres?sslmode=disable"})
    secret("open-approval-service", **{"database-url": f"postgres://oa_service:{keys['service']}@postgres/postgres?sslmode=disable",
                                      "oidc-client-secret": keys["inbox"]})
    return keys


def chart_values():
    repo, index = image.split("@")
    return {"publicUrl": "https://inbox.test",
            "oidc": {"issuer": "https://dex:5556", "clientId": "inbox", "caConfigMap": "issuer"},
            "image": {"repository": repo, "digest": index,
                      "pullPolicy": "Never" if os.environ["MODE"] != "public" else "Always"},
            "gate": {"enabled": True}, "policy": {"existingSecret": "tenant-policy"},
            "networkPolicy": {"enabled": True}}


def install():
    keys = dependencies()
    gate(keys)
    policy(keys, 1)
    network(True)
    values = chart_values()
    values["networkPolicy"]["gatedServers"] = [{"name": "crm", "podLabels": {"run": "crm"}, "port": 8000}]
    run("helm", "install", "approval", os.environ["OA_CHART"], "-n", namespace, "-f", "-",
        "--wait", "--timeout", "4m", data=json.dumps(values))
    for name in ["oa-approval", "oa-approval-gate"]:
        kube("rollout", "status", "deployment/" + name, "--timeout=90s")
    network(False)


def network(allowed):
    # A Ready Pod can precede Service routing. Before installing any
    # policy, allow a short propagation delay but require a real connection.
    # After installation observe exactly one attempt, with no retries.
    attempts = 10 if allowed else 1
    for attempt in range(attempts):
        result = kube("exec", "connector", "--", "node", "-e", """
const s = require('net').connect(8000, 'crm');
s.setTimeout(2500);
s.on('connect', () => { console.log('connected'); s.destroy() });
s.on('timeout', () => { console.log('blocked'); s.destroy() });
s.on('error', e => console.log(e.code));
""")
        if result == ("connected" if allowed else "blocked"):
            return
        if result != "ECONNREFUSED" or attempt == attempts - 1:
            raise RuntimeError("unexpected provider connectivity: " + result)
        time.sleep(1)


def wait_for(condition, description):
    for _ in range(70):
        if condition():
            return
        time.sleep(1)
    raise RuntimeError("timed out waiting for " + description)


def change(revision, rollback):
    rejected = "SELECT count(*) FROM audit_events WHERE type='policy.rejected';"
    before = sql(rejected)
    policy(json.loads((work / "keys").read_text()), revision)
    if rollback:
        wait_for(lambda: int(sql(rejected)) > int(before), "stale Policy rejection")
    else:
        wait_for(lambda: sql("SELECT revision FROM runtime_sets;") == str(revision), "applied Policy")


def rotate():
    # Keep a second Gate on a snapshot of the old Secret during rotation.
    old = json.loads(kube("get", "secret", "open-approval-gate", "-ojson"))
    apply("Secret", "old-gate", data=old["data"])
    template = json.loads(kube("get", "deployment", "oa-approval-gate", "-ojson"))["spec"]["template"]
    template["spec"]["volumes"][0]["secret"]["secretName"] = "old-gate"
    # Pin the main Service to the current deployment before adding the stale pod.
    patch = {"spec": {"template": {"metadata": {"labels": {"track": "current"}}}}}
    gate(json.loads((work / "keys").read_text()), rotated=True)
    kube("patch", "deployment", "oa-approval-gate", "-p", json.dumps(patch))
    kube("rollout", "status", "deployment/oa-approval-gate", "--timeout=90s")
    kube("patch", "service", "oa-approval-gate", "-p", '{"spec":{"selector":{"track":"current"}}}')
    labels = dict(template["metadata"]["labels"], track="old")
    run(*ops, "create", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "stale", "labels": labels},
        "spec": template["spec"]}))
    apply("Service", "stale", spec={"selector": {"track": "old"}, "ports": [{"port": 8090}]})
    kube("wait", "pod/stale", "--for=condition=Ready", "--timeout=90s")


def effects():
    # Replacing either pod invalidates deltas, even if a fresh counter is zero.
    activation = os.environ.get("OA_SUITE") == "activation"
    sources = ["crm", "postgres"] + (["catalog"] if activation else [])
    pods = json.loads(kube("get", *["pod/" + p for p in sources], "-o", "json"))["items"]
    ids = {}
    for pod in pods:
        if pod["status"]["containerStatuses"][0]["restartCount"] != 0:
            raise RuntimeError("observation source restarted")
        ids[pod["metadata"]["name"]] = pod["metadata"]["uid"]
    saved = work / "observation-pods"
    if set(ids) != set(sources) or (saved.exists() and json.loads(saved.read_text()) != ids):
        raise RuntimeError("observation source changed")
    saved.write_text(json.dumps(ids))

    # Read the committed rows and audit events in one database snapshot.
    if activation:
        row = sql(Path(__file__).with_name("activation_effects.sql").read_text())
        mismatch, requests, spent, decisions, issued, direct, reviewed, claimed, writes, total = map(int, row.split("|"))
        if mismatch or direct + reviewed != total:
            raise RuntimeError("activation evidence does not match committed state")
        protected, credential = (int(kube("exec", pod, "--", "stat", "-c", "%s", "/tmp/calls"))
                                 for pod in ("crm", "catalog"))
        return [requests, spent, protected + credential, decisions, issued, direct, reviewed, claimed, writes, credential]

    # The compatibility fixtures issue only one-time Grants.
    row = sql("""
        SELECT (SELECT count(*) FROM approval_requests),
               (SELECT count(*) FROM grants WHERE consumed_at IS NOT NULL),
               (SELECT count(*) FROM authorizations),
               count(*) FILTER (WHERE type='approval_request.created'),
               count(*) FILTER (WHERE type='grant.consumed'),
               count(*) FILTER (WHERE type='authorization.allowed')
        FROM audit_events;
    """)
    requests, consumed, allowed, created, spent, authorized = map(int, row.split("|"))
    if (requests, consumed, allowed) != (created, spent, authorized):
        raise RuntimeError("committed state and audit counts differ")
    if allowed != consumed:
        raise RuntimeError("unexpected authorization without consumption")
    calls = int(kube("exec", "crm", "--", "stat", "-c", "%s", "/tmp/calls"))
    return [requests, consumed, calls]


def main(action, *args):
    if action == "install":
        install()
    elif action == "running":
        import running
        running.verify(run, kube, work, image, wait_for)
    elif action == "effects":
        print(json.dumps(effects()))
    elif action == "read-audit":
        request = uuid.UUID(args[0].removeprefix("/requests/"))
        # Reads have no Outcome report. Link the approved exact Grant and
        # consumption to the Authorization that covered this particular read.
        row = sql(f"""
            SELECT a.event->>'requester', a.event->>'represented_user', d.event->>'reviewer'
            FROM grants g
            JOIN authorizations h ON h.grant_id=g.id
            JOIN audit_events a USING (approval_request_id)
            JOIN audit_events c USING (approval_request_id)
            JOIN audit_events d USING (approval_request_id)
            WHERE g.approval_request_id='{request}' AND g.shape='exact' AND g.state='consumed'
            AND h.action_id='fakecrm.contacts.read' AND h.permission='read' AND h.outcome_due_by IS NULL
            AND a.type='authorization.allowed' AND c.type='grant.consumed'
            AND a.event->>'grant_id'=g.id::text AND c.event->>'grant_id'=g.id::text
            AND a.event->>'authorization_id'=h.id::text AND c.event->>'authorization_id'=h.id::text
            AND d.type='decision.recorded' AND d.event->'data'->>'verdict'='approve';
        """)
        if row != "alice-personal|alice|sam":
            raise RuntimeError("unexpected read authority or audit history")
    elif action == "audit":
        request = uuid.UUID(args[0].removeprefix("/requests/"))
        # Independently correlate the decision, authorization and final Outcome.
        query = f"""
            SELECT a.event->>'requester', a.event->>'represented_user', d.event->>'reviewer'
            FROM audit_events a
            JOIN audit_events d USING (approval_request_id)
            JOIN audit_events o USING (approval_request_id)
            WHERE a.approval_request_id='{request}' AND a.type='authorization.allowed'
            AND d.type='decision.recorded' AND d.event->'data'->>'verdict'='approve'
            AND o.type='outcome.reported' AND o.event->'data'->>'outcome'='executed'
            AND o.event->>'authorization_id'=a.event->>'authorization_id';
        """
        wait_for(lambda: sql(query) == args[1], "matching Authorization and executed Outcome")
    elif action == "writes":
        if kube("get", "pod/crm", "-o", "jsonpath={.status.containerStatuses[0].restartCount}") != "0":
            raise RuntimeError("provider restarted")
        print(kube("exec", "crm", "--", "cat", "/tmp/writes"))
    elif action in ("apply", "rollback"):
        change(int(args[0]), action == "rollback")
    elif action == "rotate":
        rotate()
    elif action in ("up", "down"):
        replicas = "1" if action == "up" else "0"
        kube("scale", "deployment/oa-approval", "--replicas=" + replicas)
        kube("rollout", "status", "deployment/oa-approval", "--timeout=90s")
        if action == "down":
            wait_for(lambda: not kube("get", "pods", "-l", "app.kubernetes.io/component=service",
                                      "-o", "name"), "service shutdown")
    else:
        raise ValueError("unknown operation")


if __name__ == "__main__":
    main(*sys.argv[1:])
