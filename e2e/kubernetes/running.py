"""Check the live chart pods against the candidate index and native image config."""
import hashlib
import json
import os


def check_platform(arch, node, cri, image, config):
    if (node["operatingSystem"] != "linux" or node["architecture"] != arch
            or cri["id"] != config or image not in cri["repoDigests"]):
        raise ValueError("node or container runtime does not match the native release image")


def check_pods(pods, suite, image, manifest, pull):
    roles = {"service", "protected-gate", "gate"}
    if suite == "compatibility":
        roles.remove("protected-gate")
    if suite == "shared":
        roles.remove("gate")
    expected = {image, image.split("@")[0] + "@" + manifest}
    for pod in pods:
        role = pod["metadata"]["labels"]["app.kubernetes.io/component"]
        container, = pod["spec"]["containers"]
        status, = pod["status"]["containerStatuses"]
        if (role not in roles or pod["metadata"].get("deletionTimestamp")
                or container["image"] != image or container["imagePullPolicy"] != pull
                or pod["status"]["phase"] != "Running" or not status["ready"]
                or "running" not in status["state"] or status["imageID"] not in expected):
            raise ValueError("unexpected chart pod, pull policy or running image")
        roles.remove(role)
    if roles:
        raise ValueError("missing running chart pods")


def verify(run, kube, work, image):
    env = os.environ
    if env["MODE"] == "local":
        return
    cluster = (work / "name").read_text().strip()
    if (not cluster.startswith("oa-") or env["KUBECONFIG"] != str(work / "kubeconfig")
            or run("kubectl", "config", "current-context") != "kind-" + cluster):
        raise ValueError("expected a fresh disposable cluster")
    node, = json.loads(run("kubectl", "get", "nodes", "-ojson"))["items"]
    info = node["status"]["nodeInfo"]
    cri = json.loads(run("docker", "exec", cluster + "-control-plane", "crictl", "inspecti", image))
    check_platform(env["ARCH"], info, cri["status"], image, env["OA_CONFIG"])
    pods = json.loads(kube("get", "pods", "-l", "app.kubernetes.io/instance=approval", "-ojson"))["items"]
    check_pods(pods, env["OA_SUITE"], image, env["OA_PLATFORM"], "Always" if env["MODE"] == "public" else "Never")
    fingerprint = hashlib.sha256(node["metadata"]["uid"].encode()).hexdigest()
    (work / "running").write_text(json.dumps([fingerprint, info["kubeletVersion"]]))
