import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from running import check_pods, check_platform, verify

INDEX = "sha256:" + "1"*64
IMAGE = "example.org/app@" + INDEX
MANIFEST = "sha256:" + "2"*64
CONFIG = "sha256:" + "3"*64


def pod(role):
    return {"metadata": {"labels": {"app.kubernetes.io/component": role}},
            "spec": {"containers": [{"image": IMAGE, "imagePullPolicy": "Always"}]},
            "status": {"phase": "Running", "containerStatuses": [
                {"ready": True, "state": {"running": {}}, "imageID": IMAGE}]}}


class RunningTests(unittest.TestCase):
    def test_native_platform(self):
        node = {"operatingSystem": "linux", "architecture": "arm64"}
        cri = {"id": CONFIG, "repoDigests": [IMAGE]}
        check_platform("arm64", node, cri, IMAGE, CONFIG)
        for arch, status in [("amd64", cri), ("arm64", dict(cri, id=MANIFEST)), ("arm64", dict(cri, repoDigests=[]))]:
            with self.assertRaises(ValueError):
                check_platform(arch, node, status, IMAGE, CONFIG)

    def test_require_the_actual_running_image_of_every_role(self):
        good = [pod("service"), pod("protected-gate")]
        check_pods(good, "shared", IMAGE, MANIFEST, "Always")
        for field, value in [("ready", False), ("imageID", ""), ("imageID", "example.org/app@" + CONFIG)]:
            bad = copy.deepcopy(good)
            bad[1]["status"]["containerStatuses"][0][field] = value
            with self.assertRaises(ValueError):
                check_pods(bad, "shared", IMAGE, MANIFEST, "Always")
        for pods in [good[:1], good + [pod("gate")], [], good + [pod("service")]]:
            with self.assertRaises(ValueError):
                check_pods(pods, "shared", IMAGE, MANIFEST, "Always")

    def test_recovery_must_observe_the_replacement_after_retirement(self):
        healthy = [pod(role) for role in ("service", "gate", "protected-gate")]
        retiring = pod("protected-gate")
        retiring["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        retiring["status"]["containerStatuses"][0]["ready"] = False
        wrong = copy.deepcopy(healthy)
        wrong[2]["status"]["containerStatuses"][0]["imageID"] = "example.org/app@" + CONFIG
        draining = [retiring] + healthy

        def check(snapshots):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "name").write_text("oa-test")
                node = {"metadata": {"uid": "node"}, "status": {"nodeInfo": {
                    "operatingSystem": "linux", "architecture": "amd64", "kubeletVersion": "v1.36.1"}}}
                run = Mock(side_effect=["kind-oa-test", json.dumps({"items": [node]}),
                                        json.dumps({"status": {"id": CONFIG, "repoDigests": [IMAGE]}})])
                kube = Mock(side_effect=[json.dumps({"items": p}) for p in snapshots])
                with patch.dict(os.environ, WORK=tmp, KUBECONFIG=str(work/"kubeconfig"), MODE="public",
                                OA_IMAGE=IMAGE, OA_CONFIG=CONFIG, OA_SUITE="recovery", OA_PLATFORM=MANIFEST, ARCH="amd64"), \
                        patch("time.sleep"):
                    try:
                        from cluster import wait_for
                        verify(run, kube, work, IMAGE, wait_for)
                    except Exception:
                        self.assertFalse((work/"running").exists())
                        raise
                self.assertTrue((work/"running").is_file())
                return kube.call_count

        self.assertEqual(check([draining, healthy]), 2)
        with self.assertRaises(RuntimeError):
            check([draining] * 100)
        for bad in (wrong, healthy + [pod("gate")], healthy[:-1]):
            with self.assertRaises(ValueError):
                check([draining, bad, healthy])
