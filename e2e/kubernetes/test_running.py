import copy
import unittest

from running import check_pods, check_platform

INDEX = "sha256:" + "1"*64
IMAGE = "example.org/app@" + INDEX
MANIFEST = "sha256:" + "2"*64
CONFIG = "sha256:" + "3"*64


class RunningTests(unittest.TestCase):
    def test_native_platform(self):
        node = {"operatingSystem": "linux", "architecture": "arm64"}
        cri = {"id": CONFIG, "repoDigests": [IMAGE]}
        check_platform("arm64", node, cri, IMAGE, CONFIG)
        for arch, status in [("amd64", cri), ("arm64", dict(cri, id=MANIFEST)), ("arm64", dict(cri, repoDigests=[]))]:
            with self.assertRaises(ValueError):
                check_platform(arch, node, status, IMAGE, CONFIG)

    def test_require_the_actual_running_image_of_every_role(self):
        def pod(role):
            return {"metadata": {"labels": {"app.kubernetes.io/component": role}},
                    "spec": {"containers": [{"image": IMAGE, "imagePullPolicy": "Always"}]},
                    "status": {"phase": "Running", "containerStatuses": [
                        {"ready": True, "state": {"running": {}}, "imageID": IMAGE}]}}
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
