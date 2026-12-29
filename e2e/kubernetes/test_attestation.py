"""Startup must produce exactly one attested SPIRE agent for the kind node."""
import json
import os
import unittest
from unittest.mock import patch

with patch.dict(os.environ, WORK="/unused", OA_IMAGE="example.org/fixture:client"):
    import dedicated


class AttestationTests(unittest.TestCase):
    def setUp(self):
        version = "1.17.0"
        self.agent = {"id": {"trust_domain": "example.org", "path": "/spire/agent/k8s_psat/dedicated/node1"},
                      "attestation_type": "k8s_psat", "agent_version": version, "banned": False}
        self.server = self.mock(patch.object(dedicated, "server"))
        self.mock(patch.dict(os.environ, OA_SPIRE_VERSION=version))
        self.mock(patch.object(dedicated, "run", return_value='{"items":[{"metadata":{"uid":"node1"}}]}'))
        self.mock(patch.object(dedicated.subprocess, "check_output", return_value=version))
        self.mock(patch("cluster.time.sleep"))

    def mock(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_empty_then_attested(self):
        self.server.side_effect = ['{"agents":[]}', json.dumps({"agents": [self.agent]})]
        self.assertEqual(dedicated.parent(), "spiffe://example.org/spire/agent/k8s_psat/dedicated/node1")
        self.assertEqual(self.server.call_count, 2)

    def test_never_attested(self):
        self.server.return_value = '{"agents":[]}'
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            dedicated.parent()

    def test_never_wait_past_conflicting_evidence(self):
        for agents in (None, [self.agent, self.agent], [dict(self.agent, banned=True)],
                       [dict(self.agent, agent_version="1.16.1")],
                       [dict(self.agent, attestation_type="other")],
                       [dict(self.agent, id=dict(self.agent["id"], path="/wrong-node"))]):
            with self.subTest(agents=agents):
                self.server.reset_mock()
                self.server.side_effect = [json.dumps({"agents": agents}), json.dumps({"agents": [self.agent]})]
                with self.assertRaises(RuntimeError):
                    dedicated.parent()
                self.assertEqual(self.server.call_count, 1)
