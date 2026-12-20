"""Docker-free checks for the routed-CID minikube probe harness."""

import json
import unittest
from unittest.mock import Mock, patch

import dtls_cid_route_probe as probe


POD_IP = "192.0.2.10"
A = f"{POD_IP}:40001"
C = f"{POD_IP}:40002"
D = f"{POD_IP}:40003"


def transcript(mode="old-a"):
    rows = [
        {"event": "sessions_ready", "a_addr": A, "a_cid_len": 16,
         "ech": "Accepted", "b_spares": 2},
        {"event": "b_paused_at_a_port", "addr": A},
        {"event": "forged_sent", "cid_mode": mode, "c_addr": C,
         "cid_matches_old": mode == "old-a"},
        {"event": "a_canceled"},
        {"event": "first_path_opened", "opened": 1},
        {"event": "probe_complete", "final_reachable": True,
         "final_attempts": 1, "expected": "success", "opened": 2,
         "rejected": 0, "b_rebound_addr": A, "b_final_addr": D},
    ]
    return rows


class CidRouteProbeTests(unittest.TestCase):
    def test_waits_for_namespace_default_service_account(self):
        kubectl = Mock(side_effect=["", json.dumps({"metadata": {"name": "default"}})])
        with patch.object(probe.time, "sleep"):
            probe.wait_for_default_service_account(kubectl, timeout=1)
        self.assertEqual(kubectl.call_count, 2)

    def test_partial_namespace_create_recovers_only_matching_owner_uid(self):
        minikube = Mock(return_value=json.dumps({"metadata": {
            "uid": "owned-uid", "labels": {probe.split.OWNER_LABEL: "owner"}}}))
        minikube.profile = "test-profile"
        self.assertEqual(probe.owned_namespace_uid(minikube, "run-ns", "owner"), "owned-uid")
        self.assertIsNone(probe.owned_namespace_uid(minikube, "run-ns", "other"))

    def test_green_transcript_requires_all_stages_for_both_cid_modes(self):
        for mode in ("old-a", "mutated"):
            with self.subTest(mode=mode):
                probe.verify_probe("\n".join(map(json.dumps, transcript(mode))),
                                   mode, POD_IP)

    def test_wrong_source_ip_reuse_path_count_and_migration_fail(self):
        for index, change in (
            (0, {"a_addr": "192.0.2.11:40001"}),
            (1, {"addr": C}),
            (4, {"opened": 2}),
            (5, {"b_rebound_addr": C}),
            (5, {"final_reachable": False}),
            (5, {"rejected": 1}),
        ):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                rows = transcript()
                rows[index].update(change)
                probe.verify_probe("\n".join(map(json.dumps, rows)), "old-a", POD_IP)

    def test_udp_and_tcp_cluster_services_and_loopback_backend(self):
        backend = probe.backend_pod("peer:image", "old-a")
        front = probe.front_pod("peer:image", "old-a", "10.96.0.10:4434")
        client = probe.client_pod("peer:image", "old-a", "10.96.0.11:4433",
                                  "10.96.0.12:4448")
        relay, server = backend["spec"]["containers"]
        self.assertIn("127.0.0.1:4435", relay["args"])
        self.assertIn("127.0.0.1:4435", server["args"])
        self.assertEqual(server["args"][:2], ["dtls-route-probe", "server"])
        self.assertIn("--dtls-cid-routing-key", server["args"])
        self.assertIn("--dtls-cid-routing-key", front["spec"]["containers"][0]["args"])
        self.assertIn("--async", front["spec"]["containers"][0]["args"])
        self.assertIn("--control", client["spec"]["containers"][0]["args"])
        self.assertIn("--forged-cid", client["spec"]["containers"][0]["args"])
        self.assertIn(f"{probe.split.INNER}=10.96.0.10:4434",
                      front["spec"]["containers"][0]["args"])
        self.assertIn("10.96.0.11:4433", client["spec"]["containers"][0]["args"])
        self.assertIn("10.96.0.12:4448", client["spec"]["containers"][0]["args"])
        udp = probe.split.service("front-route-old-a", front["metadata"]["labels"],
                                  probe.split.FRONT_PORT)
        tcp = probe.control_service(front["metadata"]["labels"], "old-a")
        self.assertEqual(udp["spec"]["ports"][0]["protocol"], "UDP")
        self.assertEqual(tcp["spec"]["ports"][0]["protocol"], "TCP")
        self.assertEqual(tcp["spec"]["type"], "ClusterIP")
        self.assertEqual(udp["spec"]["selector"], tcp["spec"]["selector"])

    def test_uses_allocated_cluster_ip_and_rejects_headless_service(self):
        kubectl = Mock(return_value=json.dumps({"spec": {"clusterIP": "10.96.3.4"}}))
        self.assertEqual(probe.service_address(kubectl, "relay", 4434), "10.96.3.4:4434")
        kubectl.return_value = json.dumps({"spec": {"clusterIP": "2001:db8::4"}})
        self.assertEqual(probe.service_address(kubectl, "relay", 4434), "[2001:db8::4]:4434")
        kubectl.return_value = json.dumps({"spec": {"clusterIP": "None"}})
        with self.assertRaisesRegex(RuntimeError, "no usable ClusterIP"):
            probe.service_address(kubectl, "relay", 4434)


if __name__ == "__main__":
    unittest.main()
