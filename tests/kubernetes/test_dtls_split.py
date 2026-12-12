"""Unit checks for the protected DTLS split minikube qualification harness."""

import json
import unittest
from unittest.mock import Mock

import dtls_split


class DtlsSplitTests(unittest.TestCase):
    def exchange(self, role="client", **updates):
        sent, received = ((dtls_split.REQUEST, dtls_split.REPLY) if role == "client"
                          else (dtls_split.REPLY, dtls_split.REQUEST))
        return {
            "event": "connection", "role": role, "version": "DTLSv1_3",
            "ech": "Accepted", "sent": sent, "received": received,
            "closed": True, "peer_certificates": 1,
            "server_name": dtls_split.INNER, "io": "tokio-dtls",
            **updates,
        }

    def test_client_and_backend_require_exact_accepted_ech_exchange(self):
        for role in ("client", "server"):
            with self.subTest(role=role):
                dtls_split.connection(json.dumps(self.exchange(role)), role, True)
                blocking = self.exchange(role)
                blocking.pop("io")
                dtls_split.connection(json.dumps(blocking), role, False)

    def test_rejects_wrong_ech_data_protocol_and_async_adapter(self):
        for updates in (
            {"ech": "Rejected"}, {"sent": "wrong"}, {"received": "wrong"},
            {"version": "DTLSv1_2"}, {"closed": False}, {"io": "blocking"},
        ):
            with self.subTest(updates=updates), self.assertRaises(RuntimeError):
                dtls_split.connection(json.dumps(self.exchange(**updates)), "client", True)
        wrong_name = self.exchange("server", server_name="public")
        wrong_name.pop("io")
        with self.assertRaisesRegex(RuntimeError, "inner server name"):
            dtls_split.connection(json.dumps(wrong_name), "server", False)
        with self.assertRaisesRegex(RuntimeError, "unexpectedly reported"):
            dtls_split.connection(json.dumps(self.exchange()), "client", False)

    def test_front_requires_forwarded_inner_name_and_listening_event(self):
        with self.assertRaisesRegex(RuntimeError, "inner ECH name"):
            dtls_split.check_front(json.dumps({"event": "listening"}))
        with self.assertRaisesRegex(RuntimeError, "listener"):
            dtls_split.check_front(json.dumps({"event": "forward", "name": dtls_split.INNER}))
        dtls_split.check_front("\n".join((
            json.dumps({"event": "listening"}),
            json.dumps({"event": "forward", "name": dtls_split.INNER}),
        )))

    def test_psk_and_mutual_certificate_credentials_are_endpoint_specific(self):
        self.assertEqual(dtls_split.tunnel_credentials("psk", "front"), [
            "--tunnel-psk-file", "/tunnel/psk.bin", "--tunnel-psk-identity",
            dtls_split.TUNNEL_IDENTITY,
        ])
        relay = dtls_split.tunnel_credentials("mtls", "relay")
        front = dtls_split.tunnel_credentials("mtls", "front")
        self.assertIn("--tunnel-client-ca", relay)
        self.assertNotIn("--tunnel-ca", relay)
        self.assertIn("--tunnel-ca", front)
        self.assertNotIn("--tunnel-client-ca", front)

    def test_relay_and_existing_backend_share_pod_loopback_only(self):
        for mode in ("psk", "mtls"):
            for async_io in (False, True):
                with self.subTest(mode=mode, async_io=async_io):
                    pod = dtls_split.backend_pod("peer:image", mode, async_io)
                    containers = pod["spec"]["containers"]
                    self.assertEqual([container["name"] for container in containers],
                                     ["relay", "backend"])
                    relay_args, backend_args = (container["args"] for container in containers)
                    self.assertIn("127.0.0.1:4435", relay_args)
                    self.assertIn("127.0.0.1:4435", backend_args)
                    self.assertEqual("--async" in relay_args, async_io)
                    self.assertEqual("--async" in backend_args, async_io)
                    self.assertEqual(pod["spec"]["automountServiceAccountToken"], False)

    def test_client_service_and_relay_are_udp_and_separate_from_client_pod(self):
        front = dtls_split.front_pod("peer:image", "psk", False)
        client = dtls_split.client_pod("peer:image", "psk", False)
        service = dtls_split.service("front-psk-blocking", front["metadata"]["labels"], 4433)
        self.assertEqual(service["spec"]["ports"][0]["protocol"], "UDP")
        self.assertEqual(service["spec"]["selector"], front["metadata"]["labels"])
        self.assertEqual(len(client["spec"]["containers"]), 1)
        self.assertIn("front-psk-blocking:4433", client["spec"]["containers"][0]["args"])
        self.assertIn("--ech-config-list", client["spec"]["containers"][0]["args"])

    def test_namespace_deletion_checks_uid_and_owner_before_removing(self):
        current = {"metadata": {"uid": "owned-uid", "labels": {
            dtls_split.OWNER_LABEL: "owner-token"}}}
        minikube = Mock(side_effect=[json.dumps(current), "", ""])
        minikube.profile = "isolated-profile"
        dtls_split.delete_namespace(minikube, "owned-ns", "owned-uid", "owner-token")
        self.assertEqual(minikube.call_args_list[1].args[4:7],
                         ("delete", "namespace", "owned-ns"))
        self.assertIn("--timeout=60s", minikube.call_args_list[1].args)
        self.assertNotIn("--raw", minikube.call_args_list[1].args)

        minikube.reset_mock(return_value=True)
        minikube.side_effect = None
        minikube.return_value = json.dumps({"metadata": {"uid": "replacement",
            "labels": {dtls_split.OWNER_LABEL: "other-owner"}}})
        dtls_split.delete_namespace(minikube, "owned-ns", "owned-uid", "owner-token")
        self.assertEqual(minikube.call_count, 1)

    def test_minikube_image_cleanup_removes_only_the_unique_run_tag(self):
        image = "browntls-e2e:dtls-split-run-token"
        inventory = json.dumps([{"repoTags": [f"docker.io/library/{image}"]}])
        empty = json.dumps([])
        minikube = Mock(side_effect=[inventory, "removed", empty])
        dtls_split.remove_loaded_image(minikube, image)
        self.assertEqual(minikube.call_args_list[1].args,
                         ("image", "rm", image))

        minikube.reset_mock()
        minikube.side_effect = None
        minikube.return_value = empty
        dtls_split.remove_loaded_image(minikube, image)
        self.assertEqual(minikube.call_count, 1)


if __name__ == "__main__":
    unittest.main()
