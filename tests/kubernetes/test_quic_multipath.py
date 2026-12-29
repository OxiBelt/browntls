"""Docker-free contract checks for the QUIC multipath probe."""

import json
import unittest
from unittest.mock import Mock, patch

import quic_multipath as probe


def transcript(role):
    rows = [{"event": "listening"}] if role == "server" else []
    rows.extend({"event": "path_checked", "path": path, "phase": phase,
                 "wrong_path_rejected": True}
                for phase, path in [(0, 0), (0, 1), (1, 0), (1, 1)])
    return rows + [{"event": "probe_complete", "role": role}]


def output(rows):
    return "\n".join(map(json.dumps, rows))


class MultipathTests(unittest.TestCase):
    def test_transcript_requires_both_routes_in_both_phases(self):
        for role in ("client", "server"):
            rows = transcript(role)
            probe.verify(output(rows), role)
            for index in range(len(rows)):
                with self.subTest(role=role, index=index), self.assertRaises(RuntimeError):
                    probe.verify(output(rows[:index] + rows[index + 1:]), role)
            for change in ({"phase": 0}, {"path": 0}, {"wrong_path_rejected": False}):
                with self.subTest(role=role, change=change), self.assertRaises(RuntimeError):
                    rows = transcript(role)
                    rows[-2].update(change)
                    probe.verify(output(rows), role)

    def test_two_udp_routes_and_separate_mounts(self):
        calls = []
        kubectl = Mock()
        addresses = ["10.0.0.1:4433", "10.0.0.2:4434", "10.0.0.3:4435"]
        with (patch.object(probe.revocation, "run") as generate,
              patch.object(probe.probe, "service_address", side_effect=addresses),
              patch.object(probe.split, "apply", side_effect=lambda _, *items: calls.extend(items)),
              patch.object(probe.split, "wait_for",
                           side_effect=["", output(transcript("client")), output(transcript("server"))])):
            probe.run_case(kubectl, "peer:image", probe.Path("test"), "temporary")
        self.assertEqual(generate.call_args_list[0].args[2], str(probe.Path("test/pki")))
        control, first, second, server, client = calls
        for item, proto, port in ((control, "TCP", 4433), (first, "UDP", 4434),
                                  (second, "UDP", 4435)):
            self.assertEqual(item["spec"]["selector"], server["metadata"]["labels"])
            target, = item["spec"]["ports"]
            self.assertEqual((target["protocol"], target["targetPort"]), (proto, port))
        for pod, secret in ((server, "server-pki"), (client, "trust")):
            self.assertFalse(pod["spec"]["automountServiceAccountToken"])
            volume, = pod["spec"]["volumes"]
            self.assertEqual(volume["secret"]["secretName"], secret)
        args = client["spec"]["containers"][0]["args"]
        self.assertEqual(args[2:], ["/pki/ca.pem", "quic-control.temporary.svc.cluster.local",
                                    *addresses])

    def test_existing_profile_cleanup_on_probe_failure(self):
        def run(*args, **kwargs):
            if args[0] == "git":
                return "revision"
            if args[:3] == ("docker", "image", "inspect"):
                return json.dumps({"org.opencontainers.image.revision": "revision",
                                   "org.oxibelt.browntls-e2e.source-sha256": "digest"})
            return ""
        with (patch.object(probe.revocation, "run", side_effect=run) as commands,
              patch.object(probe.probe.e2e, "e2e_source_digest", return_value="digest"),
              patch.object(probe.split, "minikube_image_refs", return_value=set()),
              patch.object(probe.split, "remove_loaded_image") as remove,
              patch.object(probe.split, "create_namespace", return_value="uid"),
              patch.object(probe.split, "delete_namespace") as delete,
              patch.object(probe.probe, "wait_for_default_service_account"),
              patch.object(probe, "run_case", side_effect=RuntimeError("test failure")),
              self.assertRaisesRegex(RuntimeError, "test failure")):
            probe.qualify("peer:image", "existing")
        self.assertEqual(delete.call_args.args[2], "uid")
        remove.assert_called_once()
        for call in commands.call_args_list:
            if call.args[0] == "minikube":
                self.assertNotIn(call.args[3], ("start", "delete"))

    def test_disposable_profile_cleanup_after_failed_start(self):
        def run(*args, **kwargs):
            if args[0] == "git":
                return "revision"
            if args[:3] == ("docker", "image", "inspect"):
                return json.dumps({"org.opencontainers.image.revision": "revision",
                                   "org.oxibelt.browntls-e2e.source-sha256": "digest"})
            if args[0] == "minikube" and args[3] == "start":
                raise RuntimeError("failed to start")
            return ""
        name = "browntls-quic-unique"
        with (patch.object(probe.revocation, "run", side_effect=run) as commands,
              patch.object(probe.probe.e2e, "e2e_source_digest", return_value="digest"),
              patch.object(probe.secrets, "token_hex", return_value="unique"),
              patch.object(probe, "profiles", side_effect=[set(), {name}, set()]),
              self.assertRaisesRegex(RuntimeError, "failed to start")):
            probe.qualify("peer:image", None)
        commands.assert_any_call("minikube", "--profile", name, "delete", seconds=120)

    def test_existing_image_must_match_source(self):
        labels = {"org.opencontainers.image.revision": "revision",
                  "org.oxibelt.browntls-e2e.source-sha256": "old"}
        with (patch.object(probe.revocation, "run", side_effect=["revision", json.dumps(labels)]),
              patch.object(probe.probe.e2e, "e2e_source_digest", return_value="changed"),
              self.assertRaisesRegex(RuntimeError, "does not match")):
            probe.qualify("peer:image", "existing")


if __name__ == "__main__":
    unittest.main()
