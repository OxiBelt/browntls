"""Docker-free contract checks for the protected DTLS ECH split runner."""

import importlib.util
import unittest
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

import dtls_split

PROXY_PATH = Path(__file__).with_name("peer") / "dtls-split-proxy.py"
PROXY_SPEC = importlib.util.spec_from_file_location("dtls_split_proxy", PROXY_PATH)
proxy = importlib.util.module_from_spec(PROXY_SPEC)
PROXY_SPEC.loader.exec_module(proxy)


class DtlsSplitTests(unittest.TestCase):
    def test_auth_modes_cover_front_and_relay_contracts_without_secret_values(self):
        psk_front = dtls_split.auth_args("psk", "front")
        psk_relay = dtls_split.auth_args("psk", "relay")
        self.assertEqual(psk_front, psk_relay)
        self.assertIn("--tunnel-psk-file", psk_front)
        self.assertIn("--tunnel-psk-identity", psk_front)
        mtls_front = dtls_split.auth_args("mtls", "front")
        mtls_relay = dtls_split.auth_args("mtls", "relay")
        self.assertIn("--tunnel-ca", mtls_front)
        self.assertIn("--tunnel-client-ca", mtls_relay)
        self.assertTrue(any("client.pem" in part for part in mtls_front))
        self.assertTrue(any("server.pem" in part for part in mtls_relay))
        self.assertNotIn("test", " ".join(psk_front + mtls_front + mtls_relay).lower())

    def test_commands_keep_outer_ech_and_loopback_backend_roles_distinct(self):
        for mode in ("psk", "mtls"):
            for async_io in (False, True):
                with self.subTest(mode=mode, async_io=async_io):
                    front = dtls_split.front_command(mode, async_io)
                    relay = dtls_split.relay_command(mode, async_io)
                    client = dtls_split.client_command(async_io)
                    backend = dtls_split.backend_command()
                    self.assertEqual(front[0], "dtls-client-facing")
                    self.assertIn("--ech-config", front)
                    self.assertIn("--ech-key", front)
                    self.assertEqual(relay[0], "dtls-backend-relay")
                    self.assertEqual(relay[relay.index("--connect") + 1], "127.0.0.1:4433")
                    self.assertEqual(client[0], "dtls-client")
                    self.assertEqual(client[client.index("--ech-config-list") + 1],
                                     "/pki/ech-inner/ech-config-list")
                    self.assertIn("--ech-backend", backend)
                    self.assertEqual(backend[backend.index("--listen") + 1],
                                     "127.0.0.1:4433")
                    for command in (front, relay, client):
                        self.assertEqual("--async" in command, async_io)

    def test_cid_probe_commands_are_opt_in_and_route_both_endpoints(self):
        front = dtls_split.front_command("psk", True, cid=True)
        backend = dtls_split.backend_command(cid=True)
        client = dtls_split.client_command(True, cid=True)
        for command in (front, backend, client):
            if command is not backend:
                self.assertIn("--dtls-cid", command)
        for command in (front, backend):
            self.assertEqual(command[command.index("--dtls-cid-routing-key") + 1],
                             dtls_split.CID_KEY)
        self.assertNotIn("--dtls-cid", dtls_split.front_command("psk", True))
        self.assertNotIn("--dtls-cid", dtls_split.backend_command())
        self.assertNotIn("--dtls-cid", dtls_split.client_command(True))
        with self.assertRaises(ValueError):
            dtls_split.run_case(None, "psk", False, cid=True)
        with self.assertRaises(ValueError):
            dtls_split.run_case(None, "psk", True, attack=True, cid=True)

    def test_relay_shares_backend_network_namespace_without_duplicate_network_flags(self):
        run = SimpleNamespace(label=lambda: ["--label", "owner=run"],
                              volume="owned-volume", image="e2e-image",
                              network="owned-network")
        with mock.patch.object(dtls_split.e2e, "docker") as docker:
            dtls_split._run_container(run, "relay", dtls_split.relay_command("psk", False),
                                      network="container:backend")
        args = docker.call_args.args
        self.assertEqual(args.count("--network"), 1)
        self.assertEqual(args[args.index("--network") + 1], "container:backend")
        image_at = args.index("e2e-image")
        self.assertEqual(args[image_at + 1], "dtls-backend-relay")
        self.assertIn("owned-volume:/pki:ro", args)

        with mock.patch.object(dtls_split.e2e, "docker") as docker:
            dtls_split._run_container(run, "adversary", ["--relay-only"],
                                      image="proxy-image", mount_pki=False)
        self.assertNotIn("owned-volume:/pki:ro", docker.call_args.args)

    def test_forged_fragment_is_raw_epoch_zero_serverhello(self):
        packet = dtls_split.forged_server_hello_fragment()
        self.assertEqual(packet[:5], b"\x16\xfe\xfd\x00\x00")
        self.assertEqual(packet[13], 2)
        self.assertEqual(int.from_bytes(packet[14:17], "big"), 43)
        self.assertNotIn(dtls_split.REQUEST.encode(), packet)

    def test_proxy_parses_protected_unified_and_legacy_dtls_records(self):
        unified = bytes([0x2f]) + b"\x00\x01" + b"\x00\x03" + b"abc"
        legacy = b"\x16\xfe\xfd\x00\x00" + bytes(6) + b"\x00\x01x"
        self.assertEqual(list(proxy.dtls_records(unified)), [(23, 3)])
        self.assertEqual(list(proxy.dtls_records(legacy)), [(22, 0)])
        self.assertEqual(list(proxy.dtls_records(unified + legacy)), [(23, 3), (22, 0)])
        self.assertTrue(proxy.clear_epoch_zero_server_hello(dtls_split.forged_server_hello_fragment()))
        self.assertTrue(proxy.clear_epoch_zero_server_hello(
            unified + dtls_split.forged_server_hello_fragment()))
        self.assertIsNone(proxy.clear_epoch_zero_server_hello(unified[:-1]))

    def test_proxy_matches_real_retry_cookie_on_client_and_backend_hops(self):
        cookie = b"retry-cookie-for-test"
        extension = (b"\x00\x2c" + (len(cookie) + 2).to_bytes(2, "big")
                     + len(cookie).to_bytes(2, "big") + cookie)
        extensions = len(extension).to_bytes(2, "big") + extension
        retry = (b"\xfe\xfd" + proxy.HRR_RANDOM + b"\x00" + b"\x13\x01\x00"
                 + extensions)
        second_hello = (b"\xfe\xfd" + bytes(32) + b"\x00\x00"
                        + b"\x00\x02\x13\x01" + b"\x01\x00" + extensions)

        def datagram(kind, body):
            message = (bytes([kind]) + len(body).to_bytes(3, "big") + b"\x00\x01"
                       + bytes(3) + len(body).to_bytes(3, "big") + body)
            return (b"\x16\xfe\xfd" + bytes(8) + len(message).to_bytes(2, "big")
                    + message)

        self.assertEqual(list(proxy.handshake_messages(datagram(2, retry))), [(2, retry)])
        self.assertEqual(list(proxy.handshake_messages(datagram(1, second_hello))),
                         [(1, second_hello)])
        self.assertEqual(proxy.hello_cookie(retry, client=False), cookie)
        self.assertEqual(proxy.hello_cookie(second_hello, client=True), cookie)
        self.assertEqual(proxy.cookie_digest(cookie), proxy.cookie_digest(
            proxy.hello_cookie(second_hello, client=True)))

        def fragment(kind, body, offset, length):
            piece = body[offset:offset + length]
            message = (bytes([kind]) + len(body).to_bytes(3, "big") + b"\x00\x01"
                       + offset.to_bytes(3, "big") + len(piece).to_bytes(3, "big") + piece)
            return (b"\x16\xfe\xfd" + bytes(8) + len(message).to_bytes(2, "big")
                    + message)

        reader = proxy.HelloReassembler()
        split = len(second_hello) // 2
        self.assertEqual(list(reader.push(fragment(1, second_hello, 0, split))), [])
        self.assertEqual(list(reader.push(fragment(1, second_hello, split,
                                                    len(second_hello) - split))),
                         [(1, second_hello)])

    def test_commands_use_expected_secret_paths_and_no_secret_literals(self):
        for cmd in (dtls_split.front_command("psk", False),
                    dtls_split.relay_command("psk", False)):
            joined = " ".join(cmd)
            self.assertIn("/pki/dtls-split/tunnel.psk", joined)
            self.assertNotIn("protected DTLS split request", joined)

    def test_client_gate_requires_accepted_ech_and_bidirectional_payloads(self):
        import json

        row = {"event": "connection", "role": "client", "version": "DTLSv1_3",
               "ech": "Accepted", "sent": dtls_split.REQUEST,
               "received": dtls_split.REPLY, "io": "tokio-dtls"}
        dtls_split.check_client(json.dumps(row), True)
        for key, value in (("ech", "Rejected"), ("received", "wrong")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                dtls_split.check_client(json.dumps({**row, key: value}), True)


if __name__ == "__main__":
    unittest.main()
