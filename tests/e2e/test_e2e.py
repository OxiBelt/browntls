"""Regression tests for the Docker end-to-end harness (tests/e2e/e2e.py).

These tests need neither Docker nor a Rust toolchain: they cover the matrix,
the scenario definitions and the command lines and checks the harness
derives from them.
"""

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location("e2e", Path(__file__).with_name("e2e.py"))
e2e = importlib.util.module_from_spec(_SPEC)
sys.modules["e2e"] = e2e
_SPEC.loader.exec_module(e2e)


def connection(role, index=0, **fields):
    event = {
        "event": "connection",
        "role": role,
        "index": index,
        "peer_certificates": 1,
        "received": e2e.MESSAGE if role == "server" else e2e.MESSAGE[::-1],
    }
    event.update(fields)
    return json.dumps(event)


class MatrixTest(unittest.TestCase):
    def test_e2e_matrix_covers_every_arch_and_suite(self):
        include = e2e.matrix("e2e")["include"]
        pairs = {(m["arch"], m["suite"]) for m in include}
        self.assertEqual(len(pairs), len(include))
        self.assertEqual(
            pairs,
            {
                (a, s)
                for a in e2e.ARCHES
                for s in e2e.SUITES
                if a not in e2e.SUITES[s].skip_arches
            },
        )
        for m in include:
            self.assertEqual(m["runner"], e2e.ARCHES[m["arch"]].runner)

    def test_e2e_matrix_names_the_peer_image_for_the_cache_key(self):
        for m in e2e.matrix("e2e")["include"]:
            peer_image = e2e.SUITES[m["suite"]].peer_image
            self.assertEqual(m["peer_image"], peer_image)
            self.assertTrue((e2e.E2E_DIR / "peer" / f"{peer_image}.Dockerfile").is_file())

    def test_ubuntu_lts_peers(self):
        # Ubuntu 24.04 (OpenSSL 3.0) runs everywhere; Ubuntu 26.04's riscv64
        # image needs RVA23, which the native riscv64 runner lacks.
        pairs = {(m["arch"], m["suite"]) for m in e2e.matrix("e2e")["include"]}
        for arch in e2e.ARCHES:
            self.assertIn((arch, "openssl-3.0"), pairs)
        self.assertNotIn(("riscv64", "openssl-ubuntu-26.04"), pairs)
        for arch in ("amd64", "arm64", "riscv64-zvk"):
            self.assertIn((arch, "openssl-ubuntu-26.04"), pairs)
        dockerfile = e2e.E2E_DIR / "peer" / "ubuntu-26.04.Dockerfile"
        self.assertIn("FROM ubuntu:26.04@sha256:", dockerfile.read_text())

    def test_run_refuses_a_skipped_arch(self):
        args = mock.Mock(arch="riscv64", suite="openssl-ubuntu-26.04")
        with self.assertRaisesRegex(SystemExit, "does not run on riscv64"):
            e2e.cmd_run(args)

    def test_image_matrix_has_one_entry_per_arch(self):
        include = e2e.matrix("images")["include"]
        self.assertEqual([m["arch"] for m in include], list(e2e.ARCHES))

    def test_target_architectures(self):
        amd64 = e2e.ARCHES["amd64"]
        self.assertIn("target-cpu=x86-64-v3", amd64.rustflags)
        self.assertEqual(e2e.ARCHES["arm64"].runner, "ubuntu-26.04-arm")
        self.assertEqual(e2e.ARCHES["riscv64"].runner, "ubuntu-24.04-riscv")
        self.assertIsNone(e2e.ARCHES["riscv64"].qemu_cpu)
        zvk = e2e.ARCHES["riscv64-zvk"]
        self.assertIsNotNone(zvk.qemu_cpu)
        self.assertIn('browntls_assume_riscv="zvkned"', zvk.rustflags)
        self.assertEqual(e2e.matrix("images")["include"][3]["emulated"], True)


class ScenarioTest(unittest.TestCase):
    def test_names_are_unique(self):
        names = [s.name for s in e2e.SCENARIOS]
        self.assertEqual(len(names), len(set(names)))

    def test_peer_names_exist_for_every_suite_and_group(self):
        for sc in e2e.SCENARIOS:
            if sc.suite:
                self.assertIn(sc.suite, e2e.SUITE_NAMES, sc.name)
            for g in sc.groups:
                self.assertIn(g, e2e.GROUP_NAMES, sc.name)
            self.assertIn(
                sc.key,
                ("ecdsa-p256", "rsa-2048", "ed25519", "mldsa44", "mldsa65", "mldsa87"),
                sc.name,
            )
            self.assertEqual(sc.ml_dsa, sc.key.startswith("mldsa"), sc.name)
            self.assertTrue(set(sc.roles) <= set(e2e.ROLES), sc.name)

    def test_gnutls_scenarios_have_priority_strings(self):
        for sc in e2e.scenarios_for(e2e.SUITES["gnutls"]):
            e2e.gnutls_priority(sc)

    def test_post_quantum_scenarios_follow_peer_support(self):
        def names(suite):
            return {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}

        self.assertIn("tls13-x25519mlkem768", names("openssl"))
        self.assertIn("defaults-pq", names("openssl"))
        self.assertIn("tls13-x25519mlkem768", names("openssl-ubuntu-26.04"))
        self.assertNotIn("tls13-x25519mlkem768", names("openssl-3.0"))
        self.assertIn("defaults-classical", names("openssl-3.0"))
        self.assertNotIn("tls13-x25519mlkem768", names("gnutls"))
        self.assertNotIn("tls12-cbc-without-etm-refused", names("browntls"))

    def test_rfc10024_groups_are_limited_to_openssl_35_and_browntls(self):
        direct = {
            "tls13-secp256r1mlkem768",
            "tls13-secp384r1mlkem1024",
        }
        retry = {
            "tls13-x25519mlkem768-hello-retry-request",
            "tls13-secp256r1mlkem768-hello-retry-request",
            "tls13-secp384r1mlkem1024-hello-retry-request",
        }
        for suite in ("openssl", "openssl-ubuntu-26.04"):
            names = {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}
            self.assertTrue(direct | retry <= names, suite)
        for suite in ("openssl-3.0", "gnutls", "browntls", "go"):
            names = {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}
            self.assertTrue((direct | retry).isdisjoint(names), suite)
        for name in direct | retry:
            scenario = next(s for s in e2e.SCENARIOS if s.name == name)
            self.assertEqual(scenario.roles_for(e2e.SUITES["openssl"]), e2e.ROLES)

    def test_ml_dsa_scenarios_follow_peer_support(self):
        names = {
            "tls13-mldsa44",
            "tls13-mldsa65",
            "tls13-mldsa87",
            "tls13-mldsa65-client-auth",
        }
        self.assertEqual(names, {s.name for s in e2e.SCENARIOS if s.ml_dsa})
        # OpenSSL 3.5 or later generates the ML-DSA PKI and is the peer;
        # GnuTLS shares the Alpine image but is not an ML-DSA peer.
        for suite in ("openssl", "openssl-ubuntu-26.04", "browntls"):
            got = {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}
            self.assertTrue(names <= got, suite)
        for suite in ("openssl-3.0", "gnutls", "go"):
            got = {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}
            self.assertTrue(names.isdisjoint(got), suite)
        openssl = e2e.SUITES["openssl"]
        for sc in e2e.SCENARIOS:
            if sc.ml_dsa:
                self.assertEqual(sc.tls, "1.3", sc.name)
                both = sc.key == "mldsa65"
                self.assertEqual(
                    sc.roles_for(openssl), e2e.ROLES if both else ("client",), sc.name
                )

    def test_browntls_suite_runs_each_scenario_once(self):
        suite = e2e.SUITES["browntls"]
        for sc in e2e.scenarios_for(suite):
            self.assertEqual(sc.roles_for(suite), ("client",))


class CommandTest(unittest.TestCase):
    def scenario(self, name):
        return next(s for s in e2e.SCENARIOS if s.name == name)

    def test_hello_retry_request_restricts_only_the_server(self):
        sc = self.scenario("tls13-hello-retry-request")
        self.assertNotIn("--group", e2e.browntls_args(sc, "client"))
        server = e2e.browntls_args(sc, "server")
        self.assertEqual(server[server.index("--group") + 1], "secp256r1")
        self.assertIn("-groups", e2e.peer_server_command(sc, "openssl"))

    def test_hybrid_groups_direct_and_forced_retry_commands(self):
        for group, openssl_name in (
            ("X25519MLKEM768", "X25519MLKEM768"),
            ("secp256r1MLKEM768", "SecP256r1MLKEM768"),
            ("secp384r1MLKEM1024", "SecP384r1MLKEM1024"),
        ):
            retry = next(
                s for s in e2e.SCENARIOS
                if s.name == f"tls13-{group.lower()}-hello-retry-request"
            )
            self.assertEqual(retry.expect_handshake, "FullWithHelloRetryRequest")
            self.assertEqual(retry.groups, (group,))
            self.assertEqual(retry.client_groups, ("X25519", group))

            # Both orientations configure the client to send X25519 first.
            brown_client = e2e.browntls_args(retry, "client")
            self.assertEqual(
                [brown_client[i + 1] for i, arg in enumerate(brown_client) if arg == "--group"],
                ["X25519", group],
            )
            peer_server = e2e.peer_server_command(retry, "openssl")
            self.assertEqual(peer_server[peer_server.index("-groups") + 1], openssl_name)

            # As a server, browntls accepts only the target while OpenSSL's
            # client offers X25519 first and can retry with the target.
            brown_server = e2e.browntls_args(retry, "server")
            self.assertEqual(brown_server[brown_server.index("--group") + 1], group)
            peer_client = e2e.peer_client_command(retry, "openssl")[2]
            self.assertIn(f"-groups '*X25519:{openssl_name}'", peer_client)

            direct = next(
                s for s in e2e.SCENARIOS
                if s.name == f"tls13-{group.lower()}" and s.groups == (group,)
            )
            self.assertEqual(direct.expect_handshake, "Full")
            self.assertEqual(direct.expect_group, group)

    def test_openssl_tls12_cbc_without_etm(self):
        sc = self.scenario("tls12-cbc-without-etm-refused")
        cmd = e2e.peer_server_command(sc, "openssl")
        self.assertEqual(cmd[cmd.index("-cipher") + 1], "ECDHE-RSA-AES128-SHA256")
        self.assertIn("-tls1_2", cmd)
        self.assertEqual(e2e.peer_env(sc, "openssl"), {"OPENSSL_CONF": f"{e2e.SHARE}/no-etm.cnf"})
        self.assertTrue(e2e.gnutls_priority(sc).endswith("%NO_ETM"))
        self.assertNotIn("--allow-mac-then-encrypt", e2e.browntls_args(sc, "client"))
        allowed = self.scenario("tls12-cbc-without-etm-allowed")
        self.assertIn("--allow-mac-then-encrypt", e2e.browntls_args(allowed, "server"))

    def test_optional_extension_arguments(self):
        sc = self.scenario("tls13-optional-extensions")
        client = e2e.browntls_args(sc, "client")
        server = e2e.browntls_args(sc, "server")
        for flag in ("--ticket-request", "--padding"):
            self.assertIn(flag, client)
            self.assertNotIn(flag, server)
        for args in (client, server):
            self.assertEqual(
                args[args.index("--record-size-limit") + 1], str(e2e.OPTIONAL_RECORD_SIZE_LIMIT)
            )
            # A browntls server sends GREASE too (RFC 8701 §4.1).
            self.assertIn("--grease", args)
        plain = self.scenario("tls13-aes128gcm-x25519")
        for role in e2e.ROLES:
            self.assertNotIn("--grease", e2e.browntls_args(plain, role))
        self.assertNotIn("--record-size-limit", e2e.browntls_args(plain, "server"))

    def test_server_grease_meets_tls13_client_authentication(self):
        sc = self.scenario("tls13-optional-extensions-client-auth")
        self.assertEqual(sc.tls, "1.3")
        self.assertTrue(sc.client_auth and sc.optional_extensions)
        self.assertIn("server", sc.roles)
        server = e2e.browntls_args(sc, "server")
        self.assertIn("--grease", server)
        self.assertIn("--client-ca", server)
        client = e2e.browntls_args(sc, "client")
        self.assertIn("--grease", client)
        self.assertIn("--cert", client)
        # Every peer client presents its certificate to the browntls server.
        self.assertIn("-cert", e2e.peer_client_command(sc, "openssl")[2])
        self.assertIn("--x509certfile", e2e.peer_client_command(sc, "gnutls")[2])
        for suite in ("openssl", "openssl-3.0", "openssl-ubuntu-26.04", "gnutls"):
            names = {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}
            self.assertIn(sc.name, names, suite)
            self.assertIn("server", sc.roles_for(e2e.SUITES[suite]), suite)
        browntls = e2e.SUITES["browntls"]
        self.assertIn(sc, e2e.scenarios_for(browntls))
        self.assertNotIn(sc, e2e.scenarios_for(e2e.SUITES["go"]))

    def test_client_auth_arguments(self):
        sc = self.scenario("tls13-client-auth")
        self.assertIn("--client-ca", e2e.browntls_args(sc, "server"))
        self.assertIn("--cert", e2e.browntls_args(sc, "client"))
        self.assertIn("-Verify", e2e.peer_server_command(sc, "openssl"))
        self.assertIn("--require-client-cert", e2e.peer_server_command(sc, "gnutls"))

    def test_ml_dsa_arguments(self):
        sc = self.scenario("tls13-mldsa65-client-auth")
        for role in e2e.ROLES:
            args = e2e.browntls_args(sc, role)
            self.assertIn("--ml-dsa", args)
            self.assertIn(e2e.pki("mldsa65", f"{role}.key"), args)
        server = e2e.peer_server_command(sc, "openssl")
        self.assertEqual(server[server.index("-sigalgs") + 1], "mldsa65")
        self.assertIn("-Verify", server)
        client = e2e.peer_client_command(sc, "openssl")[2]
        self.assertIn("-sigalgs mldsa65", client)
        self.assertIn("/pki/mldsa65/client.key", client)
        for key in ("mldsa44", "mldsa87"):
            server = e2e.peer_server_command(self.scenario(f"tls13-{key}"), "openssl")
            self.assertEqual(server[server.index("-sigalgs") + 1], key)
        plain = self.scenario("tls13-client-auth")
        self.assertNotIn("--ml-dsa", e2e.browntls_args(plain, "client"))
        self.assertNotIn("-sigalgs", e2e.peer_server_command(plain, "openssl"))
        self.assertNotIn("-sigalgs", e2e.peer_client_command(plain, "openssl")[2])

    def test_async_scenarios_pass_the_flag_to_both_roles(self):
        # ECH scenarios pass it to the client-facing server alone (see
        # EchTest.test_split_mode_over_tokio).
        scenarios = [s for s in e2e.SCENARIOS if s.async_io and s.ech is None]
        self.assertEqual(len(scenarios), 4)
        for sc in scenarios:
            for role in sc.roles:
                self.assertIn("--async", e2e.browntls_args(sc, role))
        plain = self.scenario("tls13-aes128gcm-x25519")
        self.assertNotIn("--async", e2e.browntls_args(plain, "client"))

    def test_early_data_scenario_commands(self):
        sc = self.scenario("unbuffered-tls13-early-data")
        server = e2e.browntls_args(sc, "server")
        self.assertIn("--unbuffered", server)
        self.assertIn("--early-data", server)
        self.assertEqual(server[server.index("--accept") + 1], "2")
        client = e2e.peer_client_command(sc, "openssl")[2]
        for option in ("-sess_out /tmp/session", "-sess_in /tmp/session", "-early_data /tmp/early"):
            self.assertIn(option, client)
        # Only the OpenSSL clients send early data, and only to a server.
        got = {s.name for s in e2e.SUITES.values() if sc.applies_to(s)}
        self.assertEqual(got, {"openssl", "openssl-3.0", "openssl-ubuntu-26.04"})
        self.assertEqual(sc.roles, ("server",))
        plain = self.scenario("tls13-resumption")
        self.assertNotIn("--early-data", e2e.browntls_args(plain, "client"))
        self.assertNotIn("--unbuffered", e2e.browntls_args(plain, "client"))
        self.assertNotIn("-early_data", e2e.peer_client_command(plain, "openssl")[2])

    def test_peer_clients_connect_to_the_server_alias(self):
        sc = self.scenario("tls12-rsa-chacha20")
        for impl in ("openssl", "gnutls"):
            cmd = e2e.peer_client_command(sc, impl)
            self.assertEqual(cmd[:2], ["sh", "-c"])
            self.assertIn(e2e.SERVER_ALIAS, cmd[2])

    def test_resumption_uses_two_connections(self):
        sc = self.scenario("tls13-resumption")
        args = e2e.browntls_args(sc, "client")
        self.assertEqual(args[args.index("--connections") + 1], "2")
        server = e2e.peer_server_command(sc, "openssl")
        self.assertEqual(server[server.index("-naccept") + 1], "2")


class CheckTest(unittest.TestCase):
    def scenario(self, name):
        return next(s for s in e2e.SCENARIOS if s.name == name)

    def test_expected_negotiation_passes(self):
        sc = self.scenario("tls13-aes128gcm-x25519")
        out = connection(
            "client",
            version="TLSv1_3",
            suite="TLS13_AES_128_GCM_SHA256",
            group="X25519",
            handshake="Full",
        )
        c = e2e.Container("c", 0, out)
        self.assertEqual(e2e.check_browntls(sc, "client", c, e2e.MESSAGE[::-1]), [])

    def test_wrong_group_and_reply_fail(self):
        sc = self.scenario("tls13-aes128gcm-x25519")
        out = connection(
            "client",
            version="TLSv1_3",
            suite="TLS13_AES_128_GCM_SHA256",
            group="secp256r1",
            handshake="Full",
            received="something else",
        )
        problems = e2e.check_browntls(sc, "client", e2e.Container("c", 0, out), e2e.MESSAGE[::-1])
        self.assertEqual(len(problems), 2, problems)

    def test_missing_connection_and_exit_status_fail(self):
        sc = self.scenario("tls12-rsa-chacha20")
        out = '{"event":"error","message":"peer is incompatible"}'
        problems = e2e.check_browntls(sc, "server", e2e.Container("s", 1, out), None)
        self.assertEqual(len(problems), 3, problems)

    def test_async_scenarios_require_async_output(self):
        sc = self.scenario("async-tls12")
        common = dict(
            version="TLSv1_2",
            suite="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            group="secp256r1",
            handshake="Full",
        )
        reply = e2e.MESSAGE[::-1]
        ok = e2e.Container("c", 0, connection("client", io="async", **common))
        self.assertEqual(e2e.check_browntls(sc, "client", ok, reply), [])
        blocking = e2e.Container("c", 0, connection("client", **common))
        self.assertEqual(len(e2e.check_browntls(sc, "client", blocking, reply)), 1)

    def test_resumed_connection_must_be_resumed(self):
        sc = self.scenario("tls12-resumption")
        common = dict(version="TLSv1_2", suite="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        first = connection("client", 0, group="X25519", handshake="Full", **common)
        resumed = connection("client", 1, group="none", handshake="Resumed", **common)
        full = connection("client", 1, group="X25519", handshake="Full", **common)
        reply = e2e.MESSAGE[::-1]
        ok = e2e.Container("c", 0, first + "\n" + resumed)
        self.assertEqual(e2e.check_browntls(sc, "client", ok, reply), [])
        bad = e2e.Container("c", 0, first + "\n" + full)
        self.assertEqual(len(e2e.check_browntls(sc, "client", bad, reply)), 1)

    def test_early_data_must_be_read_and_answered_early(self):
        sc = self.scenario("unbuffered-tls13-early-data")
        common = dict(
            version="TLSv1_3",
            suite="TLS13_AES_128_GCM_SHA256",
            group="X25519",
            io="tokio-unbuffered",
        )

        def run(resumed=None, **first):
            out = connection(
                "server", 0, handshake="Full", early_data=False, half_rtt=False,
                **{**common, **first},
            ) + "\n" + connection(
                "server", 1, handshake="Resumed",
                **{**common, "early_data": True, "half_rtt": True, **(resumed or {})},
            )
            return e2e.check_browntls(sc, "server", e2e.Container("s", 0, out), None)

        self.assertEqual(run(), [])
        # The reply waited for the handshake.
        self.assertEqual(len(run({"half_rtt": False})), 1)
        # The request did not come as early data.
        self.assertEqual(len(run({"early_data": False, "half_rtt": False})), 2)
        # A peer without the output fields, or the buffered streams.
        self.assertEqual(len(run({"early_data": None})), 1)
        self.assertEqual(len(run(io="async")), 1)

    def test_key_update_needs_the_flag_and_openssl_evidence(self):
        sc = self.scenario("tls13-key-update")
        self.assertIn("--key-update", e2e.browntls_args(sc, "client"))
        self.assertIn("-msg", e2e.peer_server_command(sc, "openssl"))
        self.assertIn("-msg", e2e.peer_client_command(sc, "openssl")[2])
        plain = self.scenario("tls13-aes128gcm-x25519")
        self.assertNotIn("--key-update", e2e.browntls_args(plain, "client"))
        self.assertNotIn("-msg", e2e.peer_server_command(plain, "openssl"))
        common = dict(version="TLSv1_3", suite="TLS13_AES_128_GCM_SHA256",
                      group="X25519", handshake="Full")
        reply = e2e.MESSAGE[::-1]
        sent = e2e.Container("c", 0, connection("client", key_update=True, **common))
        self.assertEqual(e2e.check_browntls(sc, "client", sent, reply), [])
        quiet = e2e.Container("c", 0, connection("client", **common))
        self.assertEqual(len(e2e.check_browntls(sc, "client", quiet, reply)), 1)

        # `openssl -msg` output captured from OpenSSL 3.0: the server
        # answers the update; the client only receives it, then prints the
        # reply on its own line.
        received = (
            "<<< TLS 1.3, InnerContent [length 0001]\n    16\n"
            "<<< TLS 1.3, Handshake [length 0005], KeyUpdate\n"
            "    18 00 00 01 01\n"
        )
        answered = (
            ">>> TLS 1.2, InnerContent [length 0001]\n    16\n"
            ">>> TLS 1.3, Handshake [length 0005], KeyUpdate\n"
            "    18 00 00 01 00\n"
        )
        client_log = received + "<<< TLS 1.2, RecordHeader [length 0005]\n" + reply + "\n"

        def check(log, role, scenario=sc, impl="openssl"):
            peer = e2e.Container("peer", 0, log)
            return e2e.check_openssl_key_update(scenario, impl, role, peer)

        self.assertEqual(check(received + answered, "server"), [])
        self.assertEqual(check(client_log, "client"), [])
        self.assertIn(reply, client_log.splitlines())
        # A server that did not answer, a peer that saw no update, or one
        # that saw an update not asking for one.
        self.assertEqual(len(check(received, "server")), 1)
        self.assertEqual(len(check(answered, "server")), 1)
        self.assertEqual(len(check("", "client")), 1)
        self.assertEqual(len(check(received.replace("01 01", "01 00"), "client")), 1)
        # Not checked without the scenario flag or for other peers.
        self.assertEqual(check("", "client", scenario=plain), [])
        self.assertEqual(check("", "client", impl="gnutls"), [])

    def test_refusal_must_fail_for_its_reason(self):
        sc = self.scenario("tls12-cbc-without-etm-refused")
        why = '{"event":"error","message":"peer is incompatible: EncryptThenMacExtensionRequired"}'
        self.assertEqual(e2e.check_browntls(sc, "client", e2e.Container("c", 1, why), None), [])
        other = '{"event":"error","message":"invalid peer certificate: UnknownIssuer"}'
        self.assertEqual(len(e2e.check_browntls(sc, "client", e2e.Container("c", 1, other), None)), 1)
        accepted = connection("client", version="TLSv1_2")
        self.assertEqual(
            len(e2e.check_browntls(sc, "client", e2e.Container("c", 0, accepted), None)), 3
        )

    def test_client_auth_requires_a_client_certificate(self):
        sc = self.scenario("tls12-client-auth")
        out = connection(
            "server",
            version="TLSv1_2",
            suite="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            group="secp256r1",
            handshake="Full",
            peer_certificates=0,
        )
        problems = e2e.check_browntls(sc, "server", e2e.Container("s", 0, out), None)
        self.assertEqual(problems, ["browntls server saw no client certificate"])


class EchTest(unittest.TestCase):
    def scenario(self, name):
        return next(s for s in e2e.SCENARIOS if s.name == name)

    def names(self, suite):
        return {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}

    def test_suites_and_roles(self):
        go = e2e.SUITES["go"]
        self.assertTrue(all(s.ech is not None for s in e2e.scenarios_for(go)))
        for suite in ("openssl", "openssl-3.0", "openssl-ubuntu-26.04", "gnutls"):
            self.assertFalse(any(n.startswith("ech-") for n in self.names(suite)), suite)
        browntls = self.names("browntls")
        for sc in e2e.SCENARIOS:
            if sc.ech is not None:
                self.assertIn(sc.name, browntls)
        # Go has no split-mode server, nor GREASE or random identifiers.
        self.assertEqual(self.scenario("ech-split").roles_for(go), ("server",))
        self.assertEqual(self.scenario("ech-shared").roles_for(go), ("client", "server"))
        self.assertNotIn("ech-split-grease", self.names("go"))
        self.assertNotIn("ech-split-random-config-id", self.names("go"))

    def test_split_mode_commands(self):
        sc = self.scenario("ech-split-hello-retry-request")
        front = e2e.ech_client_facing_args(sc)
        self.assertEqual(front[0], "client-facing")
        self.assertIn(f"{e2e.SERVER_ALIAS}={e2e.BACKEND_ALIAS}:{e2e.PORT}", front)
        self.assertIn(e2e.pki(sc.key, "public.pem"), front)
        self.assertNotIn("--group", front)
        backend = e2e.ech_terminating_server_args(sc, 1, backend=True)
        self.assertIn("--ech-backend", backend)
        self.assertNotIn("--ech-config", backend)
        self.assertEqual(backend[backend.index("--group") + 1], "secp256r1")
        client = e2e.ech_browntls_client_args(sc)
        self.assertEqual(client[client.index("--server-name") + 1], e2e.SERVER_ALIAS)
        self.assertIn(e2e.ech_file("current", "ech-config-list"), client)

    def test_client_variants(self):
        stale = self.scenario("ech-split-retry-configs")
        client = e2e.ech_browntls_client_args(stale)
        self.assertIn(e2e.ech_file("stale", "ech-config-list"), client)
        self.assertIn("--ech-retry", client)
        self.assertIn("-retry", e2e.ech_go_client_command(stale))
        front = e2e.ech_client_facing_args(stale)
        self.assertEqual(front[front.index("--accept") + 1], "2")
        grease = self.scenario("ech-split-grease")
        client = e2e.ech_browntls_client_args(grease)
        self.assertIn("--ech-grease", client)
        self.assertNotIn("--ech-config-list", client)
        self.assertEqual(client[client.index("--server-name") + 1], e2e.ECH_PUBLIC_NAME)
        random = self.scenario("ech-split-random-config-id")
        self.assertIn("--ech-random-config-id", e2e.ech_browntls_client_args(random))
        front = e2e.ech_client_facing_args(random)
        self.assertIn("--ech-trial-decryption", front)
        self.assertIn("--ech-public-name-check", front)

    def test_split_mode_over_tokio(self):
        for prefix, flag, io in (
            ("async", "--async", "async"),
            ("unbuffered", "--unbuffered", "tokio-unbuffered"),
        ):
            names = [f"{prefix}-ech-split-{n}" for n in ("hello-retry-request", "retry-configs")]
            for name in names:
                self.assertIn(name, self.names("go"))
            grease = f"{prefix}-ech-split-grease"
            self.assertIn(grease, self.names("browntls"))
            self.assertNotIn(grease, self.names("go"))
            sc = self.scenario(f"{prefix}-ech-split-retry-configs")
            front = e2e.ech_client_facing_args(sc)
            self.assertEqual(front.count(flag), 1)
            self.assertNotIn("--unbuffered" if flag == "--async" else "--async", front)
            # Only the client-facing server runs over Tokio.
            self.assertNotIn(flag, e2e.ech_terminating_server_args(sc, 1, backend=True))
            self.assertNotIn(flag, e2e.ech_browntls_client_args(sc))

            decisions = "\n".join(
                [
                    f'{{"event":"client-facing","decision":"Local","ech":"Rejected","io":"{io}"}}',
                    f'{{"event":"ech-required","role":"server","index":0,"io":"{io}"}}',
                    (
                        '{"event":"client-facing","decision":"Forward","ech":"Accepted",'
                        f'"server_name":"{e2e.SERVER_ALIAS}","io":"{io}"}}'
                    ),
                ]
            )
            relayed = f'{{"event":"relayed","index":1,"to_backend":9,"to_client":8,"io":"{io}"}}'
            reset = f'{{"event":"relayed","index":1,"reset":true,"io":"{io}"}}'
            for end in (relayed, reset):
                good = e2e.Container("f", 0, decisions + "\n" + end)
                self.assertEqual(e2e.check_client_facing(sc, good), [])
            # A relay that moved nothing, or none at all.
            empty = relayed.replace('"to_client":8', '"to_client":0')
            self.assertEqual(
                len(e2e.check_client_facing(sc, e2e.Container("f", 0, decisions + "\n" + empty))), 1
            )
            self.assertEqual(len(e2e.check_client_facing(sc, e2e.Container("f", 0, decisions))), 1)
            # The blocking client-facing server reports no `io`.
            blocking = (decisions + "\n" + relayed).replace(f',"io":"{io}"', "")
            self.assertEqual(len(e2e.check_client_facing(sc, e2e.Container("f", 0, blocking))), 4)
            plain = self.scenario("ech-split-retry-configs")
            self.assertNotIn(flag, e2e.ech_client_facing_args(plain))

    def test_shared_mode_commands(self):
        sc = self.scenario("ech-shared-hello-retry-request")
        server = e2e.ech_terminating_server_args(sc, 1, backend=False)
        self.assertIn("--ech-config", server)
        self.assertNotIn("--ech-backend", server)
        self.assertTrue(any(a.startswith(e2e.ECH_PUBLIC_NAME + ",") for a in server))
        go = e2e.ech_go_server_command(sc)
        self.assertIn("-p256-only", go)
        self.assertEqual(go.count("-cert"), 2)

    def test_checks(self):
        sc = self.scenario("ech-split-retry-configs")
        reply = e2e.MESSAGE[::-1]
        rejected = '{"event":"ech-rejected","index":0,"retry_configs":true}'
        accepted = connection(
            "client", version="TLSv1_3", handshake="Full", ech="Accepted", received=reply
        )
        good = e2e.Container("c", 0, rejected + "\n" + accepted)
        self.assertEqual(e2e.check_ech_client(sc, "browntls", good), [])
        # The retry must follow exactly one rejection.
        self.assertEqual(
            len(e2e.check_ech_client(sc, "browntls", e2e.Container("c", 0, accepted))), 1
        )
        go = json.dumps(
            {
                "event": "connection",
                "role": "client",
                "version": "TLSv1_3",
                "handshake": "Full",
                "ech_accepted": False,
                "received": reply,
            }
        )
        problems = e2e.check_ech_client(sc, "go", e2e.Container("c", 0, rejected + "\n" + go))
        self.assertEqual(problems, ["go client: ECH not accepted"])

        decisions = "\n".join(
            [
                '{"event":"client-facing","decision":"Local","ech":"Rejected"}',
                '{"event":"ech-required","role":"server","index":0}',
                '{"event":"client-facing","decision":"Forward","ech":"Accepted",'
                f'"server_name":"{e2e.SERVER_ALIAS}"}}',
            ]
        )
        self.assertEqual(e2e.check_client_facing(sc, e2e.Container("f", 0, decisions)), [])
        wrong = decisions.replace('"Forward"', '"Local"')
        self.assertEqual(len(e2e.check_client_facing(sc, e2e.Container("f", 0, wrong))), 1)

        backend = connection(
            "server", version="TLSv1_3", handshake="Full", ech="Accepted", server_name="tls-server"
        )
        self.assertEqual(
            e2e.check_ech_server(sc, "browntls", "b", e2e.Container("b", 0, backend), 1, 0, 0), []
        )
        outer = backend.replace("tls-server", e2e.ECH_PUBLIC_NAME)
        self.assertEqual(
            len(e2e.check_ech_server(sc, "browntls", "b", e2e.Container("b", 0, outer), 1, 0, 0)), 1
        )


# An `openssl` stand-in for gen-pki.sh: it logs its arguments, creates the
# `-out` file, and lists `FAKE_TLS_SIGALGS` as the TLS signature algorithms
# (failing like OpenSSL 3.0, which lacks the option, when that is empty).
FAKE_OPENSSL = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_OPENSSL_LOG"
if [ "$1" = list ]; then
  [ -n "$FAKE_TLS_SIGALGS" ] || { echo "list: Unknown option: $2" >&2; exit 1; }
  printf '%s\\n' "$FAKE_TLS_SIGALGS"
  exit 0
fi
prev=
for arg in "$@"; do
  [ "$prev" = -out ] && : > "$arg"
  prev=$arg
done
exit 0
"""


class GenPkiTest(unittest.TestCase):
    """peer/gen-pki.sh generates ML-DSA PKI only where OpenSSL supports it."""

    def generate(self, tls_sigalgs):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp, "bin")
            bin_dir.mkdir()
            fake = bin_dir / "openssl"
            fake.write_text(FAKE_OPENSSL)
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            log = Path(tmp, "openssl.log")
            env = {
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "FAKE_OPENSSL_LOG": str(log),
                "FAKE_TLS_SIGALGS": tls_sigalgs,
            }
            out = Path(tmp, "pki")
            subprocess.run(
                ["sh", str(e2e.E2E_DIR / "peer" / "gen-pki.sh"), str(out)],
                env=env,
                check=True,
                capture_output=True,
            )
            return sorted(p.name for p in out.iterdir()), log.read_text()

    def test_openssl_30_gets_the_classical_key_types(self):
        dirs, log = self.generate("")
        self.assertEqual(dirs, ["ecdsa-p256", "ed25519", "rsa-2048"])
        self.assertNotIn("ML-DSA", log)

    def test_openssl_35_also_gets_ml_dsa(self):
        dirs, log = self.generate("ecdsa_secp256r1_sha256:ed25519:mldsa44:mldsa65:mldsa87")
        self.assertEqual(
            dirs, ["ecdsa-p256", "ed25519", "mldsa44", "mldsa65", "mldsa87", "rsa-2048"]
        )
        for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            # CA, server, client and public keys.
            self.assertEqual(log.count(f"genpkey -algorithm {name} "), 4, name)

    def test_only_listed_parameter_sets_are_generated(self):
        dirs, _ = self.generate("ed25519:mldsa65")
        self.assertIn("mldsa65", dirs)
        self.assertNotIn("mldsa44", dirs)
        self.assertNotIn("mldsa87", dirs)


class DockerTest(unittest.TestCase):
    def test_timeout_reports_the_last_output(self):
        lines = [f"#{i} step {i}".encode() for i in range(100)]
        expired = subprocess.TimeoutExpired(
            ["docker", "build"], 1800, output=b"", stderr=b"\n".join(lines) + b"\n"
        )
        with mock.patch.object(e2e.subprocess, "run", side_effect=expired):
            with self.assertRaises(e2e.DockerError) as raised:
                e2e.docker("build", ".", timeout=1800)
        message = str(raised.exception)
        self.assertIn("docker build timed out after 1800s", message)
        self.assertIn("#99 step 99", message)
        self.assertIn(f"#{100 - e2e.TIMEOUT_TAIL_LINES} step", message)
        self.assertNotIn(f"#{99 - e2e.TIMEOUT_TAIL_LINES} step", message)

    def test_timeout_without_output(self):
        expired = subprocess.TimeoutExpired(["docker", "build"], 5)
        with mock.patch.object(e2e.subprocess, "run", side_effect=expired):
            with self.assertRaises(e2e.DockerError) as raised:
                e2e.docker("build", ".", timeout=5)
        self.assertEqual(str(raised.exception), "docker build timed out after 5s")

    def test_peer_build_uses_plain_progress_and_can_be_saved(self):
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(["docker", *args], 0, "", "")

        args = e2e.parser().parse_args(["build-peer", "--suite", "go", "--save", "/nonexistent/peer.tar"])
        with mock.patch.object(e2e, "docker", side_effect=fake_docker), \
                mock.patch.object(e2e.Path, "mkdir"), \
                mock.patch("builtins.print"):
            self.assertEqual(args.func(args), 0)
        (build, build_kwargs), (save, _) = calls
        self.assertEqual(build[0], "build")
        self.assertIn("browntls-e2e-peer:go", build)
        self.assertEqual(build_kwargs["env"], {"BUILDKIT_PROGRESS": "plain"})
        self.assertEqual(save, ("save", "-o", "/nonexistent/peer.tar", "browntls-e2e-peer:go"))


if __name__ == "__main__":
    unittest.main()
