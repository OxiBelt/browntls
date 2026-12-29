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
        # The browntls defaults (X25519MLKEM768 alone) must be refused by a
        # peer without post-quantum groups; COMPAT_KX_GROUPS reaches it.
        self.assertIn("defaults-classical-refused", names("openssl-3.0"))
        self.assertIn("compat-groups-classical", names("openssl-3.0"))
        self.assertIn("compat-groups-classical", names("gnutls"))
        self.assertNotIn("defaults-classical-refused", names("openssl"))
        self.assertNotIn("compat-groups-pq", names("openssl-3.0"))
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
        # The client offers the COMPAT_KX_GROUPS order, whose key shares
        # do not include P-256.
        client = e2e.browntls_args(sc, "client")
        groups = [client[i + 1] for i, a in enumerate(client) if a == "--group"]
        self.assertEqual(tuple(groups), e2e.COMPAT_GROUPS)
        self.assertNotIn("secp256r1", groups[:2])
        server = e2e.browntls_args(sc, "server")
        self.assertEqual(server[server.index("--group") + 1], "secp256r1")
        self.assertIn("-groups", e2e.peer_server_command(sc, "openssl"))

    def test_defaults_refusal_and_compat_groups(self):
        refused = self.scenario("defaults-classical-refused")
        self.assertTrue(refused.refused)
        self.assertIn("NoKxGroupsInCommon", refused.refusal)
        for role in e2e.ROLES:
            self.assertNotIn("--group", e2e.browntls_args(refused, role))
        compat = self.scenario("compat-groups-classical")
        self.assertFalse(compat.refused)
        for role in e2e.ROLES:
            args = e2e.browntls_args(compat, role)
            groups = [args[i + 1] for i, a in enumerate(args) if a == "--group"]
            self.assertEqual(tuple(groups), e2e.COMPAT_GROUPS)
        # The peer stays on its own defaults.
        self.assertNotIn("-groups", e2e.peer_server_command(compat, "openssl"))

    def test_ml_kem_groups_direct_and_forced_retry_commands(self):
        for group, openssl_name in (
            ("X25519MLKEM768", "X25519MLKEM768"),
            ("secp256r1MLKEM768", "SecP256r1MLKEM768"),
            ("secp384r1MLKEM1024", "SecP384r1MLKEM1024"),
            ("MLKEM512", "MLKEM512"),
            ("MLKEM768", "MLKEM768"),
            ("MLKEM1024", "MLKEM1024"),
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

    def test_pure_ml_kem_groups_need_openssl_35_only(self):
        # Pure ML-KEM runs against OpenSSL 3.5 or later (and not against
        # peers without it), whatever the peer's X25519MLKEM768 support.
        openssl_35 = next(s for s in e2e.SUITES.values() if "openssl-35" in s.features)
        without = next(
            s for s in e2e.SUITES.values()
            if s.implementation == "openssl" and "openssl-35" not in s.features
        )
        for group in e2e.PURE_MLKEM_GROUPS:
            for name in (f"tls13-{group.lower()}", f"tls13-{group.lower()}-hello-retry-request"):
                sc = self.scenario(name)
                self.assertEqual(sc.requires, frozenset({"openssl-35"}))
                self.assertTrue(sc.applies_to(openssl_35))
                self.assertFalse(sc.applies_to(without))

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
            # The library defaults: no option turns ML-DSA on.
            self.assertNotIn("--ml-dsa", args)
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
        self.assertEqual(len(scenarios), 5)
        for sc in scenarios:
            for role in sc.roles:
                self.assertIn("--async", e2e.browntls_args(sc, role))
        plain = self.scenario("tls13-aes128gcm-x25519")
        self.assertNotIn("--async", e2e.browntls_args(plain, "client"))

    def test_tls12_psk_commands(self):
        sc = self.scenario("tls12-psk-ecdhe-aes128cbc-sha256")
        hex_key = e2e.TLS12_PSK_KEY.hex()
        server = e2e.peer_server_command(sc, "openssl")
        self.assertIn("-nocert", server)
        self.assertNotIn("-cert", server)
        self.assertEqual(server[server.index("-psk") + 1], hex_key)
        self.assertEqual(server[server.index("-cipher") + 1], "ECDHE-PSK-AES128-CBC-SHA256")
        client = e2e.peer_client_command(sc, "openssl")[2]
        self.assertIn(f"-psk {hex_key}", client)
        self.assertIn(f"-psk_identity {e2e.TLS12_PSK_IDENTITY}", client)
        brown_server = e2e.browntls_args(sc, "server")
        self.assertNotIn("--cert", brown_server)
        for role in e2e.ROLES:
            args = e2e.browntls_args(sc, role)
            self.assertEqual(args[args.index("--tls12-psk-file") + 1], e2e.TLS12_PSK_FILE)
        plain = self.scenario("tls12-ecdsa-aes128gcm")
        self.assertNotIn("--tls12-psk-file", e2e.browntls_args(plain, "client"))
        self.assertNotIn("-psk", e2e.peer_server_command(plain, "openssl"))
        # The PSK suites need a peer with them: OpenSSL or browntls.
        for name, suite in e2e.SUITES.items():
            applies = [s for s in e2e.scenarios_for(suite) if s.tls12_psk]
            self.assertEqual(bool(applies), "tls12-psk" in suite.features, name)
            rfc8442 = [s for s in applies if "rfc8442" in s.name]
            self.assertEqual(bool(rfc8442), name == "browntls", name)
        psk_plain = self.scenario("tls12-psk-aes256gcm")
        self.assertEqual(psk_plain.expect_group, "none")
        self.assertNotIn("-groups", e2e.peer_server_command(psk_plain, "openssl"))
        # RFC 7905 and RFC 6655 run against the OpenSSL peers, by OpenSSL
        # name, the RFC 6655 ones without a group.
        for name, cipher in (
            ("tls12-psk-chacha20", "PSK-CHACHA20-POLY1305"),
            ("tls12-psk-ecdhe-chacha20", "ECDHE-PSK-CHACHA20-POLY1305"),
            ("tls12-psk-aes128ccm", "PSK-AES128-CCM"),
            ("tls12-psk-aes256ccm", "PSK-AES256-CCM"),
            ("tls12-psk-aes128ccm8", "PSK-AES128-CCM8:@SECLEVEL=0"),
            ("tls12-psk-aes256ccm8", "PSK-AES256-CCM8:@SECLEVEL=0"),
        ):
            sc = self.scenario(name)
            self.assertEqual(sc.requires, frozenset({"tls12-psk"}), name)
            server = e2e.peer_server_command(sc, "openssl")
            self.assertEqual(server[server.index("-cipher") + 1], cipher, name)
            client = e2e.peer_client_command(sc, "openssl")[2]
            self.assertIn(f"-cipher {cipher}", client, name)
            args = e2e.browntls_args(sc, "client")
            self.assertEqual(args[args.index("--suite") + 1], sc.suite, name)
            self.assertEqual(sc.expect_group == "none", "ECDHE" not in sc.suite, name)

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

    def test_routed_half_rtt_scenarios_and_commands(self):
        scenarios = [sc for sc in e2e.SCENARIOS if sc.routed_half_rtt is not None]
        self.assertEqual(
            {sc.name for sc in scenarios},
            {
                "routed-unbuffered-half-rtt",
                "routed-unbuffered-half-rtt-disabled-control",
            },
        )
        self.assertEqual({sc.routed_half_rtt for sc in scenarios}, {False, True})
        for suite in e2e.SUITES.values():
            selected = {sc.name for sc in e2e.scenarios_for(suite)}
            if suite.name in {"browntls", "openssl"}:
                self.assertTrue({sc.name for sc in scenarios} <= selected, suite.name)
                for arch in e2e.ARCHES.values():
                    self.assertTrue(suite.runs_on(arch), (suite.name, arch.name))
            else:
                self.assertTrue({sc.name for sc in scenarios}.isdisjoint(selected), suite.name)
        enabled = self.scenario("routed-unbuffered-half-rtt")
        control = self.scenario("routed-unbuffered-half-rtt-disabled-control")
        self.assertEqual(e2e.browntls_args(enabled, "server")[0], "routed-half-rtt-server")
        self.assertEqual(
            e2e.browntls_args(control, "server")[0],
            "routed-half-rtt-control-server",
        )
        for scenario in scenarios:
            args = e2e.browntls_args(scenario, "server")
            self.assertEqual(args[args.index("--tls") + 1], "1.3")
            self.assertIn("--cert", args)
            self.assertIn("--key", args)
            self.assertNotIn("--unbuffered", args)
            self.assertEqual(scenario.roles_for(e2e.SUITES["openssl"]), ("server",))
            self.assertEqual(scenario.roles_for(e2e.SUITES["browntls"]), ("client",))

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

    def test_tls12_psk_needs_the_identity_and_no_certificate(self):
        sc = self.scenario("tls12-psk-aes256gcm")
        fields = dict(
            version="TLSv1_2",
            suite="TLS_PSK_WITH_AES_256_GCM_SHA384",
            group="none",
            handshake="Full",
            peer_certificates=0,
            external_psk_identity=e2e.TLS12_PSK_IDENTITY,
        )
        for role in e2e.ROLES:
            reply = e2e.MESSAGE[::-1] if role == "client" else None
            ok = e2e.Container("c", 0, connection(role, **fields))
            self.assertEqual(e2e.check_browntls(sc, role, ok, reply), [])
            for change in ({"external_psk_identity": "none"}, {"peer_certificates": 1}):
                bad = e2e.Container("c", 0, connection(role, **{**fields, **change}))
                self.assertNotEqual(e2e.check_browntls(sc, role, bad, reply), [], change)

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

    def test_routed_half_rtt_checks_configuration_placement_and_reply(self):
        def check(enabled, **changed):
            name = (
                "routed-unbuffered-half-rtt"
                if enabled
                else "routed-unbuffered-half-rtt-disabled-control"
            )
            scenario = self.scenario(name)
            fields = dict(
                version="TLSv1_3",
                suite="TLS13_AES_128_GCM_SHA256",
                group="X25519",
                handshake="Full",
                io="routed-unbuffered",
                place="Userspace",
                routing_active=False,
                secret_extraction=False,
                send_half_rtt_data=enabled,
                handshake_complete=True,
                sent=e2e.MESSAGE[::-1],
            )
            output = connection("server", **{**fields, **changed})
            return e2e.check_browntls(scenario, "server", e2e.Container("s", 0, output), None)

        for enabled in (False, True):
            self.assertEqual(check(enabled), [])
            for change in (
                {"place": "Kernel"},
                {"routing_active": True},
                {"secret_extraction": True},
                {"send_half_rtt_data": not enabled},
                {"handshake_complete": False},
                {"sent": "not the protected reply"},
            ):
                self.assertEqual(len(check(enabled, **change)), 1, change)

    def test_split_server_must_report_its_halves(self):
        sc = self.scenario("unbuffered-split-tls13-early-data")
        server = e2e.browntls_args(sc, "server")
        for option in ("--unbuffered", "--early-data", "--split"):
            self.assertIn(option, server)
        plain = self.scenario("unbuffered-tls13-early-data")
        self.assertNotIn("--split", e2e.browntls_args(plain, "server"))
        common = dict(
            version="TLSv1_3",
            suite="TLS13_AES_128_GCM_SHA256",
            group="X25519",
            io="tokio-unbuffered",
        )

        def run(**resumed):
            out = connection(
                "server", 0, handshake="Full", early_data=False, half_rtt=False, split=True,
                **common,
            ) + "\n" + connection(
                "server", 1, handshake="Resumed",
                **{**common, "early_data": True, "half_rtt": True, "split": True, **resumed},
            )
            return e2e.check_browntls(sc, "server", e2e.Container("s", 0, out), None)

        self.assertEqual(run(), [])
        self.assertEqual(len(run(split=False)), 1)
        self.assertEqual(len(run(split=None)), 1)
        self.assertEqual(len(run(half_rtt=False)), 1)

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

    def test_heartbeat_scenarios_run_against_gnutls_and_browntls(self):
        names = {"tls12-heartbeat", "tls13-heartbeat"}
        for name in names:
            sc = self.scenario(name)
            self.assertIn("--heartbeat", e2e.browntls_args(sc, "client"))
            self.assertIn("--heartbeat", e2e.browntls_args(sc, "server"))
            self.assertIn("--heartbeat", e2e.peer_server_command(sc, "gnutls"))
            self.assertIn("--heartbeat", e2e.peer_client_command(sc, "gnutls")[2])
            suites = {n for n, suite in e2e.SUITES.items() if sc.applies_to(suite)}
            self.assertEqual(suites, {"gnutls", "gnutls-heartbeat", "browntls"}, name)
            self.assertEqual(sc.roles_for(e2e.SUITES["gnutls-heartbeat"]), ("client", "server"))
            # gnutls-serv pings the client before it replies.
            self.assertEqual(e2e.expected_reply("gnutls", sc), e2e.GNUTLS_COMMAND_DONE)
            self.assertEqual(e2e.expected_reply("browntls", sc), e2e.HEARTBEAT_COMMAND[::-1])
            self.assertIn(e2e.HEARTBEAT_COMMAND, e2e.browntls_args(sc, "client"))
        plain = self.scenario("tls13-aes128gcm-x25519")
        self.assertNotIn("--heartbeat", e2e.browntls_args(plain, "client"))
        self.assertNotIn("--heartbeat", e2e.peer_server_command(plain, "gnutls"))
        # The Alpine GnuTLS is built without heartbeat support; the
        # gnutls-heartbeat image builds it with, and runs nothing else.
        self.assertIn("heartbeat", e2e.SUITES["browntls"].features)
        self.assertNotIn("heartbeat", e2e.SUITES["gnutls"].features)
        heartbeat = e2e.SUITES["gnutls-heartbeat"]
        self.assertIn("heartbeat", heartbeat.features)
        self.assertEqual(heartbeat.implementation, "gnutls")
        self.assertEqual(
            {sc.name for sc in e2e.scenarios_for(heartbeat)}, names
        )
        pairs = {(m["arch"], m["suite"]) for m in e2e.matrix("e2e")["include"]}
        for arch in ("amd64", "arm64"):
            self.assertIn((arch, "gnutls-heartbeat"), pairs)

    def test_the_heartbeat_gnutls_image_is_a_pinned_checked_source_build(self):
        dockerfile = (e2e.E2E_DIR / "peer" / "gnutls-heartbeat.Dockerfile").read_text()
        self.assertIn("FROM alpine:3.25@sha256:", dockerfile)
        self.assertRegex(
            dockerfile,
            r"https://www\.gnupg\.org/ftp/gcrypt/gnutls/v3\.8/gnutls-3\.8\.\d+\.tar\.xz",
        )
        self.assertRegex(dockerfile, r"echo '[0-9a-f]{64}  gnutls-3\.8\.\d+\.tar\.xz' \| sha256sum -c -")
        self.assertIn("--enable-heartbeat-support", dockerfile)
        self.assertIn("#define ENABLE_HEARTBEAT 1", dockerfile)
        for disabled in ("--disable-doc", "--disable-tests", "--disable-guile"):
            self.assertIn(disabled, dockerfile)
        # gen-pki.sh runs in the peer image.
        self.assertIn("gen-pki.sh", dockerfile)
        self.assertIn("openssl", dockerfile)

    def test_heartbeat_outcome_must_match_the_peer(self):
        sc = self.scenario("tls13-heartbeat")

        def check(peer_negotiates, **fields):
            out = e2e.Container("c", 0, connection("client", **fields))
            return e2e.check_heartbeat(sc, "client", out, peer_negotiates)

        answered = dict(heartbeat_peer_mode="peer_allowed_to_send", heartbeat_answered=True)
        silent = dict(heartbeat_peer_mode="none", heartbeat_answered=False)
        self.assertEqual(check(True, **answered), [])
        self.assertEqual(check(False, **silent), [])
        self.assertEqual(len(check(True, **silent)), 2)
        self.assertEqual(len(check(False, **answered)), 2)
        # A peer that negotiated but did not answer, or reported nothing.
        self.assertEqual(
            len(check(True, heartbeat_peer_mode="peer_allowed_to_send",
                      heartbeat_answered=False)),
            1,
        )
        self.assertEqual(len(check(True)), 2)
        # Not checked without the scenario flag.
        plain = self.scenario("tls13-aes128gcm-x25519")
        out = e2e.Container("c", 0, connection("client"))
        self.assertEqual(e2e.check_heartbeat(plain, "client", out, True), [])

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


class HalfRttRefreshTest(unittest.TestCase):
    def test_only_browntls_suite_gets_the_two_regressions(self):
        scenarios = [sc for sc in e2e.SCENARIOS if sc.half_rtt_refresh is not None]
        self.assertEqual(
            {sc.half_rtt_refresh for sc in scenarios},
            {"buffered", "flush-control"},
        )
        self.assertEqual(
            {sc.name for sc in e2e.scenarios_for(e2e.SUITES["browntls"])
             if sc.half_rtt_refresh is not None},
            {sc.name for sc in scenarios},
        )
        for suite in e2e.SUITES.values():
            if suite.name != "browntls":
                self.assertFalse(any(sc in e2e.scenarios_for(suite) for sc in scenarios))

    def test_runner_requires_reply_before_finished_and_refresh_after(self):
        sc = next(
            sc for sc in e2e.SCENARIOS if sc.half_rtt_refresh == "flush-control"
        )
        client = e2e.Container(
            "client",
            0,
            "\n".join(
                json.dumps({"event": event})
                for event in (
                    "half_rtt_reply_before_finished",
                    "client_finished_sent",
                    "post_handshake_reply_verified",
                )
            ),
        )
        server = e2e.Container(
            "server",
            0,
            "\n".join(
                json.dumps({"event": event})
                for event in (
                    "early_request_read",
                    "half_rtt_reply_queued",
                    "control_reply_flushed",
                    "refresh_complete_after_finished",
                    "post_handshake_reply_sent",
                )
            ),
        )

        class FakeRun:
            image = "browntls-e2e:amd64"

            def start_server(self, image, cmd, env):
                self.server_cmd = cmd
                return server

            def wait_for_log(self, container, needle, timeout):
                return True

            def run_client(self, image, cmd, env):
                self.client_cmd = cmd
                return client

            def finish_server(self, container, wait):
                return container

        run = FakeRun()
        result = e2e.run_half_rtt_refresh(run, sc, "client", None)
        self.assertTrue(result.passed, result.problems)
        self.assertEqual(run.server_cmd[0], "half-rtt-refresh-server")
        self.assertEqual(run.client_cmd[0], "half-rtt-refresh-client")

        client.stdout = "\n".join(
            json.dumps({"event": event})
            for event in ("client_finished_sent", "half_rtt_reply_before_finished")
        )
        result = e2e.run_half_rtt_refresh(run, sc, "client", None)
        self.assertFalse(result.passed)
        self.assertTrue(any("before Finished" in p for p in result.problems))


class EchTest(unittest.TestCase):
    def scenario(self, name):
        return next(s for s in e2e.SCENARIOS if s.name == name)

    def names(self, suite):
        return {s.name for s in e2e.scenarios_for(e2e.SUITES[suite])}

    def test_suites_and_roles(self):
        go = e2e.SUITES["go"]
        self.assertTrue(
            all(s.ech is not None or s.quic is not None for s in e2e.scenarios_for(go))
        )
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


def quic_events(role, index=0, **fields):
    """One side's `connection` event of a QUIC-TLS exchange."""
    event = {
        "event": "connection",
        "role": role,
        "index": index,
        "transport": "quic-tls",
        "quic_version": "v1",
        "version": "TLSv1_3",
        "suite": e2e.QUIC_SUITE,
        "handshake": "Full",
        "alpn": e2e.QUIC_ALPN,
        "exporter": "ab" * 32,
        "peer_transport_parameters": (
            e2e.QUIC_SERVER_PARAMS if role == "client" else e2e.QUIC_CLIENT_PARAMS
        ),
        "crypto_levels": e2e.QUIC_LEVELS[role],
        "group": "X25519",
        "packet_opened": True,
        "handshake_packet_opened": True,
        "zero_rtt": "none",
        "ech": "NotOffered",
    }
    if role == "server":
        event.update(server_name=e2e.SERVER_ALIAS, zero_rtt_opened=False)
        event["zero_rtt_check"] = "not-run"
    event.update(fields)
    return json.dumps(event)


class QuicTest(unittest.TestCase):
    def scenario(self, name):
        return next(s for s in e2e.SCENARIOS if s.name == name)

    def check(self, name, client, server, impls=("browntls", "browntls"), exits=(0, 0)):
        return e2e.check_quic(
            self.scenario(name),
            impls[0],
            e2e.Container("c", exits[0], "\n".join(client)),
            impls[1],
            e2e.Container("s", exits[1], "\n".join(server)),
        )

    def test_scenarios_run_against_go_and_browntls_only(self):
        quic = {s.name for s in e2e.SCENARIOS if s.quic is not None}
        go_only = {"quic-tls-ech-split-0rtt"}
        self.assertIn("quic-tls-ech-retry-configs", quic)
        for suite in e2e.SUITES.values():
            names = {s.name for s in e2e.scenarios_for(suite)}
            if "quic" in suite.features:
                expected = quic if "go-quic-client" in suite.features else quic - go_only
                self.assertEqual(names & quic, expected, suite.name)
            else:
                self.assertFalse(names & quic, suite.name)
        go = e2e.SUITES["go"]
        self.assertEqual(self.scenario("quic-tls-ech").roles_for(go), ("client", "server"))
        # Only browntls sends ECH GREASE.
        self.assertEqual(self.scenario("quic-tls-ech-grease").roles_for(go), ("client",))
        with self.assertRaises(ValueError):
            e2e.quic_client_command(self.scenario("quic-tls-ech-grease"), "go")
        # Go cannot pin TLS 1.3 suites, nor use ChaCha20-Poly1305 for the
        # packet check: every scenario pins an AES-GCM suite.
        for s in e2e.SCENARIOS:
            if s.quic is not None:
                self.assertIn("_AES_", s.suite)
                self.assertIn(s.suite, e2e.quic_server_command(s, "browntls"))
                self.assertIn(s.suite, e2e.quic_client_command(s, "browntls"))

    def test_commands(self):
        stale = self.scenario("quic-tls-ech-retry-configs")
        self.assertEqual((stale.quic.connections, stale.quic.accept), (1, 2))
        server = e2e.quic_server_command(stale, "browntls")
        self.assertEqual(server[0], "quic-server")
        self.assertEqual(server[server.index("--accept") + 1], "2")
        self.assertIn(e2e.ech_file("current", "ech-key"), server)
        self.assertTrue(any(a.startswith(e2e.ECH_PUBLIC_NAME + ",") for a in server))
        client = e2e.quic_client_command(stale, "browntls")
        self.assertIn(e2e.ech_file("stale", "ech-config-list"), client)
        self.assertIn("--ech-retry", client)
        go = e2e.quic_client_command(stale, "go")
        self.assertEqual(go[:2], ["go-peer", "quic-client"])
        self.assertIn("-retry", go)
        self.assertEqual(e2e.quic_server_command(stale, "go").count("-cert"), 2)

        zero = self.scenario("quic-tls-0rtt")
        self.assertEqual(zero.quic.connections, 2)
        self.assertIn("--early-data", e2e.quic_server_command(zero, "browntls"))
        self.assertIn("-early-data", e2e.quic_client_command(zero, "go"))
        hrr = self.scenario("quic-tls-hello-retry-request")
        self.assertIn("-p256-only", e2e.quic_server_command(hrr, "go"))
        self.assertIn("secp256r1", e2e.quic_server_command(hrr, "browntls"))
        mismatch = self.scenario("quic-tls-alpn-mismatch")
        self.assertIn(e2e.QUIC_OTHER_ALPN, e2e.quic_client_command(mismatch, "browntls"))
        self.assertIn(e2e.QUIC_ALPN, e2e.quic_server_command(mismatch, "go"))

    def test_v2_commands_and_roles(self):
        go = e2e.SUITES["go"]
        for name in ("quic-tls-v2", "quic-tls-v2-0rtt"):
            sc = self.scenario(name)
            self.assertEqual(sc.roles_for(go), ("client", "server"))
            for command in (e2e.quic_client_command, e2e.quic_server_command):
                self.assertIn("--quic-v2", command(sc, "browntls"))
                self.assertIn("-quic-v2", command(sc, "go"))
                self.assertNotIn("--quic-v2", command(self.scenario("quic-tls"), "browntls"))
                self.assertNotIn("-quic-v2", command(self.scenario("quic-tls"), "go"))

    def test_v2_checks_both_versions_and_transport_parameters(self):
        name = "quic-tls-v2"
        client = quic_events(
            "client",
            quic_version="v2",
            peer_transport_parameters=e2e.QUIC_V2_SERVER_PARAMS,
            ech_accepted=False,
        )
        server = quic_events(
            "server",
            quic_version="v2",
            peer_transport_parameters=e2e.QUIC_V2_CLIENT_PARAMS,
            ech_accepted=False,
        )
        for impls in (("browntls", "go"), ("go", "browntls")):
            self.assertEqual(self.check(name, [client], [server], impls), [])
            for field, invalid in (
                ("quic_version", "v1"),
                ("version", "TLSv1_2"),
                ("peer_transport_parameters", e2e.QUIC_CLIENT_PARAMS),
            ):
                with self.subTest(impls=impls, field=field):
                    bad = json.dumps(json.loads(server) | {field: invalid})
                    problems = self.check(name, [client], [bad], impls)
                    self.assertEqual(len(problems), 1)
                    self.assertIn(f"{impls[1]} server #0: {field}=", problems[0])

    @staticmethod
    def multipath_event(role, updates=1, v2=False, **fields):
        if v2:
            params = e2e.QUIC_V2_SERVER_PARAMS if role == "client" else e2e.QUIC_V2_CLIENT_PARAMS
        else:
            params = "0001030f0102" if role == "client" else "0f0101"
        return quic_events(
            role,
            quic_version="v2" if v2 else "v1",
            peer_transport_parameters=params + "3e0101",
            multipath_paths=2,
            multipath_updates=updates,
            **fields,
        )

    def test_multipath_requires_both_paths_and_update_in_both_roles(self):
        for name in ("quic-tls-multipath", "quic-tls-v2-multipath"):
            sc = self.scenario(name)
            for command in (e2e.quic_client_command, e2e.quic_server_command):
                self.assertIn("--quic-multipath", command(sc, "browntls"))
                self.assertIn("-quic-multipath", command(sc, "go"))
            for impls in (("browntls", "go"), ("go", "browntls"), ("browntls", "browntls")):
                pair = [
                    self.multipath_event(role, v2=sc.quic.v2, ech_accepted=False)
                    for role in ("client", "server")
                ]
                self.assertEqual(self.check(name, [pair[0]], [pair[1]], impls), [])
                for index in (0, 1):
                    for field, invalid in (
                        ("multipath_paths", 1),
                        ("multipath_updates", 0),
                        ("peer_transport_parameters", e2e.QUIC_CLIENT_PARAMS),
                    ):
                        bad = pair.copy()
                        bad[index] = json.dumps(json.loads(pair[index]) | {field: invalid})
                        problems = self.check(name, [bad[0]], [bad[1]], impls)
                        self.assertEqual(len(problems), 1)
                        self.assertIn(field, problems[0])

    def test_extended_key_update_commands(self):
        sc = self.scenario("quic-tls-extended-key-update")
        for command in (e2e.quic_client_command, e2e.quic_server_command):
            self.assertIn("--extended-key-update", command(sc, "browntls"))
            self.assertNotIn("--extended-key-update", command(sc, "go"))

    def test_extended_key_update_requires_both_peers_to_report_success(self):
        name = "quic-tls-extended-key-update"
        fields = {
            "crypto_levels": e2e.QUIC_LEVELS["client"],
            "extended_key_update": True,
            "extended_key_update_generations": 3,
            "extended_key_update_exporter_agreement": True,
        }

        def event(role, **overrides):
            event = json.loads(self.multipath_event(role, updates=3, **(fields | overrides)))
            del event["exporter"]
            return json.dumps(event)

        client = event("client")
        server = event("server")
        self.assertEqual(self.check(name, [client], [server]), [])
        for field, invalid in (
            ("extended_key_update", False),
            ("extended_key_update_generations", 2),
            ("extended_key_update_exporter_agreement", False),
        ):
            with self.subTest(field=field):
                bad_server = event("server", **{field: invalid})
                self.assertIn(field, self.check(name, [client], [bad_server])[0])
        logged = json.loads(server) | {"exporter": "never-print-this"}
        problems = self.check(name, [client], [json.dumps(logged)])
        self.assertEqual(problems, ["#0: Extended Key Update peers reported an exporter value"])

    def test_extended_key_update_fallback_with_go_in_both_roles(self):
        name = "quic-tls-extended-key-update"
        disabled = {"extended_key_update": False, "extended_key_update_generations": 0}
        rust_client = self.multipath_event("client", **disabled)
        go_server = self.multipath_event("server", ech_accepted=False)
        self.assertEqual(
            self.check(name, [rust_client], [go_server], ("browntls", "go")), []
        )
        go_client = self.multipath_event(
            "client", ech_accepted=False, crypto_levels=e2e.QUIC_LEVELS["server"]
        )
        rust_server = self.multipath_event("server", **disabled)
        self.assertEqual(
            self.check(name, [go_client], [rust_server], ("go", "browntls")), []
        )
        self.assertIn(
            "extended_key_update",
            self.check(name, [go_client], [self.multipath_event("server")], ("go", "browntls"))[0],
        )

    def test_images_of_each_side(self):
        class FakeRun:
            def __init__(self, suite):
                self.suite = e2e.SUITES[suite]
                self.image, self.peer = "browntls-image", "peer-image"
                self.started = []

            def start_server(self, image, cmd, env):
                self.started.append(("server", image, cmd[0]))
                return e2e.Container("s")

            def wait_for_log(self, c, needle, timeout):
                return True

            def run_client(self, image, cmd, env):
                self.started.append(("client", image, cmd[0]))
                return e2e.Container("c")

            def finish_server(self, c, wait):
                return c

        sc = self.scenario("quic-tls")
        for suite, role, want in (
            ("browntls", "client", [("browntls-image", "quic-server"), ("browntls-image", "quic-client")]),
            ("go", "client", [("peer-image", "go-peer"), ("browntls-image", "quic-client")]),
            ("go", "server", [("browntls-image", "quic-server"), ("peer-image", "go-peer")]),
        ):
            run = FakeRun(suite)
            e2e.run_quic_scenario(run, sc, role)
            self.assertEqual([s[1:] for s in run.started], want, (suite, role))

    def test_matching_sides_pass(self):
        self.assertEqual(self.check("quic-tls", [quic_events("client")], [quic_events("server")]), [])
        go_client = quic_events("client", ech_accepted=False)
        self.assertEqual(
            self.check("quic-tls", [go_client], [quic_events("server")], ("go", "browntls")), []
        )

    def test_key_agreement_evidence_must_match(self):
        server = quic_events("server", exporter="cd" * 32)
        problems = self.check("quic-tls", [quic_events("client")], [server])
        self.assertEqual(len(problems), 1)
        self.assertIn("exporters differ", problems[0])
        client = quic_events("client", packet_opened=False, peer_transport_parameters="00")
        problems = self.check("quic-tls", [client], [quic_events("server")])
        self.assertEqual(len(problems), 2)
        # Each side must open the other's Handshake packet and agree on the
        # group.
        server = quic_events("server", handshake_packet_opened=False, group="secp256r1")
        problems = self.check("quic-tls", [quic_events("client")], [server])
        self.assertEqual(
            problems,
            [
                "browntls server #0: handshake_packet_opened=False, expected True",
                "#0: group 'X25519' on the client, 'secp256r1' on the server",
            ],
        )
        # CRYPTO data at 1-RTT on the server would be a level the client
        # never sends at.
        server = quic_events("server", crypto_levels="Initial,Handshake,OneRtt")
        self.assertEqual(len(self.check("quic-tls", [quic_events("client")], [server])), 1)
        # A missing side fails.
        problems = self.check("quic-tls", [quic_events("client")], [], exits=(0, 1))
        self.assertEqual(len(problems), 2)

    def test_zero_rtt_must_be_accepted_and_opened(self):
        client = [
            quic_events("client"),
            quic_events("client", 1, handshake="Resumed", zero_rtt="accepted"),
        ]
        resumed = {"handshake": "Resumed", "zero_rtt": "accepted", "zero_rtt_opened": True}
        server = [
            quic_events("server"),
            quic_events("server", 1, zero_rtt_check="passed", **resumed),
        ]
        self.assertEqual(self.check("quic-tls-0rtt", client, server), [])
        server[1] = quic_events("server", 1, **resumed)
        self.assertEqual(
            self.check("quic-tls-0rtt", client, server),
            ["browntls server #1: zero_rtt_check='not-run', expected 'passed'"],
        )

    def test_zero_rtt_refusal_still_resumes(self):
        sc = self.scenario("quic-tls-0rtt-refused")
        self.assertTrue(sc.quic.zero_rtt and sc.quic.refuse_zero_rtt)
        self.assertIn("--refuse-early-data", e2e.quic_server_command(sc, "browntls"))
        self.assertIn("-refuse-early-data", e2e.quic_server_command(sc, "go"))
        client = [
            quic_events("client"),
            quic_events("client", 1, handshake="Resumed", zero_rtt="rejected"),
        ]
        refused = {"handshake": "Resumed", "zero_rtt": "rejected", "zero_rtt_check": "passed"}
        server = [quic_events("server"), quic_events("server", 1, **refused)]
        self.assertEqual(self.check("quic-tls-0rtt-refused", client, server), [])
        # A refusing server must not open the 0-RTT packet.
        server[1] = quic_events("server", 1, zero_rtt_opened=True, **refused)
        self.assertEqual(
            self.check("quic-tls-0rtt-refused", client, server),
            ["browntls server #1: zero_rtt_opened=True, expected False"],
        )
        # Nor may a refusal end resumption.
        client[1] = quic_events("client", 1, zero_rtt="rejected")
        server[1] = quic_events("server", 1, **{**refused, "handshake": "Full"})
        self.assertEqual(len(self.check("quic-tls-0rtt-refused", client, server)), 2)

    def test_ech_rejection_needs_the_servers_retry_configs(self):
        listening = '{"event":"listening","ech_config_list":"0102"}'
        server_closed = '{"event":"closed","role":"server","by":"peer","code":"0x0179"}'
        client_closed = '{"event":"closed","role":"client","by":"local","code":"0x0179"}'
        rejected = (
            '{"event":"ech-rejected","code":"0x0179","retry_configs":true,'
            '"retry_config_list":"0102"}'
        )
        # Both sides number the retry as the second attempt.
        client = [client_closed, rejected, quic_events("client", 1, ech="Accepted")]
        server = [listening, server_closed, quic_events("server", 1, ech="Accepted")]
        self.assertEqual(self.check("quic-tls-ech-retry-configs", client, server), [])
        client[1] = rejected.replace('"0102"', '"0103"')
        problems = self.check("quic-tls-ech-retry-configs", client, server)
        self.assertEqual(problems, ["browntls client: retry configurations differ from the server's"])
        # A client closing with another code than ech_required fails for
        # its rejection event and for its close.
        client = [c.replace("0x0179", "0x0150") for c in (client_closed, rejected)]
        client.append(quic_events("client", 1, ech="Accepted"))
        problems = self.check("quic-tls-ech-retry-configs", client, server)
        self.assertEqual(len(problems), 2)
        # A client numbering its retry as the first attempt disagrees with
        # the server.
        client = [client_closed, rejected, quic_events("client", ech="Accepted")]
        problems = self.check("quic-tls-ech-retry-configs", client, server)
        self.assertEqual(problems, ["#0: index 0 on the client, 1 on the server"])

    def test_grease_outcomes(self):
        client = quic_events("client", ech="Grease")
        server = quic_events("server", ech="Rejected")
        self.assertEqual(self.check("quic-tls-ech-grease", [client], [server]), [])
        go = quic_events("server", ech_accepted=False)
        self.assertEqual(
            self.check("quic-tls-ech-grease", [client], [go], ("browntls", "go")), []
        )

    def test_split_mode_commands_and_images(self):
        sc = self.scenario("quic-tls-ech-split-retry-configs")
        backend, front = e2e.quic_split_commands(sc)
        self.assertEqual(backend[0], "quic-server")
        self.assertIn("--ech-backend", backend)
        self.assertNotIn("--ech-key", backend)
        # The back-end server sees only the forwarded retry.
        self.assertEqual(backend[backend.index("--accept") + 1], "1")
        self.assertEqual(front[0], "quic-client-facing")
        self.assertEqual(front[front.index("--accept") + 1], "2")
        self.assertIn(e2e.pki(sc.key, "public.pem"), front)
        self.assertIn(f"{e2e.SERVER_ALIAS}={e2e.BACKEND_ALIAS}:{e2e.PORT}", front)
        hrr = self.scenario("quic-tls-ech-split-hello-retry-request")
        self.assertIn("secp256r1", e2e.quic_split_commands(hrr)[0])
        early = self.scenario("quic-tls-ech-split-0rtt")
        self.assertEqual(early.quic.connections, 2)
        self.assertIn("--early-data", e2e.quic_split_commands(early)[0])
        self.assertTrue(early.applies_to(e2e.SUITES["go"]))
        self.assertFalse(early.applies_to(e2e.SUITES["browntls"]))
        # The peer can only be the client: both servers are browntls.
        for name in ("quic-tls-ech-split", "quic-tls-ech-split-0rtt", sc.name, hrr.name):
            self.assertEqual(self.scenario(name).roles_for(e2e.SUITES["go"]), ("server",))

        class FakeRun:
            suite = e2e.SUITES["go"]
            image, peer = "browntls-image", "peer-image"

            def __init__(self):
                self.started = []

            def start_server(self, image, cmd, env, alias=e2e.SERVER_ALIAS):
                self.started.append((image, cmd[0], alias))
                return e2e.Container("s")

            def wait_for_log(self, c, needle, timeout):
                return True

            def run_client(self, image, cmd, env):
                self.started.append((image, cmd[0], None))
                return e2e.Container("c")

            def finish_server(self, c, wait):
                return c

        run = FakeRun()
        _, containers = e2e.run_quic_scenario(run, sc, "server")
        self.assertEqual(
            run.started,
            [
                ("browntls-image", "quic-server", e2e.BACKEND_ALIAS),
                ("browntls-image", "quic-client-facing", e2e.SERVER_ALIAS),
                ("peer-image", "go-peer", None),
            ],
        )
        self.assertEqual(set(containers), {"client", "server", "client-facing"})

    def test_split_mode_rejection_and_forwarding(self):
        sc = self.scenario("quic-tls-ech-split-retry-configs")
        listening = '{"event":"listening","ech_config_list":"0102"}'
        client_closed = '{"event":"closed","role":"client","by":"local","code":"0x0179"}'
        rejected = '{"event":"ech-rejected","code":"0x0179","retry_config_list":"0102"}'
        front = [
            listening,
            (
                '{"event":"client-facing","index":0,"decision":"Local","ech":"Rejected",'
                '"server_name":"ech-public.test"}'
            ),
            '{"event":"closed","role":"server","index":0,"by":"peer","code":"0x0179"}',
            (
                '{"event":"client-facing","index":1,"decision":"Forward","ech":"Accepted",'
                f'"server_name":"{e2e.SERVER_ALIAS}"}}'
            ),
            '{"event":"relayed","index":1,"to_backend":3,"to_client":5}',
        ]
        client = [client_closed, rejected, quic_events("client", 1, ech="Accepted")]
        # The back-end server numbers the forwarded retry as its first.
        backend = [quic_events("server", ech="Accepted")]

        def check(client, backend, front, impl="browntls"):
            c = e2e.Container("c", 0, "\n".join(client))
            b = e2e.Container("b", 0, "\n".join(backend))
            f = e2e.Container("f", 0, "\n".join(front))
            return e2e.check_quic(sc, impl, c, "browntls", b, f) + e2e.check_quic_front(sc, f)

        go_client = [client_closed, rejected, quic_events("client", 1, ech_accepted=True)]
        self.assertEqual(check(go_client, backend, front, "go"), [])
        self.assertEqual(check(client, backend, front), [])
        # Concurrent front workers may finish in a different order.
        self.assertEqual(check(client, backend, [front[0], front[3], front[4], front[1], front[2]]), [])
        # Retry configurations other than the client-facing server's.
        problems = check([client_closed, rejected.replace("0102", "0103"), client[2]], backend, front)
        self.assertEqual(problems, ["browntls client: retry configurations differ from the server's"])
        # A client-facing server that forwarded the stale offer too.
        forwarded = [front[0], front[1].replace("Local", "Forward"), *front[2:]]
        problems = check(client, backend, forwarded)
        self.assertEqual(len(problems), 2)
        self.assertIn("client-facing decisions", problems[0])
        self.assertEqual(problems[1], "client-facing forwarded 'ech-public.test'")
        # A connection completed by the client-facing server instead of the
        # back-end server.
        problems = check(client, [], [*front, quic_events("server", 1, ech="Accepted")])
        self.assertIn("browntls server: 0 connections, expected 1", problems)
        self.assertIn("client-facing completed a connection itself", problems)
        # A relay that saw nothing come back.
        problems = check(client, backend, [*front[:4], front[4].replace('"to_client":5', '"to_client":0')])
        self.assertEqual(problems, ["relayed 3 up, 0 down"])

    def test_alpn_mismatch_closes_with_no_application_protocol(self):
        server = ['{"event":"closed","role":"server","by":"local","code":"0x0178"}']
        client = ['{"event":"closed","role":"client","by":"peer","code":"0x0178"}']
        self.assertEqual(self.check("quic-tls-alpn-mismatch", client, server, exits=(1, 1)), [])
        problems = self.check("quic-tls-alpn-mismatch", client, server, exits=(1, 0))
        self.assertEqual(problems, ["browntls server exit status 0, expected a failure"])
        # A server killed on timeout has no exit status and fails too.
        problems = self.check("quic-tls-alpn-mismatch", client, server, exits=(1, None))
        self.assertEqual(problems, ["browntls server exit status None, expected a failure"])
        problems = self.check("quic-tls-alpn-mismatch", [], server, exits=(1, 1))
        self.assertEqual(len(problems), 1)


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
