"""Docker-free checks of the extension interoperability runner's gates."""

import contextlib
import io
import json
import unittest
from pathlib import Path
from unittest import mock

import ext_interop
from e2e import ARCHES, Container, Run


def record(sc, **changes):
    """The browntls connection event a passing `sc` reports."""
    sent, received = ((ext_interop.REQUEST, ext_interop.REPLY) if sc.role == "client"
                      else (ext_interop.REPLY, ext_interop.REQUEST))
    fields = {"event": "connection", "role": sc.role, "version": sc.version,
              "sent": sent, "received": received, **dict(sc.record), **changes}
    return json.dumps({k: v for k, v in fields.items() if v is not None}) + "\n"


class ExtInteropTest(unittest.TestCase):
    def run_scenario(self, sc, brown_out=None, peer_out=None, peer_err="", peer_exit=0,
                     brown_exit=0, ready=True):
        runner = Run(ARCHES["amd64"], ext_interop.PEERS[sc.peer], "brown:test")
        runner.start_server = mock.Mock()
        runner.wait_for_log = mock.Mock(return_value=ready)
        runner.run_client = mock.Mock()
        runner.finish_server = mock.Mock()
        if brown_out is None:
            brown_out = record(sc) * sc.connections
        brown = Container("brown", brown_exit, brown_out, "")
        peer = Container("peer", peer_exit, sc.marker + "\n" if peer_out is None else peer_out,
                         peer_err)
        server = sc.role == "server"
        runner.run_client.return_value = peer if server else brown
        runner.finish_server.return_value = brown if server else peer
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            passed = ext_interop.run_scenario(runner, sc)
        return passed, runner

    def test_every_scenario_needs_both_sides_evidence(self):
        for sc in ext_interop.SCENARIOS:
            if sc.peer_error is not None:
                continue
            with self.subTest(sc=sc.name):
                passed, runner = self.run_scenario(sc)
                self.assertTrue(passed)
                server = runner.start_server.call_args.args[1]
                client = runner.run_client.call_args.args[1]
                brown, peer = (server, client) if sc.role == "server" else (client, server)
                self.assertEqual(brown[0], sc.role)
                self.assertEqual(tuple(peer), sc.command)
                self.assertEqual(runner.start_server.call_args.kwargs["alias"],
                                 ext_interop.SERVER_NAME)
                # Each reported field counts, and so do the data and version
                # (of the last connection).
                earlier = record(sc) * (sc.connections - 1)
                for key, _ in (*sc.record, ("version", None), ("sent", None)):
                    self.assertFalse(self.run_scenario(
                        sc, brown_out=earlier + record(sc, **{key: "wrong"}))[0], key)
                self.assertFalse(self.run_scenario(sc, peer_out="")[0])
                self.assertFalse(self.run_scenario(sc, peer_exit=1)[0])
                self.assertFalse(self.run_scenario(sc, brown_exit=1)[0])
                self.assertFalse(self.run_scenario(
                    sc, brown_out=record(sc) * (sc.connections + 1))[0])
                if sc.connections > 1:
                    self.assertFalse(self.run_scenario(sc, brown_out=record(sc))[0])
                self.assertFalse(self.run_scenario(sc, ready=False)[0])

    def test_refusals_need_the_peer_error_and_no_browntls_connection(self):
        refusals = [sc for sc in ext_interop.SCENARIOS if sc.peer_error is not None]
        self.assertTrue(refusals)
        for sc in refusals:
            with self.subTest(sc=sc.name):
                error = json.dumps({"event": "error", "message": sc.browntls_error or "x"})
                failed = {"brown_out": error + "\n", "peer_out": "", "peer_exit": 1,
                          "peer_err": f"TLS handshake: {sc.peer_error} x"}
                self.assertTrue(self.run_scenario(sc, brown_exit=1, **failed)[0])
                self.assertFalse(self.run_scenario(
                    sc, **{**failed, "peer_err": "another error"})[0])
                self.assertFalse(self.run_scenario(sc, **{**failed, "peer_exit": 0})[0])
                self.assertFalse(self.run_scenario(
                    sc, **{**failed, "brown_out": record(sc)})[0])
                if sc.browntls_error is not None:
                    self.assertFalse(self.run_scenario(sc, **{**failed, "brown_out": ""})[0])

    def test_trusted_ca_keys_cover_every_type_in_both_roles(self):
        names = {sc.name for sc in ext_interop.SCENARIOS}
        for kind in ext_interop.TCA_TYPES:
            self.assertIn(f"trusted-ca-keys-{kind}-acknowledged", names)
            if kind != "pre_agreed":
                self.assertIn(f"trusted-ca-keys-{kind}-chosen", names)
        unknown = next(sc for sc in ext_interop.SCENARIOS
                       if sc.name == "trusted-ca-keys-unknown-root")
        self.assertIn(("trusted_ca_keys_acknowledged", False), unknown.record)
        for sc in ext_interop.SCENARIOS:
            if sc.name.endswith("-chosen"):
                # The client trusts the RSA root alone; browntls's default
                # chain is the ECDSA one.
                self.assertEqual(sc.command[-1], ext_interop.RSA)
                self.assertEqual(ext_interop.browntls_command(sc)[3:5],
                                 ["--cert", f"{ext_interop.ECDSA}/server.pem"])

    def test_rfc8442_suite_runs_in_both_roles_without_certificates(self):
        cases = [sc for sc in ext_interop.SCENARIOS if sc.name.startswith("tls12-psk-rfc8442")]
        wolfssl = [sc for sc in cases if sc.peer == "wolfssl-tls12"]
        self.assertEqual(sorted(sc.role for sc in wolfssl), ["client", "server"])
        for sc in wolfssl:
            self.assertIn(("suite", ext_interop.RFC8442_SUITE), sc.record)
        # Botan: every RFC 8442 suite in both roles.
        botan = {(sc.role, dict(sc.record)["suite"]) for sc in cases if sc.peer == "botan"}
        self.assertEqual(botan, {(role, suite) for _, suite, _ in ext_interop.RFC8442_BOTAN
                                 for role in ("client", "server")})
        self.assertEqual(len(ext_interop.RFC8442_BOTAN), 4)
        for sc in cases:
            self.assertIn(("peer_certificates", 0), sc.record)
            self.assertNotIn("--cert", ext_interop.browntls_command(sc))
            self.assertEqual(sc.version, "TLSv1_2")

    def test_psk_importer_runs_both_ways_with_both_target_kdfs(self):
        cases = [sc for sc in ext_interop.SCENARIOS if sc.name.startswith("tls13-psk-importer")]
        accepted = [sc for sc in cases if sc.peer_error is None]
        self.assertEqual(
            sorted((sc.role, dict(sc.record)["suite"]) for sc in accepted),
            sorted((role, suite) for role in ("client", "server")
                   for suite in ("TLS13_AES_128_GCM_SHA256", "TLS13_AES_256_GCM_SHA384")))
        for sc in accepted:
            # The key is never used directly, and no RFC 9973 certificate.
            self.assertIn("--external-psk-import-context", sc.browntls)
            self.assertIn("--external-psk-plain", sc.browntls)
            self.assertIn(("external_psk_identity", ext_interop.IMPORT_IDENTITY), sc.record)
            self.assertIn(("peer_certificates", 0), sc.record)
            self.assertEqual(sc.version, "TLSv1_3")
            kdf = "HKDF_SHA384" if "SHA384" in dict(sc.record)["suite"] else "HKDF_SHA256"
            self.assertTrue(sc.marker.endswith(f"target_kdf {kdf}"))
        refused = [sc for sc in cases if sc.peer_error is not None]
        self.assertEqual(len(refused), 1)
        context = refused[0].browntls[refused[0].browntls.index("--external-psk-import-context") + 1]
        self.assertNotEqual(context, ext_interop.IMPORT_CONTEXT)

    def test_tls_pwd_covers_every_suite_and_curve_in_both_roles(self):
        cases = [sc for sc in ext_interop.SCENARIOS if sc.peer == "tlsattacker-pwd"]
        clear = [sc for sc in cases if sc.name.endswith(("-client", "-server"))
                 and "protected" not in sc.name]
        self.assertEqual(
            sorted((sc.role, dict(sc.record)["suite"]) for sc in clear),
            sorted((role, suite) for _, suite, _ in ext_interop.PWD_CASES
                   for role in ("client", "server")))
        curves = {group for _, _, group in ext_interop.PWD_CASES}
        self.assertEqual(curves, {"secp256r1", "secp384r1", "secp521r1"})
        for sc in cases:
            self.assertIsNone(sc.pki)
            self.assertEqual(sc.version, "TLSv1_2")
        for sc in clear:
            self.assertTrue(sc.marker.endswith("in pwd_clear"))
            # Only the server is given the salt; the client learns it.
            self.assertEqual("--pwd-salt" in sc.browntls, sc.role == "server")
        names = {sc.name: sc for sc in cases}
        protected = names["tls-pwd-protected-username-server"]
        self.assertIn("--pwd-protect-key", protected.browntls)
        self.assertIn(("pwd_username", ext_interop.PWD_USER), protected.record)
        self.assertTrue(protected.marker.endswith("in pwd_protect"))
        refused = names["tls-pwd-wrong-password-refused"]
        self.assertIsNotNone(refused.peer_error)
        self.assertNotIn(ext_interop.PWD_PASSWORD, refused.command)

    def test_pwd_protection_key_pair_matches(self):
        # P-256: the point is the secret times the generator.
        p = 2**256 - 2**224 + 2**192 + 2**96 - 1
        g = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

        def add(a, b):
            if a is None:
                return b
            if a[0] == b[0] and a[1] == b[1]:
                slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, p) % p
            else:
                slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
            x = (slope * slope - a[0] - b[0]) % p
            return x, (slope * (a[0] - x) - a[1]) % p

        point, k, base = None, int.from_bytes(ext_interop.PWD_PROTECT_SECRET, "big"), g
        while k:
            if k & 1:
                point = add(point, base)
            base, k = add(base, base), k >> 1
        encoded = bytes.fromhex(ext_interop.PWD_PROTECT_POINT)
        self.assertEqual(encoded, b"\x04" + point[0].to_bytes(32, "big")
                         + point[1].to_bytes(32, "big"))
        self.assertEqual(ext_interop.pwd_point(), (str(point[0]), str(point[1])))

    def test_pwd_keys_writes_single_octal_escapes(self):
        run = mock.Mock(volume="vol", peer="peer")
        run.label.return_value = ()
        with mock.patch.object(ext_interop, "docker") as docker:
            ext_interop.pwd_keys(run)
        script = docker.call_args.args[-1]
        self.assertIn("printf '\\140\\141", script)
        self.assertNotIn("\\\\", script)

    def test_supplemental_data_runs_both_ways(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS
                 if sc.peer == "gnutls-supplemental"}
        received = cases["user-mapping-hint-received"]
        self.assertIn(("user_mapping_hint", ext_interop.GNUTLS_HINT), received.record)
        self.assertIn("--client-ca", received.browntls)
        for name in ("user-mapping-hint-sent", "user-mapping-hint-sent-upn-only"):
            sent = cases[name]
            self.assertIn(("user_mapping_hint_sent", True), sent.record)
            hint = sent.browntls[sent.browntls.index("--user-mapping-hint") + 1]
            self.assertIn(f"upn_domain_hint {hint} received", sent.marker)
        # Each authz case reports what browntls received and the peer's
        # line names what it received.
        for role in ("server", "client"):
            sc = cases[f"authz-data-exchanged-browntls-{role}"]
            self.assertEqual(sc.role, role)
            data = dict(sc.record)["peer_authorization_data"]
            self.assertTrue(data)
            self.assertIn(", received ", sc.marker)
        # A known answer: SHA-256 of the URL text, as gnutls-supplemental.c
        # sends and checks it.
        self.assertEqual(ext_interop.url_entry("x509_attr_cert_url", "https://a.test/"),
                         "x509_attr_cert_url:https://a.test/:SHA256:"
                         "72745e75dfc5db5e0ba5b2c2e00a1aab8e6bae2dd8142303c2ae005769b41664")

    def test_openpgp_runs_both_roles_and_fingerprints(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS if sc.peer == "gnutls-openpgp"}
        self.assertEqual(sorted(sc.role for sc in cases.values()).count("server"), 3)
        for sc in cases.values():
            self.assertIn(("certificate_type", "OpenPGP"), sc.record)
            self.assertIn("--openpgp-peer", sc.browntls)
            # A browntls client presents no X.509 certificate.
            self.assertEqual(sc.pki is None, sc.role == "client")
            fingerprint = ("--openpgp-send-fingerprint" in sc.browntls
                           or "fingerprint" in sc.command)
            self.assertEqual("-fingerprint-" in sc.name, fingerprint)
        gnutls_sends = cases["openpgp-mutual-browntls-server-fingerprint-from-gnutls"]
        self.assertTrue(gnutls_sends.marker.endswith("own key sent as its fingerprint"))

    def test_openpgp_preflight_only_retries_the_known_short_rsa_case(self):
        def packet(tag, body):
            length = len(body)
            if length < 192:
                prefix = bytes([length])
            else:
                offset = length - 192
                prefix = bytes([192 + (offset >> 8), offset & 255])
            return bytes([0xc0 | tag]) + prefix + body

        primary = packet(6, b"\x04\x00\x00\x00\x00\x01\x08\x00" + b"\x80" + b"\x00" * 255)
        def signature(kind, bits):
            size = (bits + 7) // 8
            body = bytes([4, kind, 1, 8]) + b"\x00" * 6
            return packet(2, body + bits.to_bytes(2, "big") + b"\x40" + b"\x00" * (size - 1))

        cert = primary + signature(0x1f, 2039) + packet(13, b"tls-server.test") \
            + signature(0x13, 2047)
        modulus, widths = ext_interop.openpgp_rsa_mpi_widths(cert)
        self.assertEqual((modulus, widths), (256, (255, 256)))
        self.assertTrue(ext_interop.retry_gnutls_fixture(10, modulus, widths))
        self.assertFalse(ext_interop.retry_gnutls_fixture(1, modulus, widths))
        self.assertFalse(ext_interop.retry_gnutls_fixture(11, modulus, widths))
        self.assertTrue(ext_interop.retry_gnutls_fixture(11, modulus, (256, 255)))
        self.assertFalse(ext_interop.retry_gnutls_fixture(10, modulus, (256, 255)))
        self.assertFalse(ext_interop.retry_gnutls_fixture(10, modulus, (256, 256)))
        for invalid in (cert[:-1], primary + packet(2, b"\x04\x10") + packet(13, b"uid")
                        + signature(0x13, 2047)):
            with self.assertRaisesRegex(ext_interop.DockerError, "OpenPGP fixture"):
                ext_interop.openpgp_rsa_mpi_widths(invalid)

    def test_delegated_credential_server_and_its_control(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS if sc.peer == "tlslite-dc"}
        sc = cases["delegated-credential-server"]
        self.assertEqual(sc.version, "TLSv1_3")
        self.assertIn("--delegated-credentials", sc.browntls)
        # The credential is issued for the DelegationUsage PKI's leaf, the
        # one the client pins.
        self.assertEqual(sc.pki, f"{ext_interop.DC_PKI}/ecdsa-p256")
        self.assertEqual(sc.command[-1], f"{sc.pki}/server.pem")
        control = cases["delegated-credential-server-missing-refused"]
        self.assertNotIn("--delegated-credentials", control.browntls)
        self.assertIsNotNone(control.peer_error)
        self.assertIs(ext_interop.PEER_SETUP["tlslite-dc"], ext_interop.dc_pki)

    def test_fizz_exported_authenticators_run_every_way(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS
                 if sc.name.startswith("exported-authenticator-")}
        self.assertTrue(cases)
        modes = set()
        for sc in cases.values():
            self.assertEqual(sc.peer, "fizz")
            self.assertEqual(sc.version, "TLSv1_3")
            browntls_mode = sc.browntls[sc.browntls.index("--ea") + 1]
            fizz_mode = sc.command[sc.command.index("--ea") + 1]
            modes.add((sc.role, browntls_mode, fizz_mode))
            # The handshake uses the ECDSA chains, the authenticators the
            # RSA ones, and each side trusts both roots.
            self.assertEqual(sc.pki, ext_interop.ECDSA)
            trust = "--ca" if sc.role == "client" else "--client-ca"
            self.assertEqual(sc.browntls[sc.browntls.index(trust) + 1], ext_interop.EA_ROOTS)
            self.assertEqual(sc.command[sc.command.index("--ca") + 1], ext_interop.EA_ROOTS)
            self.assertIn(f"{ext_interop.ECDSA}/{ext_interop.other(sc.role)}.pem", sc.command)
            for side, mode in ((sc.browntls, browntls_mode), (sc.command, fizz_mode)):
                signs = mode in ("answer", "spontaneous", "corrupt", "wrong-scheme")
                self.assertEqual("--ea-cert" in side, signs, sc.name)
                if signs:
                    self.assertIn(f"{ext_interop.RSA}/", side[side.index("--ea-cert") + 1])
            result = dict(sc.record)["exported_authenticator"]
            if result == "validated":
                self.assertIn(("exported_authenticator_handshake_cert", False), sc.record)
            if result == "rejected":
                self.assertIn(fizz_mode, ("corrupt", "wrong-scheme"))
                self.assertIn("exported_authenticator_error", dict(sc.record))
            # fizz-peer checks the context and the scheme of each browntls
            # authenticator it validates, beyond Fizz's validation.
            # An empty request context (RFC 9261 §4) is named by the side
            # that answers it, and checked by the side that requested it.
            fizz_empty = "--ea-empty-context" in sc.command
            browntls_empty = "--ea-empty-context" in sc.browntls
            self.assertFalse(fizz_empty and fizz_mode != "request", sc.name)
            self.assertFalse(browntls_empty and browntls_mode != "request", sc.name)
            if fizz_mode == "request":
                expected = (ext_interop.FIZZ_EA_REQUESTED_EMPTY if fizz_empty
                            else ext_interop.FIZZ_EA_REQUESTED)
                self.assertTrue(sc.marker.endswith(f", {expected}"), sc.name)
            elif fizz_mode == "receive":
                self.assertTrue(sc.marker.endswith(f", {ext_interop.FIZZ_EA_SPONTANEOUS}"),
                                sc.name)
            elif browntls_empty:
                self.assertEqual(fizz_mode, "answer", sc.name)
                self.assertTrue(sc.marker.endswith(", empty context"), sc.name)
                self.assertEqual(result, "validated", sc.name)
            else:
                self.assertNotIn("context", sc.marker, sc.name)
        for role in ("client", "server"):
            peer = ext_interop.other(role)
            # Requests and answers both ways, and empty authenticators.
            self.assertIn((role, "request", "answer"), modes)
            self.assertIn((role, "answer", "request"), modes)
            self.assertIn((role, "decline", "request-empty"), modes)
            for kind in ("requests", "answers"):
                self.assertIn(
                    f"exported-authenticator-browntls-{role}-{kind}-empty-context", cases)
            self.assertIn((role, "request", "decline"), modes)
            self.assertIn((role, "request", "corrupt"), modes, peer)
        self.assertIn(("server", "spontaneous", "receive"), modes)
        self.assertIn(("client", "receive", "spontaneous"), modes)
        self.assertIn(("client", "request", "wrong-scheme"), modes)
        # The unrequested scheme: the request allows ECDSA alone.
        for name in ("exported-authenticator-unrequested-scheme-declined",
                     "exported-authenticator-unrequested-scheme-rejected"):
            sc = cases[name]
            self.assertEqual(sc.browntls[sc.browntls.index("--ea-scheme") + 1],
                             "ECDSA_NISTP256_SHA256")
        self.assertIn(("exported_authenticator", "empty"),
                      cases["exported-authenticator-unrequested-scheme-declined"].record)

    def test_fizz_client_delegated_credentials_and_controls(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS
                 if sc.name.startswith("client-delegated-credential-")}
        self.assertEqual(len(cases), 5)
        for sc in cases.values():
            self.assertEqual(sc.peer, "fizz")
            self.assertEqual(sc.pki, ext_interop.DC_ECDSA)
            self.assertIn(f"{ext_interop.DC_ECDSA}/ca.pem", sc.browntls)
        client = cases["client-delegated-credential-browntls-client"]
        self.assertIn("--delegated-credentials", client.browntls)
        self.assertIn("--request-dc", client.command)
        self.assertTrue(client.marker.endswith("with delegated credential ecdsa_secp256r1_sha256"))
        for suffix in ("not-requested", "other-scheme"):
            sc = cases[f"client-delegated-credential-browntls-client-{suffix}"]
            self.assertIn("--delegated-credentials", sc.browntls)
            self.assertNotIn(ext_interop.FIZZ_DC_ECDSA, sc.command)
            self.assertTrue(sc.marker.endswith("without delegated credential"))
        server = cases["client-delegated-credential-browntls-server"]
        self.assertIn("--delegated-credentials", server.browntls)
        self.assertIn("--dc", server.command)
        self.assertIn(("delegated_credential", True), server.record)
        control = cases["client-delegated-credential-browntls-server-not-requested"]
        self.assertNotIn("--delegated-credentials", control.browntls)
        self.assertIn("--dc", control.command)
        self.assertIn(("delegated_credential", False), control.record)

    def test_fizz_setup_makes_the_dc_pki_and_the_root_list(self):
        run = mock.Mock(volume="vol", peer="peer")
        run.label.return_value = ()
        with mock.patch.object(ext_interop, "docker") as docker, \
                mock.patch.object(ext_interop, "dc_pki") as dc_pki:
            ext_interop.fizz_setup(run)
        dc_pki.assert_called_once_with(run)
        script = docker.call_args.args[-1]
        self.assertIn(f"{ext_interop.ECDSA}/ca.pem {ext_interop.RSA}/ca.pem", script)
        self.assertIn(f"> {ext_interop.EA_ROOTS}", script)
        self.assertIs(ext_interop.PEER_SETUP["fizz"], ext_interop.fizz_setup)
    def test_go_ext_covers_each_rfc_in_both_roles_with_refusals(self):
        cases = [sc for sc in ext_interop.SCENARIOS if sc.peer == "go-ext"]
        for prefix, versions in (("external-binding-", {"1.2", "1.3"}),
                                 ("cached-info-", {"1.2"}),
                                 ("certificate-url-", {"1.2"}),
                                 ("transparency-info-", {"1.2", "1.3"})):
            with self.subTest(rfc=prefix):
                rfc = [sc for sc in cases if sc.name.startswith(prefix)]
                passing = [sc for sc in rfc if sc.peer_error is None]
                self.assertEqual({sc.role for sc in passing}, {"client", "server"})
                self.assertTrue(any(sc.peer_error is not None for sc in rfc))
                # Each refusal names browntls's own failure too.
                for sc in rfc:
                    self.assertEqual(sc.peer_error is None, sc.browntls_error is None)
                for sc in rfc:
                    tls = sc.command[sc.command.index("-tls") + 1]
                    self.assertIn(tls, versions)
                    self.assertEqual(sc.browntls[:2], ("--tls", tls))
                    if sc.peer_error is None:
                        self.assertEqual(sc.version, f"TLSv1_{tls[-1]}")
                        self.assertTrue(sc.marker.startswith(f"verified TLSv{tls}, "))
                    self.assertEqual(sc.command[:4], ("go-ext", ext_interop.other(sc.role),
                                                      ext_interop.SERVER_NAME,
                                                      str(ext_interop.PORT)))
                for both in versions:
                    for role in ("client", "server"):
                        if prefix in ("external-binding-", "transparency-info-"):
                            self.assertIn(f"{prefix}tls{both.replace('.', '')}-{role}",
                                          [sc.name for sc in passing])

    def test_go_ext_connections_reach_both_sides(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS if sc.peer == "go-ext"}
        for name, flag in (("cached-info-cert-client", "--connections"),
                           ("cached-info-cert-req-server", "--accept")):
            sc = cases[name]
            self.assertEqual(sc.connections, 2)
            cmd = ext_interop.browntls_command(sc)
            self.assertEqual(cmd[cmd.index(flag) + 1], "2")
            self.assertEqual(sc.command[sc.command.index("-connections") + 1], "2")
            self.assertIn("connection 2 of 2", sc.marker)
        single = ext_interop.browntls_command(cases["cached-info-stale-client"])
        self.assertNotIn("--connections", single)
        self.assertNotIn("--accept", single)

    def test_go_ext_tampered_scts_refused_only_by_their_signatures(self):
        # The refusal and its control share the browntls options, which do
        # not require inclusion (the tampered list holds SCTs alone), and
        # the refusal must count no SCT.
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS if sc.peer == "go-ext"}
        refused = cases["transparency-info-tampered-client-refused"]
        control = cases["transparency-info-scts-only-client"]
        self.assertEqual(refused.browntls, control.browntls)
        self.assertNotIn("--ct-require-inclusion", refused.browntls)
        self.assertEqual(refused.browntls[refused.browntls.index("--ct-min-scts") + 1], "2")
        self.assertIn("counted_scts: 0", refused.browntls_error)
        self.assertIn(("transparency", "scts=2,logs=2,inclusion=0"), control.record)
        lists = [sc.command[sc.command.index("-list") + 1] for sc in (refused, control)]
        self.assertEqual(lists, [f"{ext_interop.CT}/tampered-list.bin",
                                 f"{ext_interop.CT}/scts-list.bin"])
        self.assertEqual(refused.command[:-1], control.command[:-1])

    def test_go_ext_stale_cached_info_offer_is_reported(self):
        # The Go server must have seen the browntls client's fingerprint,
        # not only that nothing was replaced.
        sc = next(sc for sc in ext_interop.SCENARIOS if sc.name == "cached-info-stale-client")
        self.assertIn("offered cert (stale)", sc.marker)
        self.assertIn("--cached-info-seed", sc.browntls)

    def test_go_ext_bindings_cross(self):
        # browntls expects what the Go peer sends and the reverse.
        own = ext_interop.browntls_binding()
        go = ext_interop.go_binding()
        self.assertEqual(own[own.index("--external-id-hash") + 1],
                         go[go.index("-peer-id-hash") + 1])
        self.assertEqual(own[own.index("--peer-external-id-hash") + 1],
                         go[go.index("-id-hash") + 1])
        self.assertEqual(own[own.index("--peer-external-session-id") + 1],
                         go[go.index("-session-id") + 1])
        self.assertEqual(own[own.index("--external-session-id") + 1],
                         go[go.index("-peer-session-id") + 1])
        self.assertNotEqual(ext_interop.BROWNTLS_ID_HASH, ext_interop.GO_ID_HASH)
        for tls_id in (ext_interop.BROWNTLS_TLS_ID, ext_interop.GO_TLS_ID):
            self.assertTrue(20 <= len(tls_id) <= 255)

    def test_go_ext_ct_logs_setup(self):
        self.assertIs(ext_interop.PEER_SETUP["go-ext"], ext_interop.ct_logs)
        run = mock.Mock(volume="vol", peer="peer")
        run.label.return_value = ()
        with mock.patch.object(ext_interop, "docker") as docker:
            ext_interop.ct_logs(run)
        args = docker.call_args.args
        self.assertEqual(args[-4:], (f"{ext_interop.SHARE}/ct-logs.py",
                                     f"{ext_interop.ECDSA}/server.pem",
                                     f"{ext_interop.ECDSA}/ca.pem", ext_interop.CT))
        self.assertIn("vol:/pki", args)
        # Every log the browntls client trusts is one ct-logs.py writes.
        logs = ext_interop.CT_LOGS
        files = [logs[i + 1] for i, flag in enumerate(logs) if flag == "--ct-log"]
        self.assertEqual(files, [f"{ext_interop.CT}/p256-id.bin,{ext_interop.CT}/p256-spki.der",
                                 f"{ext_interop.CT}/ed25519-id.bin,"
                                 f"{ext_interop.CT}/ed25519-spki.der"])

    def test_boringssl_rfc9963_opt_ins_and_refusals(self):
        cases = {sc.name: sc for sc in ext_interop.SCENARIOS if sc.peer == "boringssl-rfc9963"}
        self.assertNotIn("boringssl-rfc9963", ext_interop.PEER_SETUP)
        for sc in cases.values():
            with self.subTest(sc=sc.name):
                self.assertEqual(sc.browntls[:6], ext_interop.TLS13)
                self.assertEqual(sc.command[:4], ("boringssl-rfc9963", ext_interop.other(sc.role),
                                                  ext_interop.SERVER_NAME,
                                                  str(ext_interop.PORT)))
                # The client presents the RSA chain, the server the ECDSA
                # one, and each trusts the other's root.
                if sc.role == "client":
                    self.assertEqual(sc.pki, ext_interop.RSA)
                    self.assertEqual(sc.command[4:7], (f"{ext_interop.ECDSA}/server.pem",
                                                       f"{ext_interop.ECDSA}/server.key",
                                                       f"{ext_interop.RSA}/ca.pem"))
                else:
                    self.assertEqual(sc.pki, ext_interop.ECDSA)
                    self.assertEqual(sc.browntls[6:8],
                                     ("--client-ca", f"{ext_interop.RSA}/ca.pem"))
                    self.assertEqual(sc.command[4:7], (f"{ext_interop.RSA}/client.pem",
                                                       f"{ext_interop.RSA}/client.key",
                                                       f"{ext_interop.ECDSA}/ca.pem"))
                self.assertEqual(sc.peer_error is None, sc.browntls_error is None)
                if sc.peer_error is None:
                    self.assertEqual(sc.version, "TLSv1_3")
                    self.assertTrue(sc.marker.startswith("verified TLSv1.3 "))
        # Both sides opted in, in both roles: 0x0420 on each side's report.
        for name in ("rsa-pkcs1-legacy-browntls-server", "rsa-pkcs1-legacy-browntls-client"):
            sc = cases[name]
            self.assertIn("--rsa-pkcs1-legacy", sc.browntls)
            self.assertEqual(sc.command[-1], "legacy")
            self.assertIn(("client_signature_scheme", "RSA_PKCS1_SHA256_LEGACY"), sc.record)
            self.assertTrue(sc.marker.endswith(ext_interop.BSSL_LEGACY))
        # Each refusal leaves exactly one side without the opt-in.
        for name, opted_in in (("rsa-pkcs1-legacy-browntls-server-not-opted-in-refused", "peer"),
                               ("rsa-pkcs1-legacy-browntls-client-not-opted-in-refused",
                                "browntls")):
            sc = cases[name]
            self.assertEqual("--rsa-pkcs1-legacy" in sc.browntls, opted_in == "browntls")
            self.assertEqual(sc.command[-1] == "legacy", opted_in == "peer")
            self.assertIsNotNone(sc.peer_error)
        # A wrong scheme on browntls's side fails the scenario.
        sc = cases["rsa-pkcs1-legacy-browntls-server"]
        passed, _ = self.run_scenario(sc, brown_out=record(sc,
                                                           client_signature_scheme="RSA_PSS_SHA256"))
        self.assertFalse(passed)
        self.assertTrue(self.run_scenario(sc)[0])

    def test_peer_setup_runs_after_the_pki(self):
        sc = next(sc for sc in ext_interop.SCENARIOS if sc.peer == "gnutls-openpgp")
        order = []
        with mock.patch.object(ext_interop, "image_exists", return_value=True), \
                mock.patch.object(ext_interop, "build_peer_image"), \
                mock.patch.object(ext_interop, "Run") as run_class, \
                mock.patch.object(ext_interop, "run_scenario",
                                  side_effect=lambda run, sc: order.append(sc.name) or True), \
                mock.patch.dict(ext_interop.PEER_SETUP,
                                {"gnutls-openpgp": lambda run: order.append("setup")}), \
                contextlib.redirect_stdout(io.StringIO()):
            run = run_class.return_value.__enter__.return_value = run_class.return_value
            run.generate_pki.side_effect = lambda name: order.append("pki")
            self.assertEqual(ext_interop.main(["--scenario", sc.name]), 0)
        self.assertEqual(order, ["pki", "setup", sc.name])

    def test_list_and_selection(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ext_interop.main(["--list", "--peer", "wolfssl-tls12"]), 0)
        self.assertEqual(len(out.getvalue().splitlines()),
                         sum(sc.peer == "wolfssl-tls12" for sc in ext_interop.SCENARIOS))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ext_interop.main(["--scenario", "no-such-scenario"])

    def test_artifact_context_only_applies_to_tls_pwd(self):
        peers = ("wolfssl-tls12", "tlsattacker-pwd")
        selected = [next(sc.name for sc in ext_interop.SCENARIOS if sc.peer == peer)
                    for peer in peers]
        with mock.patch.object(ext_interop, "image_exists", return_value=True), \
                mock.patch.object(ext_interop, "build_peer_image") as build, \
                mock.patch.object(ext_interop, "Run"), \
                mock.patch.object(ext_interop, "PEER_SETUP", {}), \
                mock.patch.object(ext_interop, "run_scenario", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ext_interop.main([
                "--scenario", selected[0], "--scenario", selected[1],
                "--tlsattacker-pwd-artifacts", "test-bundle",
            ]), 0)
        self.assertEqual(build.call_args_list, [
            mock.call("wolfssl-tls12", build_context=None),
            mock.call("tlsattacker-pwd", build_context=("tls-pwd-artifacts", Path("test-bundle"))),
        ])

    def test_exclude_peer_leaves_the_other_peers(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ext_interop.main(["--list", "--exclude-peer", "fizz"]), 0)
        listed = [line.split("\t")[1] for line in out.getvalue().splitlines()]
        self.assertNotIn("fizz", listed)
        self.assertEqual(len(listed),
                         sum(sc.peer != "fizz" for sc in ext_interop.SCENARIOS))


if __name__ == "__main__":
    unittest.main()
