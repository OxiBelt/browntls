"""Docker-free checks of the extension interoperability runner's gates."""

import contextlib
import io
import json
import unittest
from unittest import mock

import ext_interop
from e2e import ARCHES, Container, Run


def record(sc, **changes):
    """The browntls connection event a passing `sc` reports."""
    sent, received = ((ext_interop.REQUEST, ext_interop.REPLY) if sc.role == "client"
                      else (ext_interop.REPLY, ext_interop.REQUEST))
    fields = {"event": "connection", "role": sc.role, "version": "TLSv1_2",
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
        brown = Container("brown", brown_exit, record(sc) if brown_out is None else brown_out, "")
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
                # Each reported field counts, and so do the data and version.
                for key, _ in (*sc.record, ("version", None), ("sent", None)):
                    self.assertFalse(self.run_scenario(
                        sc, brown_out=record(sc, **{key: "wrong"}))[0], key)
                self.assertFalse(self.run_scenario(sc, peer_out="")[0])
                self.assertFalse(self.run_scenario(sc, peer_exit=1)[0])
                self.assertFalse(self.run_scenario(sc, brown_exit=1)[0])
                self.assertFalse(self.run_scenario(sc, brown_out=record(sc) * 2)[0])
                self.assertFalse(self.run_scenario(sc, ready=False)[0])

    def test_refusals_need_the_peer_error_and_no_browntls_connection(self):
        refusals = [sc for sc in ext_interop.SCENARIOS if sc.peer_error is not None]
        self.assertTrue(refusals)
        for sc in refusals:
            with self.subTest(sc=sc.name):
                failed = {"brown_out": "", "peer_out": "", "peer_exit": 1,
                          "peer_err": f"TLS handshake: {sc.peer_error} x"}
                self.assertTrue(self.run_scenario(sc, brown_exit=1, **failed)[0])
                self.assertFalse(self.run_scenario(
                    sc, **{**failed, "peer_err": "another error"})[0])
                self.assertFalse(self.run_scenario(sc, **{**failed, "peer_exit": 0})[0])
                self.assertFalse(self.run_scenario(
                    sc, **{**failed, "brown_out": record(sc)})[0])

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
        self.assertEqual(sorted(sc.role for sc in cases), ["client", "server"])
        for sc in cases:
            self.assertIn(("suite", ext_interop.RFC8442_SUITE), sc.record)
            self.assertIn(("peer_certificates", 0), sc.record)
            self.assertNotIn("--cert", ext_interop.browntls_command(sc))

    def test_list_and_selection(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ext_interop.main(["--list", "--peer", "wolfssl-tls12"]), 0)
        self.assertEqual(len(out.getvalue().splitlines()),
                         sum(sc.peer == "wolfssl-tls12" for sc in ext_interop.SCENARIOS))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ext_interop.main(["--scenario", "no-such-scenario"])


if __name__ == "__main__":
    unittest.main()
