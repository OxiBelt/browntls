"""Pure harness checks for the SRP (RFC 5054) interoperability runner."""

import json
import unittest

import srp


def record(sc, **changes):
    r = {
        "event": "connection",
        "role": sc.role,
        "version": "TLSv1_2",
        "suite": sc.suite,
        "peer_certificates": int(sc.rsa and sc.role == "client"),
        "srp_username": srp.USER if sc.role == "server" else "none",
        "sent": srp.REQUEST if sc.role == "client" else srp.REPLY,
        "received": srp.REPLY if sc.role == "client" else srp.REQUEST,
    }
    r.update(changes)
    return json.dumps(r)


class SrpRunnerTest(unittest.TestCase):
    def test_scenarios_cover_both_roles_every_suite_and_refusals(self):
        openssl = [s for s in srp.SCENARIOS if s.peer == "openssl" and s.expect == "ok"]
        for role in ("client", "server"):
            self.assertEqual({s.suite for s in openssl if s.role == role}, set(srp.SUITES))
        self.assertEqual({s.group for s in openssl}, {2048, 3072, 4096, 8192})
        self.assertEqual({s.expect for s in srp.SCENARIOS},
                         {"ok", "group-refused", "wrong-password"})
        self.assertTrue(all(s.role == "server" for s in srp.SCENARIOS if s.peer == "gnutls"))
        self.assertEqual(len({s.name for s in srp.SCENARIOS}), len(srp.SCENARIOS))

    def test_commands_name_the_suite_group_and_credentials(self):
        for sc in srp.SCENARIOS:
            with self.subTest(sc.name):
                brown = srp.browntls_command(sc)
                self.assertEqual(brown[0], sc.role)
                self.assertIn(sc.suite, brown)
                self.assertIn(srp.USER, brown)
                peer = " ".join(srp.peer_command(sc))
                self.assertIn(srp.USER, peer)
                if sc.peer == "openssl":
                    self.assertIn(srp.SUITES[sc.suite][0], peer)
                else:
                    self.assertIn(srp.SUITES[sc.suite][1], peer)
                if sc.role == "server":
                    self.assertIn(str(sc.group), brown)
                    self.assertEqual("--cert" in brown, sc.rsa)
                else:
                    self.assertEqual("--ca" in brown, sc.rsa)
                    self.assertIn(str(sc.group), peer)
                wrong = sc.expect == "wrong-password"
                self.assertEqual("not-the-password" in peer + " ".join(brown), wrong)

    def test_browntls_check_requires_suite_user_and_data(self):
        for sc in srp.SCENARIOS:
            if sc.expect != "ok":
                continue
            with self.subTest(sc.name):
                srp.check_browntls(sc, record(sc))
                with self.assertRaisesRegex(RuntimeError, "version or suite"):
                    srp.check_browntls(sc, record(sc, suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"))
                with self.assertRaisesRegex(RuntimeError, "data"):
                    srp.check_browntls(sc, record(sc, received="nothing"))
                if sc.role == "server":
                    with self.assertRaisesRegex(RuntimeError, "user name"):
                        srp.check_browntls(sc, record(sc, srp_username="none"))
                else:
                    with self.assertRaisesRegex(RuntimeError, "peer certificates"):
                        srp.check_browntls(sc, record(sc, peer_certificates=5))
        sc = srp.SCENARIOS[0]
        with self.assertRaisesRegex(RuntimeError, "one completed handshake"):
            srp.check_browntls(sc, "")

    def test_refusals_need_their_reason(self):
        group, wrong = (next(s for s in srp.SCENARIOS if s.expect == e)
                        for e in ("group-refused", "wrong-password"))
        error = lambda m: json.dumps({"event": "error", "message": m})
        srp.check_browntls_refusal(group, error("peer is incompatible: SrpGroupNotAccepted"))
        srp.check_browntls_refusal(wrong, error("read: cannot decrypt peer's message"))
        with self.assertRaisesRegex(RuntimeError, "did not fail"):
            srp.check_browntls_refusal(group, error("connection refused"))
        with self.assertRaisesRegex(RuntimeError, "completed a handshake"):
            srp.check_browntls_refusal(
                wrong, error("cannot decrypt") + "\n" + record(wrong))

    def test_peer_checks(self):
        sc = next(s for s in srp.SCENARIOS if s.peer == "openssl" and s.role == "client")
        name = srp.SUITES[sc.suite][0]
        srp.check_peer(sc, f"verified SRP TLSv1.2 {name} user={srp.USER} and the data")
        with self.assertRaises(RuntimeError):
            srp.check_peer(sc, f"verified SRP TLSv1.2 {name} user=bob")
        gnutls = next(s for s in srp.SCENARIOS if s.peer == "gnutls")
        srp.check_peer(gnutls, f"- Handshake was completed\n{srp.REPLY}\n")
        with self.assertRaises(RuntimeError):
            srp.check_peer(gnutls, "*** Fatal error")


if __name__ == "__main__":
    unittest.main()
