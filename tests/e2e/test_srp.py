"""Pure harness checks for the SRP (RFC 5054) interoperability runner."""

import hashlib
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
        "received": sc.reply if sc.role == "client" else srp.REQUEST,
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
        gnutls = [s for s in srp.SCENARIOS if s.peer == "gnutls"]
        self.assertEqual({s.role for s in gnutls}, {"client", "server"})
        self.assertEqual({s.rsa for s in gnutls if s.role == "client"}, {False, True})
        self.assertEqual(len({s.name for s in srp.SCENARIOS}), len(srp.SCENARIOS))

    def test_commands_name_the_suite_group_and_credentials(self):
        for sc in srp.SCENARIOS:
            with self.subTest(sc.name):
                brown = srp.browntls_command(sc)
                self.assertEqual(brown[0], sc.role)
                self.assertIn(sc.suite, brown)
                self.assertIn(srp.USER, brown)
                peer = " ".join(srp.peer_command(sc))
                gnutls_server = (sc.peer, sc.role) == ("gnutls", "client")
                # gnutls-serv finds the user in the tpasswd file.
                self.assertEqual(srp.USER in peer, not gnutls_server)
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
                    self.assertEqual(brown[brown.index("--expect-reply") + 1], sc.reply)
                if gnutls_server:
                    self.assertTrue(peer.startswith("gnutls-serv --echo"))
                    self.assertIn(f"/pki/tpasswd-{sc.group}", peer)
                    self.assertEqual("--x509certfile" in peer, sc.rsa)
                    self.assertEqual(sc.reply, srp.REQUEST)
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
        gnutls = next(s for s in srp.SCENARIOS if s.peer == "gnutls" and s.role == "server")
        srp.check_peer(gnutls, f"- Handshake was completed\n{srp.REPLY}\n")
        with self.assertRaises(RuntimeError):
            srp.check_peer(gnutls, "*** Fatal error")
        serv = next(s for s in srp.SCENARIOS
                    if s.peer == "gnutls" and s.role == "client" and s.rsa)
        log = ("- SRP authentication. Connected as 'alice'\n- Version: TLS1.2\n"
               "- Key Exchange: SRP-RSA\n- Cipher: AES-128-CBC\n")
        srp.check_peer(serv, log)
        with self.assertRaisesRegex(RuntimeError, "Key Exchange"):
            srp.check_peer(serv, log.replace("SRP-RSA", "SRP"))
        with self.assertRaisesRegex(RuntimeError, "Connected"):
            srp.check_peer(serv, log.replace("alice", "bob"))

    def test_srp_base64_is_the_tpasswd_alphabet(self):
        # The start of the 2048-bit group as `srptool --create-conf` writes
        # it is the top 344 bits of RFC 5054 Appendix A's N.
        prefix = "2iQzj1CagQc/5ctbuJYLWlhtAsPHc7xWVyCPAKFRLWKADpASkqe9djWPFW"
        top = bytes.fromhex("ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07"
                            "fc3192943db56050a37329cbb4a099ed8193e0")
        self.assertEqual(srp.srp_unb64(prefix), int.from_bytes(top, "big"))
        self.assertEqual(srp.srp_b64(int.from_bytes(top, "big")), prefix)
        for value in (0, 1, 63, 64, 2**2048 - 1):
            self.assertEqual(srp.srp_unb64(srp.srp_b64(value)), value)
        self.assertEqual(srp.srp_b64(19), "J")

    def test_tpasswd_entries_hold_the_verifier(self):
        # A toy 5-bit group at index 9 among others.
        conf = f"1:{srp.srp_b64(1019)}:2\n9:{srp.srp_b64(23)}:5\n"
        self.assertEqual(srp.tpasswd_group(conf, 5), ("9", 23, 5))
        with self.assertRaisesRegex(RuntimeError, "no 2048-bit group"):
            srp.tpasswd_group(conf, 2048)
        salt = bytes(range(4, 19))
        user, verifier, salt_b64, index = srp.tpasswd_entry(
            conf, 5, "alice", "pw", salt).rstrip("\n").split(":")
        x = int.from_bytes(hashlib.sha1(salt + hashlib.sha1(b"alice:pw").digest()).digest(),
                           "big")
        self.assertEqual((user, index), ("alice", "9"))
        self.assertEqual(srp.srp_unb64(verifier), pow(5, x, 23))
        self.assertEqual(srp.srp_unb64(salt_b64).to_bytes(15, "big"), salt)
        # Whole base64 groups with no leading zero digit: 20 characters.
        self.assertEqual(len(salt_b64), 20)
        for bad in (bytes(range(4, 18)), bytes([3]) + salt[1:]):
            with self.assertRaises(ValueError):
                srp.tpasswd_entry(conf, 5, "alice", "pw", bad)


if __name__ == "__main__":
    unittest.main()
