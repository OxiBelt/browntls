"""Pure harness checks for the RFC 6961 independent-peer runner."""

import json
import unittest

import ocsp_multi


def connection(role, revocation="none", peer_certificates=0):
    return json.dumps({
        "event": "connection",
        "role": role,
        "version": "TLSv1_2",
        "peer_certificates": peer_certificates,
        "revocation": revocation,
        "sent": ocsp_multi.REQUEST if role == "client" else ocsp_multi.REPLY,
        "received": ocsp_multi.REPLY if role == "client" else ocsp_multi.REQUEST,
    })


def error(message):
    return json.dumps({"event": "error", "message": message})


WOLF_OK = "verified TLS 1.2 stapling and data with status_request_v2 ocsp_multi"


class OcspMultiRunnerTest(unittest.TestCase):
    def test_cases_cover_both_roles_and_both_outcomes(self):
        roles = {(case[1], case[4]) for case in ocsp_multi.CASES}
        self.assertEqual(roles, {("server", "ok"), ("server", "revoked"),
                                 ("client", "ok"), ("client", "unknown")})

    def test_commands_negotiate_tls12_with_status_request_v2(self):
        server = ocsp_multi.browntls_command("server", "inter-revoked", True)
        self.assertIn("--status-request-v2", server)
        self.assertEqual(server[server.index("--tls") + 1], "1.2")
        staples = [server[i + 1] for i, arg in enumerate(server) if arg == "--ocsp-staple"]
        self.assertEqual(staples, ["/pki/leaf.ocsp", "/pki/inter-revoked.ocsp"])
        client = ocsp_multi.browntls_command("client", "inter", False)
        self.assertIn("--revocation-full-chain", client)
        self.assertNotIn("--status-request-v2", client)
        self.assertIn("--status-request-v2",
                      ocsp_multi.browntls_command("client", "inter", True))
        self.assertEqual(ocsp_multi.wolfssl_command("server", "inter")[-1], "/pki/inter.ocsp")
        self.assertEqual(ocsp_multi.wolfssl_command("client", "inter")[1:3],
                         ["client", ocsp_multi.SERVER_NAME])

    def test_accepts_the_expected_reports(self):
        ocsp_multi.check("server", "ok", connection("server"), WOLF_OK)
        ocsp_multi.check("client", "ok", connection("client", "Good", 2), WOLF_OK)
        ocsp_multi.check("server", "revoked",
                         error("read: received fatal alert: BadCertificateStatusResponse"),
                         "handshake failed: -406 Bad Certificate Status Message Error")
        ocsp_multi.check("client", "unknown",
                         error("invalid peer certificate: UnknownRevocationStatus"), "")

    def test_client_must_establish_the_chain_status(self):
        for record in (connection("client", "none", 2), connection("client", "Good", 1)):
            with self.assertRaisesRegex(RuntimeError, "revocation status"):
                ocsp_multi.check("client", "ok", record, WOLF_OK)

    def test_rejects_a_completed_handshake_where_one_must_fail(self):
        with self.assertRaisesRegex(RuntimeError, "revoked intermediate"):
            ocsp_multi.check("server", "revoked", connection("server"), WOLF_OK)
        with self.assertRaisesRegex(RuntimeError, "without evidence"):
            ocsp_multi.check("client", "unknown", connection("client", "Good", 2), WOLF_OK)

    def test_requires_wolfssl_evidence(self):
        with self.assertRaisesRegex(RuntimeError, "wolfSSL did not verify"):
            ocsp_multi.check("server", "ok", connection("server"), "")
        with self.assertRaisesRegex(RuntimeError, "wolfSSL accepted"):
            ocsp_multi.check("server", "revoked", error("BadCertificateStatusResponse"),
                             WOLF_OK)


if __name__ == "__main__":
    unittest.main()
