import unittest

import e2e
import key_log_wireshark as kw

REQUEST = kw.MESSAGE.encode().hex()
REPLY = kw.REPLY.encode().hex()


def case(name):
    return next(c for c in kw.CASES if c.name == name)


class CommandTests(unittest.TestCase):
    def test_both_sides_log_and_ech_needs_both_halves(self):
        for c in kw.CASES:
            with self.subTest(c.name):
                server, client = kw.commands(c)
                self.assertIn("--key-log", server)
                self.assertIn("--key-log", client)
                self.assertEqual(server[0], "dtls-server" if c.dtls else "server")
                self.assertEqual(client[0], "dtls-client" if c.dtls else "client")
                self.assertEqual(server[server.index("--tls") + 1], c.version)
                self.assertEqual("--ech-key" in server, c.ech)
                self.assertEqual("--ech-config-list" in client, c.ech)
        # ECH over TLS 1.3 and DTLS 1.3 (the patched Wireshark), each also
        # after a HelloRetryRequest.
        for dtls in (False, True):
            self.assertTrue(any(c.ech and c.dtls == dtls and not c.hrr for c in kw.CASES))
            self.assertTrue(any(c.ech and c.dtls == dtls and c.hrr for c in kw.CASES))

    def test_hrr_restricts_the_server_to_the_client_second_group(self):
        server, client = kw.commands(case("dtls13-ech-hrr"))
        self.assertEqual([server[i + 1] for i, a in enumerate(server) if a == "--group"], ["secp256r1"])
        self.assertEqual(
            [client[i + 1] for i, a in enumerate(client) if a == "--group"],
            ["X25519MLKEM768", "secp256r1"],
        )
        for name in ("tls13-ech", "dtls13-ech"):
            server, client = kw.commands(case(name))
            self.assertNotIn("--group", server + client)

    def test_every_dtls13_case_retries(self):
        # The browntls DTLS server always sends a cookie.
        self.assertTrue(case("dtls13").retries)
        self.assertTrue(case("dtls13-ech").retries)
        self.assertTrue(case("tls13-ech-hrr").retries)
        self.assertFalse(case("tls13-ech").retries)
        self.assertFalse(case("dtls12").retries)

    def test_tshark_reads_the_dissector_of_the_case(self):
        cmd = kw.tshark_command(case("dtls13"), "/k")
        self.assertIn("dtls.handshake.type", cmd)
        self.assertIn("tls.keylog_file:/k", cmd)
        self.assertEqual(cmd[cmd.index("-Y") + 1], "dtls")
        self.assertIn("tls.ech.client_hello_type", kw.tshark_command(case("tls13-ech"), "/k"))
        cmd = kw.tshark_command(case("dtls13-ech"), "/k")
        self.assertIn("dtls.ech.client_hello_type", cmd)
        self.assertIn("dtls.ech.confirmation", cmd)
        self.assertIn("dtls.handshake.ech_confirm", cmd)
        self.assertIn("dtls.handshake.ech_confirm_compute", cmd)
        self.assertEqual(cmd.count("-e"), kw.COLUMNS)
        # Wireshark shows its computed confirmations on a second pass only.
        self.assertIn("-2", cmd)

    def test_tshark_decodes_the_server_port_as_the_case(self):
        # Not by the client's ephemeral port, which Wireshark may register
        # for another protocol.
        cmd = kw.tshark_command(case("dtls13"), "/k")
        self.assertEqual(cmd[cmd.index("-d") + 1], f"udp.port=={e2e.PORT},dtls")
        cmd = kw.tshark_command(case("tls12"), "/k")
        self.assertEqual(cmd[cmd.index("-d") + 1], f"tcp.port=={e2e.PORT},tls")


HRR_CONFIRMATION = "0011223344556677"
SH_CONFIRMATION = "8899aabbccddeeff"


def line(handshake="", names="", types="", hrr="", sh="", computed="", data=""):
    """One frame as tshark_command prints it."""
    return "\t".join([handshake, names, types, hrr, sh, computed, data])


class CheckTests(unittest.TestCase):
    BOTH_NAMES = f"{e2e.ECH_PUBLIC_NAME},{e2e.SERVER_ALIAS}"
    ECH = "\n".join(
        [
            line("1", BOTH_NAMES, "0,1"),
            line("2,8,11,15,20", sh=SH_CONFIRMATION, computed=SH_CONFIRMATION),
            line(data=REQUEST),
            line("4,4", data=REPLY),
        ]
    )
    # Both ClientHellos decrypted, around a HelloRetryRequest whose ECH
    # confirmation Wireshark computed too.
    ECH_HRR = "\n".join(
        [
            line("1", BOTH_NAMES, "0,1"),
            line("2", hrr=HRR_CONFIRMATION, computed=HRR_CONFIRMATION),
            line("1", BOTH_NAMES, "0,1"),
            line("2,8,11,15,20", sh=SH_CONFIRMATION, computed=SH_CONFIRMATION),
            line(data=REQUEST),
            line(data=REPLY),
        ]
    )

    def test_complete_decryption_passes(self):
        self.assertEqual(kw.problems(case("tls13-ech"), kw.parse(self.ECH)), [])
        tls12 = kw.parse("\n".join(
            [line("1", e2e.SERVER_ALIAS), line("16,20"), line(data=f"{REQUEST},{REPLY}")]
        ))
        self.assertEqual(kw.problems(case("tls12"), tls12), [])

    def test_missing_pieces_are_named(self):
        outer_only = kw.parse("\n".join([line("1", e2e.ECH_PUBLIC_NAME, "0"), line("2")]))
        found = kw.problems(case("tls13-ech"), outer_only)
        self.assertEqual(len(found), 6)
        self.assertIn("encrypted handshake messages ['11', '15', '20', '8'] not decrypted", found)
        self.assertIn("no inner ClientHello", found)
        self.assertIn("no ServerHello ECH confirmation equal to Wireshark's", found)
        # The reply alone is not enough.
        found = kw.problems(case("tls12"), kw.parse(line("20", data=REPLY)))
        self.assertEqual(found, ["the request is not in the decrypted application data"])

    def test_controls_must_decrypt_nothing(self):
        self.assertEqual(kw.control_problems(case("tls13-ech"), kw.parse(
            "\n".join([line("1", e2e.ECH_PUBLIC_NAME, "0"), line("2", sh=SH_CONFIRMATION)]))), [])
        self.assertEqual(
            kw.control_problems(case("tls13-ech"), kw.parse(self.ECH)),
            [
                "application data decrypted",
                "encrypted handshake messages decrypted",
                "the inner server name decrypted",
            ],
        )
        # A TLS 1.2 control may still show a Finished type: the record is
        # labelled even when it does not decrypt.
        self.assertEqual(kw.control_problems(case("tls12"), kw.parse(line("20"))), [])
        # The DTLS ECH control: the outer hellos and the HelloRetryRequest
        # are plaintext, nothing else may decrypt.
        control = kw.parse("\n".join([
            line("1", e2e.ECH_PUBLIC_NAME, "0"),
            line("2", hrr=HRR_CONFIRMATION),
            line("1", e2e.ECH_PUBLIC_NAME, "0"),
            line("2", sh=SH_CONFIRMATION),
        ]))
        self.assertEqual(kw.control_problems(case("dtls13-ech"), control), [])
        self.assertEqual(
            kw.control_problems(case("dtls13-ech"), kw.parse(self.ECH_HRR)),
            [
                "application data decrypted",
                "encrypted handshake messages decrypted",
                "the inner server name decrypted",
            ],
        )

    def test_confirmations_are_compared_with_wireshark_computation(self):
        seen = kw.parse(self.ECH_HRR)
        self.assertEqual(
            (seen.hrr_confirmed, seen.server_hello_confirmed, seen.unconfirmed), (1, 1, 0)
        )
        # A HelloRetryRequest that carries a confirmation Wireshark computed
        # differently: the extension alone is not enough.
        wrong = self.ECH_HRR.replace(
            line("2", hrr=HRR_CONFIRMATION, computed=HRR_CONFIRMATION),
            line("2", hrr=HRR_CONFIRMATION, computed="0000000000000000"),
        )
        seen = kw.parse(wrong)
        self.assertEqual((seen.hrr_confirmed, seen.unconfirmed), (0, 1))
        self.assertEqual(
            kw.problems(case("dtls13-ech"), seen),
            [
                "1 ECH confirmations not equal to Wireshark's",
                "no HelloRetryRequest ECH confirmation equal to Wireshark's",
            ],
        )
        # A confirmation Wireshark did not compute (single pass, or no
        # inner transcript) does not count either.
        seen = kw.parse(self.ECH.replace(
            line("2,8,11,15,20", sh=SH_CONFIRMATION, computed=SH_CONFIRMATION),
            line("2,8,11,15,20", sh=SH_CONFIRMATION),
        ))
        self.assertEqual((seen.server_hello_confirmed, seen.unconfirmed), (0, 1))
        self.assertIn(
            "no ServerHello ECH confirmation equal to Wireshark's",
            kw.problems(case("tls13-ech"), seen),
        )
        # A frame with both: the HelloRetryRequest's computation first.
        seen = kw.parse(line(
            "2,2", hrr=HRR_CONFIRMATION, sh=SH_CONFIRMATION,
            computed=f"{HRR_CONFIRMATION},{SH_CONFIRMATION}",
        ))
        self.assertEqual((seen.hrr_confirmed, seen.server_hello_confirmed), (1, 1))

    def test_a_retry_needs_an_inner_hello_after_the_hello_retry_request(self):
        seen = kw.parse(self.ECH_HRR)
        self.assertEqual((seen.inner_hellos, seen.inner_hellos_after_hrr), (2, 1))
        for name in ("tls13-ech-hrr", "dtls13-ech", "dtls13-ech-hrr"):
            with self.subTest(name):
                self.assertEqual(kw.problems(case(name), seen), [])
        # Two inner hellos before the HelloRetryRequest (the first one and a
        # retransmission) are not the second ClientHello.
        retransmitted = "\n".join([
            line("1", self.BOTH_NAMES, "0,1"),
            line("1", self.BOTH_NAMES, "0,1"),
            line("2", hrr=HRR_CONFIRMATION, computed=HRR_CONFIRMATION),
            line("1", e2e.ECH_PUBLIC_NAME, "0"),
            line("2,8,11,15,20", sh=SH_CONFIRMATION, computed=SH_CONFIRMATION),
            line(data=REQUEST),
            line(data=REPLY),
        ])
        seen = kw.parse(retransmitted)
        self.assertEqual((seen.inner_hellos, seen.inner_hellos_after_hrr), (2, 0))
        self.assertEqual(
            kw.problems(case("dtls13-ech"), seen),
            ["no inner ClientHello decrypted after the HelloRetryRequest"],
        )
        # No HelloRetryRequest at all where one is expected.
        self.assertEqual(
            kw.problems(case("dtls13-ech"), kw.parse(self.ECH)),
            [
                "no HelloRetryRequest ECH confirmation equal to Wireshark's",
                "no inner ClientHello decrypted after the HelloRetryRequest",
            ],
        )
        # Without a retry, one inner hello is all there is.
        self.assertEqual(kw.problems(case("tls13-ech"), kw.parse(self.ECH)), [])

    def test_connection_events(self):
        accepted = [{"ech": "Accepted", "handshake": "Full"}]
        self.assertEqual(kw.connection_problems(case("dtls13-ech"), accepted), [])
        self.assertEqual(
            kw.connection_problems(case("dtls13-ech-hrr"), accepted),
            ["no connection with a HelloRetryRequest"],
        )
        retried = [{"ech": "Accepted", "handshake": "FullWithHelloRetryRequest"}]
        self.assertEqual(kw.connection_problems(case("tls13-ech-hrr"), retried), [])
        self.assertEqual(
            kw.connection_problems(case("dtls13"), accepted), ["no connection with ECH NotOffered"]
        )

    def test_parse_and_labels(self):
        self.assertEqual(kw.parse(line(data="6b:65")).data, [b"ke"])
        with self.assertRaises(RuntimeError):
            kw.parse(line(data="not-hex"))
        log = "# comment\nECH_SECRET aa bb\nCLIENT_RANDOM cc dd\n"
        self.assertEqual(kw.key_log_labels(log), {"ECH_SECRET", "CLIENT_RANDOM"})


if __name__ == "__main__":
    unittest.main()
