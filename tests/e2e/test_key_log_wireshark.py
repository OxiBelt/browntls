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
        # Wireshark decrypts ECH over TLS only.
        self.assertFalse(any(c.ech and c.dtls for c in kw.CASES))

    def test_tshark_reads_the_dissector_of_the_case(self):
        cmd = kw.tshark_command(case("dtls13"), "/k")
        self.assertIn("dtls.handshake.type", cmd)
        self.assertIn("tls.keylog_file:/k", cmd)
        self.assertEqual(cmd[cmd.index("-Y") + 1], "dtls")
        self.assertIn("tls.ech.client_hello_type", kw.tshark_command(case("tls13-ech"), "/k"))

    def test_tshark_decodes_the_server_port_as_the_case(self):
        # Not by the client's ephemeral port, which Wireshark may register
        # for another protocol.
        cmd = kw.tshark_command(case("dtls13"), "/k")
        self.assertEqual(cmd[cmd.index("-d") + 1], f"udp.port=={e2e.PORT},dtls")
        cmd = kw.tshark_command(case("tls12"), "/k")
        self.assertEqual(cmd[cmd.index("-d") + 1], f"tcp.port=={e2e.PORT},tls")


class CheckTests(unittest.TestCase):
    ECH = "\n".join(
        [
            f"1\t{e2e.ECH_PUBLIC_NAME},{e2e.SERVER_ALIAS}\t0,1\t",
            "2,8,11,15,20\t\t\t",
            f"\t\t\t{REQUEST}",
            f"4,4\t\t\t{REPLY}",
        ]
    )

    def test_complete_decryption_passes(self):
        self.assertEqual(kw.problems(case("tls13-ech"), kw.parse(self.ECH)), [])
        tls12 = kw.parse(f"1\t{e2e.SERVER_ALIAS}\t\t\n16,20\t\t\t\n\t\t\t{REQUEST},{REPLY}")
        self.assertEqual(kw.problems(case("tls12"), tls12), [])

    def test_missing_pieces_are_named(self):
        outer_only = kw.parse(f"1\t{e2e.ECH_PUBLIC_NAME}\t0\t\n2\t\t\t")
        found = kw.problems(case("tls13-ech"), outer_only)
        self.assertEqual(len(found), 5)
        self.assertIn("encrypted handshake messages ['11', '15', '20', '8'] not decrypted", found)
        self.assertIn("no inner ClientHello", found)
        # The reply alone is not enough.
        found = kw.problems(case("tls12"), kw.parse(f"20\t\t\t{REPLY}"))
        self.assertEqual(found, ["the request is not in the decrypted application data"])

    def test_controls_must_decrypt_nothing(self):
        self.assertEqual(kw.control_problems(case("tls13-ech"), kw.parse(
            f"1\t{e2e.ECH_PUBLIC_NAME}\t0\t\n2\t\t\t")), [])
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
        self.assertEqual(kw.control_problems(case("tls12"), kw.parse("20\t\t\t")), [])

    def test_parse_and_labels(self):
        self.assertEqual(kw.parse("\t\t\t6b:65").data, [b"ke"])
        with self.assertRaises(RuntimeError):
            kw.parse("\t\t\tnot-hex")
        log = "# comment\nECH_SECRET aa bb\nCLIENT_RANDOM cc dd\n"
        self.assertEqual(kw.key_log_labels(log), {"ECH_SECRET", "CLIENT_RANDOM"})


if __name__ == "__main__":
    unittest.main()
