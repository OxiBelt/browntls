"""Offline checks for the BIND SVCB/HTTPS DNS oracle."""

import unittest

import svcb_dns


class SvcbDnsOracleTest(unittest.TestCase):
    def test_fixture_defines_alias_priorities_ports_and_dtls_svcb(self):
        self.assertIn("alias IN HTTPS 0 service.example.test.", svcb_dns.ZONE)
        self.assertIn('service IN HTTPS 1 . alpn="h2,h3" port=8443', svcb_dns.ZONE)
        self.assertIn('service IN HTTPS 2 . alpn="h3" port=9443', svcb_dns.ZONE)
        self.assertIn('_dtls._udp IN SVCB 1 dtls.example.test. alpn="dtls" port=5684',
                      svcb_dns.ZONE)
        self.assertEqual(svcb_dns.QUERIES, (
            ("alias.example.test.", "HTTPS"),
            ("service.example.test.", "HTTPS"),
            ("_dtls._udp.example.test.", "SVCB"),
        ))

    def test_parses_unknownformat_wire_rdata_and_preserves_query(self):
        output = """;; ANSWER SECTION:
alias.example.test. 60 IN HTTPS \\# 26 000000010773657276696365076578616d706c65047465737400
"""
        records = svcb_dns.parse_answers(output, "alias.example.test.", "HTTPS")
        self.assertEqual(records, [{
            "queried_name": "alias.example.test.",
            "owner": "alias.example.test.",
            "type": "HTTPS",
            "hex_rdata": "000000010773657276696365076578616d706c65047465737400",
        }])

    def test_rejects_inconsistent_wire_length(self):
        output = "service.example.test. 60 IN HTTPS \\# 3 0001\n"
        with self.assertRaisesRegex(RuntimeError, "invalid generic RDATA length"):
            svcb_dns.parse_answers(output, "service.example.test.", "HTTPS")

    def test_missing_requested_answer_is_an_error(self):
        with self.assertRaisesRegex(RuntimeError, "no generic HTTPS answers"):
            svcb_dns.parse_answers("", "service.example.test.", "HTTPS")


    def test_tsv_lines_carry_query_owner_type_and_rdata(self):
        records = [{"queried_name": "a.test.", "owner": "b.test.", "type": "HTTPS",
                    "hex_rdata": "0001"}]
        self.assertEqual(svcb_dns.tsv(records), "a.test.\tb.test.\tHTTPS\t0001\n")


if __name__ == "__main__":
    unittest.main()
