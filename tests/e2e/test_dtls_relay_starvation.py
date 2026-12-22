"""Contract checks for the opt-in relay latency harness."""

import json
import unittest

import dtls_relay_starvation as probe
import e2e


class RelayStarvationContract(unittest.TestCase):
    def output(self, **changes):
        row = {"event": "probe_complete", "mode": "blocking", "attackers": 64,
               "authenticated_sessions": 65, "malformed_records_sent": 64,
               "baseline_us": 20_000, "burst_us": 30_000, "recovery_us": 21_000,
               "relay_live": True}
        row.update(changes)
        return '\n'.join(json.dumps(value) for value in (
            {"event": "wrong_psk_rejected", "mode": "blocking",
             "outcome": "handshake_timeout"}, row))

    def test_accepts_complete_fixed_result(self):
        probe.check_events(self.output(), "blocking")

    def test_rejects_vulnerable_latency_and_invalid_metrics(self):
        for changes in ({"burst_us": 1_788_000}, {"baseline_us": 100_001},
                        {"recovery_us": 100_001}, {"relay_live": False},
                        {"attackers": 63}, {"authenticated_sessions": 64},
                        {"malformed_records_sent": 63}, {"burst_us": True},
                        {"burst_us": 0}, {"mode": "tokio"}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                probe.check_events(self.output(**changes), "blocking")

    def test_requires_authentication_control_and_unique_metrics(self):
        output = self.output()
        for altered in (output.splitlines()[1], output + '\n' + output):
            with self.assertRaises(RuntimeError):
                probe.check_events(altered, "blocking")

    def test_probe_is_explicit_build_option(self):
        args = e2e.parser().parse_args(["build", "--arch", "amd64",
                                       "--relay-starvation-probe"])
        self.assertTrue(args.relay_starvation_probe)
