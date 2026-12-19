"""Docker-free assertions for the routed-CID race probe's evidence contract."""

import json
import unittest
from types import SimpleNamespace
from unittest import mock

import dtls_cid_route_probe as probe


def transcript(cid_mode, expected):
    rows = [
        {"event": "sessions_ready", "a_addr": "192.0.2.10:40001",
         "a_cid_len": 16, "ech": "Accepted"},
        {"event": "b_paused_at_a_port", "addr": "192.0.2.10:40001"},
        {"event": "forged_sent", "cid_mode": cid_mode, "c_addr": "192.0.2.10:40002",
         "cid_matches_old": cid_mode == "old-a"},
        {"event": "a_canceled"},
        {"event": "first_path_opened", "opened": 1},
    ]
    if cid_mode == "old-a" and expected == "blocked":
        rows.append({"event": "forged_path_opened", "opened": 2})
    rows.append({"event": "probe_complete", "final_reachable": expected == "success",
                 "expected": expected, "opened": 2,
                 "rejected": 1 if expected == "blocked" else 0,
                 "b_rebound_addr": "192.0.2.10:40001",
                 "b_final_addr": "192.0.2.10:40003"})
    return "\n".join(json.dumps(row) for row in rows)


class RouteProbeContractTests(unittest.TestCase):
    def test_image_identity_includes_source_digest(self):
        response = lambda value: SimpleNamespace(stdout=value)
        with (mock.patch.object(probe.subprocess, "run", return_value=response("base\n")),
              mock.patch.object(probe.e2e, "e2e_source_digest", return_value="current"),
              mock.patch.object(probe.e2e, "docker", side_effect=[response("base\n"),
                                                               response("stale\n")])):
            with self.assertRaisesRegex(RuntimeError, "source digest"):
                probe.image_revision("probe:image")

    def test_control_and_baseline_red_outcomes(self):
        for cid_mode, expected in (("mutated", "success"), ("old-a", "blocked"),
                                   ("old-a", "success")):
            with self.subTest(cid_mode=cid_mode, expected=expected):
                result = probe.check_events(transcript(cid_mode, expected), cid_mode, expected)
                self.assertEqual(result["final_reachable"], expected == "success")

    def test_missing_causal_events_and_wrong_address_fail(self):
        baseline = transcript("old-a", "blocked")
        with self.assertRaises(RuntimeError):
            probe.check_events(baseline.replace('"event": "a_canceled"',
                                                '"event": "other"'), "old-a", "blocked")
        with self.assertRaises(RuntimeError):
            probe.check_events(baseline.replace('"addr": "192.0.2.10:40001"',
                                                '"addr": "192.0.2.10:40009"'),
                               "old-a", "blocked")

    def test_old_cid_must_consume_slot_and_blocked_case_must_reject(self):
        baseline = transcript("old-a", "blocked")
        with self.assertRaises(RuntimeError):
            probe.check_events(baseline.replace('"opened": 2}', '"opened": 1}', 1),
                               "old-a", "blocked")
        with self.assertRaises(RuntimeError):
            probe.check_events(baseline.replace('"rejected": 1', '"rejected": 0'),
                               "old-a", "blocked")

    def test_failure_summary_reports_counters_without_cids(self):
        output = transcript("mutated", "success")
        output += '\n' + json.dumps({"event": "error",
                                    "message": "CID 00112233445566778899aabbccddeeff failed"})
        outcome, errors = probe.failure_summary(output)
        self.assertEqual(outcome["opened"], 2)
        self.assertEqual(outcome["final_reachable"], True)
        self.assertEqual(errors, ["CID [CID] failed"])


if __name__ == "__main__":
    unittest.main()
