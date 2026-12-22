"""The Docker verdict must reject a skipped revocation or CT check."""

import json
import unittest

import ct_revocation as ct
import e2e


class CtRevocationVerdictTest(unittest.TestCase):
    def client(self, exit_code, **fields):
        return e2e.Container("fixture", exit_code, json.dumps({
            "event": "connection", "sent": ct.MESSAGE, "received": ct.REPLY,
            "version": "TLSv1_3", "io": None,
            "peer_certificates": 2, "revocation": "Good",
            "transparency": "scts=2,logs=2,inclusion=0", **fields,
        }))

    def test_good_requires_both_statuses_and_exchange(self):
        case = next(c for c in ct.CASES if c.name == "combined-good")
        ct.check(case, self.client(0))
        for fields in ({"revocation": "none"}, {"transparency": "none"},
                       {"received": "wrong"}, {"peer_certificates": 1},
                       {"version": "TLSv1_2"}, {"io": "async"}):
            with self.subTest(fields=fields), self.assertRaises(RuntimeError):
                ct.check(case, self.client(0, **fields))

    def test_refusal_rejects_successful_handshake(self):
        case = next(c for c in ct.CASES if c.name == "combined-revoked")
        with self.assertRaises(RuntimeError):
            ct.check(case, self.client(0))
        with self.assertRaises(RuntimeError):
            ct.check(case, e2e.Container("fixture", None,
                                         '{"event":"error","message":"Revoked"}'))
        ct.check(case, e2e.Container("fixture", 1,
                                     '{"event":"error","message":"Revoked"}'))


if __name__ == "__main__":
    unittest.main()
