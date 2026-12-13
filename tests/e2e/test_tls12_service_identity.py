"""Checks that the focused identity runner cannot pass a false positive."""

import json
import unittest

import e2e
import tls12_service_identity as service_identity


def event(**fields):
    return json.dumps(fields) + "\n"


def success(case):
    client_fields = {
        "event": "connection",
        "role": "client",
        "version": case.version,
        "suite": case.suite,
        "peer_certificates": case.peer_certificates,
        "service_identity_matched": case.matched_identity,
        "sent": e2e.MESSAGE,
        "received": e2e.MESSAGE[::-1],
    }
    if case.io is not None:
        client_fields["io"] = case.io
    if case.authentication == "psk":
        client_fields["external_psk_identity"] = e2e.TLS12_PSK_IDENTITY
    server_fields = {
        "event": "connection", "role": "server", "received": e2e.MESSAGE,
        "srp_username": "alice", "pwd_username": "alice",
    }
    return (
        e2e.Container("client", 0, event(**client_fields)),
        e2e.Container("server", 0, event(**server_fields)),
    )


class ServiceIdentityRunnerTest(unittest.TestCase):
    def test_cases_cover_all_selected_paths_and_controls(self):
        cases = service_identity.cases()
        names = [case.name for case in cases]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(cases), 14)
        for mode in ("buffered", "tokio", "unbuffered", "dtls"):
            self.assertIn(f"psk-{mode}-control", names)
            self.assertIn(f"psk-{mode}-explicit", names)
        for mode in ("srp", "pwd"):
            self.assertIn(f"{mode}-control", names)
            self.assertIn(f"{mode}-explicit", names)
        self.assertIn("srp-rsa-matching-identity", names)
        self.assertIn("srp-rsa-wrong-identity", names)
        tcp = next(case for case in cases if case.name == "psk-buffered-explicit")
        udp = next(case for case in cases if case.name == "psk-dtls-explicit")
        self.assertNotIn("-u", service_identity.observer_command(tcp)[-1])
        self.assertIn("-w 12", service_identity.observer_command(tcp)[-1])
        self.assertIn("nc -u -l", service_identity.observer_command(udp)[-1])
        self.assertIn("-w 3", service_identity.observer_command(udp)[-1])

    def test_positive_requires_both_peers_to_exchange_data_and_authenticate(self):
        for name in ("psk-buffered-control", "srp-control", "pwd-control",
                     "srp-rsa-matching-identity"):
            case = next(case for case in service_identity.cases() if case.name == name)
            client, server = success(case)
            self.assertEqual(service_identity.problems(case, client, server), [], name)
            server.stdout = ""
            self.assertIn("one connection event", service_identity.problems(case, client, server)[0])

    def test_negative_requires_the_identity_error_and_no_application_event(self):
        case = next(case for case in service_identity.cases()
                    if case.name == "psk-buffered-explicit")
        client = e2e.Container("client", 1, event(event="error", message=case.refused_for))
        server = e2e.Container("server", 0, f"{service_identity.OBSERVER_READY}\n0\n")
        self.assertEqual(service_identity.problems(case, client, server), [])
        server.stdout = f"{service_identity.OBSERVER_READY}\n4\n"
        self.assertIn("zero TLS/DTLS bytes", " ".join(service_identity.problems(case, client, server)))
        server.stdout = f"{service_identity.OBSERVER_READY}\n0\n"
        client.stdout = event(event="error", message="connection refused")
        self.assertIn("required identity error", " ".join(service_identity.problems(case, client, server)))
        client.stdout = event(event="error", message=case.refused_for) + success(case)[0].stdout
        self.assertIn("client accepted", " ".join(service_identity.problems(case, client, server)))

    def test_udp_observer_accepts_only_a_bounded_zero_byte_timeout(self):
        case = next(case for case in service_identity.cases()
                    if case.name == "psk-dtls-explicit")
        client = e2e.Container("client", 1, event(event="error", message=case.refused_for))
        server = e2e.Container(
            "server", 1, f"{service_identity.OBSERVER_READY}\n0\n", "nc: timeout\n"
        )
        self.assertEqual(service_identity.problems(case, client, server), [])
        server.stderr = "nc: failed to bind\n"
        self.assertIn("observer did not exit", " ".join(service_identity.problems(case, client, server)))


if __name__ == "__main__":
    unittest.main()
