"""Docker-free regression checks for the DTLS runner's interop gates."""

import contextlib
import io
import json
import unittest
from unittest import mock

import dtls
import dtls_srtp
from e2e import ARCHES, Container, Run


OPENSSL_SUCCESS = (
    "verified DTLSv1.2, ECDHE-ECDSA-AES128-GCM-SHA256, EMS, mTLS, "
    "full handshake, payloads and close_notify"
)


def srtp_parts(profile=dtls_srtp.SRTP_PROFILE):
    """Distinct, well-formed keys and salts of `profile` (AES-GCM lengths for
    a profile the runner does not know), in RFC 5764 §4.2 order."""
    key, salt = dtls_srtp.LENGTHS.get(profile, (16, 12))
    return dict(zip(dtls_srtp.PARTS, ("a1" * key, "a2" * key, "a3" * salt, "a4" * salt)))


def srtp_record(profile=dtls_srtp.SRTP_PROFILE):
    """browntls's DTLS-SRTP fields of a connection record."""
    parts = srtp_parts(profile)
    return {"srtp_profile": profile, "srtp_keying_material": "".join(parts.values()),
            **{f"srtp_{name}": value for name, value in parts.items()}}


SRTP_KEYS = srtp_record()["srtp_keying_material"]


def srtp_event(role, profile=dtls_srtp.SRTP_PROFILE, keys=None, **changes):
    """The peer's DTLS-SRTP report, as openssl-dtls and wolfssl-dtls print it;
    `keys` replaces the material and `changes` single parts."""
    parts = srtp_parts(profile)
    material = "".join(parts.values()) if keys is None else keys
    return json.dumps({"event": "srtp", "role": role, "profile": profile,
                       "keying_material": material, **parts, **changes}) + "\n"


class DtlsTest(unittest.TestCase):
    def run_exchange(self, role="client", versions=("1.2",), peer="openssl",
                     fields=None, brown_exit=0, peer_exit=0, marker=None, ready=True,
                     copies=1, group=None, mode=None, srtp=None, peer_lines=None):
        suite = (dtls.PION_SUITE if peer == "pion" else
                 dtls.CID_SUITE if peer == "wolfssl-cid" else
                 dtls.PQC_SUITE if peer == "wolfssl-pqc" else dtls.SUITES[peer])
        runner = Run(ARCHES["amd64"], suite, "brown:test")
        runner.start_server = mock.Mock()
        runner.wait_for_log = mock.Mock(return_value=ready)
        runner.run_client = mock.Mock()
        runner.finish_server = mock.Mock()
        server = role == "server"
        record = {
            "event": "connection", "role": role,
            "version": "DTLSv1_2" if peer == "openssl" or versions == ("1.2",) else "DTLSv1_3",
            "suite": dtls.TLS12_SUITE,
            "handshake": "FullWithHelloRetryRequest" if group else "Full",
            "peer_certificates": 1, "closed": True,
            "sent": dtls.REPLY if server else dtls.REQUEST,
            "received": dtls.REQUEST if server else dtls.REPLY,
        }
        if group is not None:
            record["group"] = group
        if srtp:
            record.update(srtp_record(srtp))
        record.update(fields or {})
        brown = Container("brown", brown_exit, (json.dumps(record) + "\n") * copies, "")
        oracle = Container("peer", peer_exit, marker if marker is not None else (
            OPENSSL_SUCCESS if peer == "openssl" else
            (f"verified DTLSv1.3, {group}, mTLS, full handshake, payloads and close_notify"
             if peer == "wolfssl-pqc" else
            (f"verified DTLSv1.{versions[0][-1]}, bidirectional CID, mTLS, "
             "full handshake, payloads and close_notify") if peer == "wolfssl-cid" else
            "verified DTLSv1.3, payloads and close_notify")
        ), "")
        if srtp or peer_lines is not None:
            peer_role = "client" if server else "server"
            extra = srtp_event(peer_role, srtp) if peer_lines is None else peer_lines
            oracle = Container("peer", peer_exit, extra + oracle.stdout, "")
        runner.run_client.return_value = oracle if server else brown
        runner.finish_server.return_value = brown if server else oracle
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            passed = dtls.exchange(runner, role, versions, group=group, mode=mode,
                                   srtp=srtp)
        return passed, runner

    def run_feature(self, role, feature, fields=None, marker=None, peer_exit=0, copies=1,
                    at=None, peer_lines=None):
        """Runs a feature case; fields override every connection, or only the
        connection with index at."""
        runner = Run(ARCHES["amd64"], dtls.FEATURE_SUITE, "brown:test")
        runner.start_server = mock.Mock()
        runner.wait_for_log = mock.Mock(return_value=True)
        runner.run_client = mock.Mock()
        runner.finish_server = mock.Mock()
        server = role == "server"
        base = {
            "event": "connection", "role": role, "version": "DTLSv1_3",
            "handshake": "FullWithHelloRetryRequest", "peer_certificates": 1, "closed": True,
            "sent": dtls.REPLY if server else dtls.REQUEST,
            "received": dtls.REQUEST if server else dtls.REPLY,
        }
        # A peer check compares with the peer's own report (DTLS-SRTP).
        checked = dtls.FEATURES[feature].peer_check is not None
        if checked:
            base.update(srtp_record())
        if peer_lines is None:
            peer_lines = srtp_event("client" if server else "server") if checked else ""
        lines = "".join(
            json.dumps({**base, **expected, **(fields or {} if at in (None, index) else {})})
            + "\n"
            for index, expected in enumerate(dtls.FEATURES[feature].records[role]))
        brown = Container("brown", 0, lines * copies, "")
        oracle = Container("peer", peer_exit, peer_lines + (dtls.FEATURES[feature].marker[role]
                           if marker is None else marker), "")
        runner.run_client.return_value = oracle if server else brown
        runner.finish_server.return_value = brown if server else oracle
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            passed = dtls.feature_exchange(runner, role, feature)
        return passed, runner

    def test_dtls13_features_run_both_roles_with_evidence_from_both_sides(self):
        self.assertEqual(dtls.FEATURE_CASES, (
            ("post-handshake-auth", "client"), ("post-handshake-auth", "server"),
            ("ech-grease", "client"), ("ech-grease", "server"),
            ("early-data", "client"), ("early-data", "server"),
            ("key-update", "client"), ("key-update", "server"),
            ("key-update-tokio", "client"), ("key-update-tokio", "server"),
            ("srtp", "client"), ("srtp", "server"),
        ))
        for feature, role in dtls.FEATURE_CASES:
            with self.subTest(feature=feature, role=role):
                passed, runner = self.run_feature(role, feature)
                self.assertTrue(passed)
                server = runner.start_server.call_args.args
                client = runner.run_client.call_args.args
                brown, peer = (server, client) if role == "server" else (client, server)
                self.assertEqual((brown[0], peer[0]), (runner.image, runner.peer))
                self.assertEqual(peer[1], ["wolfssl-dtls",
                                           "client" if role == "server" else "server",
                                           dtls.SERVER_NAME, dtls.PORT,
                                           *dtls.FEATURES[feature].peer])
                command = brown[1]
                self.assertEqual(command[0], f"dtls-{role}")
                self.assertEqual(command[command.index("--tls") + 1], "1.3")
                self.assertEqual(command.count("--tls"), 1)
                for option in dtls.FEATURES[feature].browntls[role]:
                    self.assertIn(option, command)
                # Mutual authentication: a verifier on the server, a
                # certificate on the client (needed to answer the request).
                self.assertIn("--client-ca" if role == "server" else "--cert", command)
                keys = {key for record in dtls.FEATURES[feature].records[role]
                        for key in record}
                for fields in ({key: None for key in keys}, {"version": "DTLSv1_2"},
                               {"handshake": "Resumed"}, {"peer_certificates": 0},
                               {"closed": False}, {"received": "wrong"}, {"role": "wrong"}):
                    self.assertFalse(self.run_feature(role, feature, fields=fields)[0])
                for overrides in ({"marker": ""}, {"peer_exit": 1}, {"copies": 0},
                                  {"copies": 2},
                                  {"marker": "verified DTLSv1.3, payloads and close_notify"}):
                    self.assertFalse(self.run_feature(role, feature, **overrides)[0])

    def test_feature_cases_need_their_own_evidence(self):
        pha, grease = dtls.FEATURES["post-handshake-auth"], dtls.FEATURES["ech-grease"]
        self.assertEqual(pha.records["server"], ({"post_handshake_auth": "Authenticated"},))
        self.assertEqual(pha.records["client"], ({"post_handshake_auth_responses": 1},))
        self.assertEqual(grease.records["server"],
                         ({"ech": "Rejected", "server_name": dtls.SERVER_NAME},))
        self.assertIn(f"{dtls.ECH_DIR}/ech-key", grease.browntls["server"])
        for role in ("client", "server"):
            with self.subTest(role=role):
                # The other feature's success line is not evidence.
                self.assertFalse(self.run_feature(role, "post-handshake-auth",
                                                  marker=grease.marker[role])[0])
                self.assertFalse(self.run_feature(role, "ech-grease",
                                                  marker=pha.marker[role])[0])
                self.assertFalse(self.run_feature(
                    role, "post-handshake-auth",
                    fields={"post_handshake_auth": "Declined",
                            "post_handshake_auth_responses": 0})[0])

    def test_early_data_needs_a_resumed_accepted_second_connection(self):
        early = dtls.FEATURES["early-data"]
        self.assertEqual(early.peer, ("--early-data",))
        self.assertEqual(early.browntls["client"], ("--early-data", "--connections", "2"))
        self.assertEqual(early.browntls["server"], ("--early-data", "--accept", "2"))
        for role in ("client", "server"):
            with self.subTest(role=role):
                self.assertTrue(self.run_feature(role, "early-data")[0])
                # The first connection is a full handshake; the second one
                # resumes without a HelloRetryRequest and accepts 0-RTT data.
                for at, fields in ((0, {"handshake": "Resumed"}),
                                   (1, {"handshake": "FullWithHelloRetryRequest"}),
                                   (1, {"handshake": "ResumedWithHelloRetryRequest"}),
                                   (1, {"early_data_accepted": False}),
                                   (1, {"index": 0}), (1, {"received": "wrong"})):
                    self.assertFalse(self.run_feature(role, "early-data", fields=fields,
                                                      at=at)[0])
                self.assertFalse(self.run_feature(
                    role, "early-data", marker="verified DTLSv1.3, payloads and close_notify")[0])
        self.assertFalse(self.run_feature("client", "early-data", fields={"early_data_sent": 0},
                                          at=1)[0])
        self.assertFalse(self.run_feature("server", "early-data", fields={"early_data": None},
                                          at=1)[0])
        # The success line of the other direction is not evidence.
        self.assertFalse(self.run_feature("client", "early-data",
                                          marker=early.marker["server"])[0])
        self.assertFalse(self.run_feature("server", "early-data",
                                          marker=early.marker["client"])[0])

    def test_key_update_needs_the_update_and_its_adapter(self):
        for feature, io in (("key-update", None), ("key-update-tokio", "tokio-dtls")):
            for role in ("client", "server"):
                with self.subTest(feature=feature, role=role):
                    self.assertEqual(dtls.FEATURES[feature].peer, ("--key-update",))
                    self.assertTrue(self.run_feature(role, feature)[0])
                    self.assertFalse(self.run_feature(role, feature,
                                                      fields={"key_update": False})[0])
                    if io is not None:
                        self.assertFalse(self.run_feature(role, feature,
                                                          fields={"io": None})[0])
                    # wolfSSL saw no update: it exits with an error instead.
                    self.assertFalse(self.run_feature(
                        role, feature, peer_exit=1,
                        marker="expected a KeyUpdate from the peer")[0])

    def test_feature_suite_is_explicit_and_generates_ech_keys(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image") as build, \
             mock.patch.object(dtls, "feature_exchange", return_value=True) as exchange, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite",
                                     "wolfssl-features"]):
            self.assertEqual(dtls.main(), 0)
            factory.assert_called_once_with(ARCHES["amd64"], dtls.FEATURE_SUITE, mock.ANY)
            build.assert_called_once_with("wolfssl")
            runner = factory.return_value
            runner.generate_pki.assert_called_once_with(dtls.SERVER_NAME)
            runner.generate_ech_keys.assert_called_once_with()
            self.assertEqual(exchange.call_args_list, [
                mock.call(runner, role, feature) for feature, role in dtls.FEATURE_CASES
            ])
        outcomes = [True, False] + [True] * (len(dtls.FEATURE_CASES) - 2)
        with mock.patch.object(dtls, "Run"), \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image"), \
             mock.patch.object(dtls, "feature_exchange", side_effect=outcomes), \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite",
                                     "wolfssl-features"]):
            self.assertEqual(dtls.main(), 1)

    def test_both_openssl_roles_and_explicit_mixed_versions(self):
        for versions in dtls.version_sets(dtls.SUITES["openssl"]):
            for role in ("client", "server"):
                with self.subTest(role=role, versions=versions):
                    passed, runner = self.run_exchange(role, versions)
                    self.assertTrue(passed)
                    server = runner.start_server.call_args.args
                    client = runner.run_client.call_args.args
                    brown, peer = (server, client) if role == "server" else (client, server)
                    self.assertEqual(brown[0], runner.image)
                    self.assertEqual(peer[0], runner.peer)
                    self.assertEqual(peer[1][0], "openssl-dtls")
                    command = brown[1]
                    offered = [command[i + 1] for i, flag in enumerate(command) if flag == "--tls"]
                    self.assertEqual(offered, list(versions))
                    self.assertIn(dtls.TLS12_SUITE, command)
                    self.assertEqual("TLS13_AES_128_GCM_SHA256" in command, "1.3" in versions)
                    self.assertIn(f"{dtls.PKI}/ca.pem", command)
                    self.assertIn(f"{dtls.PKI}/{role}.pem", command)
                    self.assertIn(f"{dtls.PKI}/{role}.key", command)
                    self.assertIn("--client-ca" if role == "server" else "--ca", command)
                    if role == "client":
                        self.assertIn("--server-name", command)
                        self.assertIn(dtls.SERVER_NAME, command)

    def test_wolfssl_roles_still_select_dtls13(self):
        self.assertEqual(dtls.version_sets(dtls.SUITES["wolfssl"]), (("1.3",),))
        for role in ("client", "server"):
            self.assertTrue(self.run_exchange(role, ("1.3",), "wolfssl")[0])

    def test_rfc10024_groups_are_forced_and_verified_in_both_roles(self):
        for group in dtls.PQC_GROUPS:
            for role in ("client", "server"):
                with self.subTest(group=group, role=role):
                    passed, runner = self.run_exchange(role, ("1.3",), "wolfssl-pqc",
                                                       group=group)
                    self.assertTrue(passed)
                    brown_command = (runner.run_client.call_args.args[1]
                                     if role == "client" else
                                     runner.start_server.call_args.args[1])
                    peer_command = (runner.start_server.call_args.args[1]
                                    if role == "client" else
                                    runner.run_client.call_args.args[1])
                    self.assertIn("--group", brown_command)
                    self.assertEqual(brown_command[brown_command.index("--group") + 1], group)
                    self.assertEqual(peer_command[-2:], ["--group", group])
                    for overrides in (
                        {"fields": {"group": "X25519"}},
                        {"fields": {"handshake": "Full"}},
                        {"fields": {"peer_certificates": 0}},
                        {"fields": {"received": "wrong"}},
                        {"peer_exit": 1},
                    ):
                        self.assertFalse(self.run_exchange(role, ("1.3",), "wolfssl-pqc",
                                                           group=group, **overrides)[0])

    def test_opt_in_cid_versions_roles_and_evidence(self):
        self.assertEqual(dtls.version_sets(dtls.CID_SUITE), (("1.2",), ("1.3",)))
        for versions in dtls.version_sets(dtls.CID_SUITE):
            for role in ("client", "server"):
                with self.subTest(versions=versions, role=role):
                    passed, runner = self.run_exchange(role, versions, "wolfssl-cid")
                    self.assertTrue(passed)
                    server = runner.start_server.call_args.args[1]
                    client = runner.run_client.call_args.args[1]
                    brown, peer = (server, client) if role == "server" else (client, server)
                    self.assertIn("--dtls-cid", brown)
                    self.assertEqual(peer[-2:], ["--cid", versions[0]])
                    for kwargs in ({"marker": "verified DTLSv1.3, payloads and close_notify"},
                                   {"fields": {"peer_certificates": 0}},
                                   {"fields": {"closed": False}},
                                   {"fields": {"handshake": "Resumed"}},
                                   {"fields": {"received": "wrong"}},
                                   {"peer_exit": 1}):
                        self.assertFalse(self.run_exchange(role, versions, "wolfssl-cid",
                                                           **kwargs)[0])

    def test_pion_migration_requires_evidence_from_both_sides(self):
        for role, version, mode in dtls.PION_CASES:
            server = role == "server"
            side = "peer" if server else "local"
            peer = {"event": "migration", "role": "client" if server else "server",
                    "version": version, "before": "0.0.0.0:5555", "after": "0.0.0.0:5556"}
            brown = {"rrc": True, "bidirectional_cid": True, "mode": mode,
                     f"initial_{side}": "10.0.0.1:5555", f"rebound_{side}": "10.0.0.1:5556",
                     "rebind_received": dtls.REBIND if server else dtls.REBIND[::-1],
                     "rebind_sent": dtls.REBIND[::-1] if server else dtls.REBIND}
            brown.update({"handle": "1"} if server else {"old_socket_dropped": True})
            with self.subTest(role=role, version=version, mode=mode):
                args = (role, (version,), "pion")
                passed, runner = self.run_exchange(*args, fields=brown, marker=json.dumps(peer),
                                                   mode=mode)
                self.assertTrue(passed)
                listener = runner.start_server.call_args.args[1]
                client = runner.run_client.call_args.args[1]
                cmd, oracle = (listener, client) if server else (client, listener)
                self.assertEqual(cmd[cmd.index("--dtls-rebind") + 1], mode)
                self.assertEqual(oracle, ["pion-dtls", peer["role"], dtls.SERVER_NAME,
                                          dtls.PORT, version])
                for change in ({"rrc": False}, {"bidirectional_cid": False}, {"mode": "unknown"},
                               {"rebind_sent": ""},
                               {f"rebound_{side}": "10.0.0.1:5555"}, {"peer_certificates": 0}):
                    self.assertFalse(self.run_exchange(*args, fields=brown | change,
                                                       marker=json.dumps(peer), mode=mode)[0])
                for change in ({"event": "listening"}, {"role": role}, {"version": "TLS"},
                               {"before": peer["after"]}, {"after": "invalid:65539"},
                               {"after": "10.0.0.2:5556"}):
                    self.assertFalse(self.run_exchange(*args, fields=brown,
                                                       marker=json.dumps(peer | change),
                                                       mode=mode)[0])

    def test_pion_suite_runs_only_supported_cases(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image") as build, \
             mock.patch.object(dtls, "exchange", return_value=True) as exchange, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite", "pion"]):
            self.assertEqual(dtls.main(), 0)
            build.assert_called_once_with("pion")
            self.assertEqual(exchange.call_args_list, [
                mock.call(factory.return_value, "client", ("1.2",), mode="basic"),
                mock.call(factory.return_value, "client", ("1.3",), mode="basic"),
                mock.call(factory.return_value, "server", ("1.3",), mode="basic"),
                mock.call(factory.return_value, "server", ("1.3",), mode="enhanced"),
            ])

    def test_cid_is_explicitly_selected(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image"), \
             mock.patch.object(dtls, "exchange", return_value=True) as exchange, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite", "wolfssl-cid"]):
            self.assertEqual(dtls.main(), 0)
            factory.assert_called_once_with(ARCHES["amd64"], dtls.CID_SUITE, mock.ANY)
            self.assertEqual(exchange.call_count, 4)

    def test_rfc10024_suite_is_explicit_and_runs_all_groups_in_both_roles(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image") as build, \
             mock.patch.object(dtls, "exchange", return_value=True) as exchange, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite", "wolfssl-pqc"]):
            self.assertEqual(dtls.main(), 0)
            factory.assert_called_once_with(ARCHES["amd64"], dtls.PQC_SUITE, mock.ANY)
            build.assert_called_once_with("wolfssl")
            self.assertEqual(exchange.call_args_list, [
                mock.call(factory.return_value, role, ("1.3",), group=group)
                for group in dtls.PQC_GROUPS
                for role in ("client", "server")
            ])

    def test_refuses_missing_or_wrong_evidence_in_either_role(self):
        for role in ("client", "server"):
            for fields in (
                {"version": "DTLSv1_3"}, {"suite": "TLS13_AES_128_GCM_SHA256"},
                {"peer_certificates": 0}, {"handshake": "Resumed"},
                {"closed": False}, {"received": "wrong"}, {"sent": "wrong"},
                {"role": "wrong"},
            ):
                with self.subTest(role=role, fields=fields):
                    self.assertFalse(self.run_exchange(role, fields=fields)[0])
            for overrides in (
                {"brown_exit": 1}, {"peer_exit": 1}, {"copies": 0}, {"copies": 2},
                {"marker": "verified DTLSv1.3, payloads and close_notify"},
                {"marker": ""}, {"ready": False},
            ):
                with self.subTest(role=role, overrides=overrides):
                    passed, runner = self.run_exchange(role, **overrides)
                    self.assertFalse(passed)
                    if overrides.get("ready") is False:
                        runner.run_client.assert_not_called()
                        runner.finish_server.assert_called_once()

    def test_default_runs_all_six_exchanges_and_keeps_failure(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image") as build, \
             mock.patch.object(dtls, "exchange", side_effect=[False, True, True, True, True, True]) as exchange, \
             mock.patch.object(dtls, "feature_exchange") as features, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64"]):
            runner = factory.return_value
            self.assertEqual(dtls.main(), 1)
            self.assertEqual(build.call_args_list, [mock.call("wolfssl"), mock.call("openssl-dtls")])
            self.assertEqual(exchange.call_count, 6)
            self.assertEqual(exchange.call_args_list, [
                mock.call(runner, role, versions)
                for versions in (("1.3",), ("1.2",), ("1.2", "1.3"))
                for role in ("client", "server")
            ])
            self.assertEqual(runner.generate_pki.call_args_list,
                             [mock.call(dtls.SERVER_NAME), mock.call(dtls.SERVER_NAME)])
            self.assertEqual(runner.__exit__.call_count, 2)
            features.assert_not_called()
            runner.generate_ech_keys.assert_not_called()

    def test_openssl_only_reuses_image_when_requested(self):
        with mock.patch.object(dtls, "Run") as factory, \
             mock.patch.object(dtls, "image_exists", return_value=True), \
             mock.patch.object(dtls, "build_peer_image") as build, \
             mock.patch.object(dtls, "exchange", return_value=True) as exchange, \
             mock.patch("sys.argv", ["dtls.py", "--arch", "amd64", "--suite", "openssl",
                                     "--skip-peer-build"]):
            self.assertEqual(dtls.main(), 0)
            build.assert_not_called()
            factory.assert_called_once_with(ARCHES["amd64"], dtls.SUITES["openssl"], mock.ANY)
            self.assertEqual(exchange.call_count, 4)


class DtlsSrtpTest(DtlsTest):
    """DTLS-SRTP (RFC 5764): both sides must report the same profile, keys
    and their parts."""

    def wrong_reports(self, peer_role, profile=dtls_srtp.SRTP_PROFILE):
        good = srtp_event(peer_role, profile)
        key, salt = dtls_srtp.LENGTHS[profile]
        material = "".join(srtp_parts(profile).values())
        other = next(p for p in dtls_srtp.LENGTHS if p != profile)
        return (
            "",  # no report
            good + good,  # two reports
            srtp_event("client" if peer_role == "server" else "server", profile),  # wrong role
            srtp_event(peer_role, "SRTP_AES128_CM_SHA1_80"),  # OpenSSL's name
            srtp_event(peer_role, other),  # another profile
            srtp_event(peer_role, profile, keys="b6" * (2 * (key + salt))),  # different keys
            srtp_event(peer_role, profile, keys=material + "a5"),  # wrong length
            srtp_event(peer_role, profile, keys=material.upper()),  # not lower-case hex
            srtp_event(peer_role, profile, keys=None, keying_material=None),
            # Parts that are swapped, missing, malformed or not the material.
            srtp_event(peer_role, profile, client_write_master_key="a2" * key,
                       server_write_master_key="a1" * key),
            srtp_event(peer_role, profile, client_write_master_salt=None),
            srtp_event(peer_role, profile, server_write_master_salt="a4" * (salt + 1)),
            srtp_event(peer_role, profile, client_write_master_key="b6" * key),
        )

    def test_srtp_matches_needs_one_agreeing_report(self):
        for profile in dtls_srtp.LENGTHS:
            record = srtp_record(profile)
            with self.subTest(profile=profile):
                self.assertTrue(dtls_srtp.srtp_matches(
                    [record], srtp_event("server", profile), "server", profile))
            for report in self.wrong_reports("server", profile):
                with self.subTest(profile=profile, report=report):
                    self.assertFalse(dtls_srtp.srtp_matches([record], report, "server", profile))
            part = "srtp_server_write_master_key"
            for records in ([], [record, record], [{**record, "srtp_profile": "none"}],
                            [{**record, "srtp_keying_material": "b6" * 56}],
                            [{**record, part: "b6" * 16}],
                            [{key: value for key, value in record.items() if key != part}],
                            [{"srtp_profile": profile}]):
                with self.subTest(profile=profile, records=records):
                    self.assertFalse(dtls_srtp.srtp_matches(
                        records, srtp_event("server", profile), "server", profile))
        self.assertEqual(dtls_srtp.material_hex(dtls_srtp.SRTP_PROFILE), 112)
        self.assertEqual(dtls_srtp.material_hex(dtls_srtp.CM80_PROFILE), 120)
        self.assertEqual(dtls_srtp.BROWNTLS_SRTP.split(","),
                         ["SRTP_AES128_CM_HMAC_SHA1_80", "SRTP_AEAD_AES_128_GCM"])
        self.assertEqual(set(dtls_srtp.OPENSSL_MODES), set(dtls_srtp.LENGTHS))

    def test_openssl_srtp_runs_both_roles_and_profiles_with_keys_from_both_sides(self):
        for profile, mode in dtls_srtp.OPENSSL_MODES.items():
            for role in ("client", "server"):
                with self.subTest(profile=profile, role=role):
                    passed, runner = self.run_exchange(role, srtp=profile)
                    self.assertTrue(passed)
                    server = runner.start_server.call_args.args[1]
                    client = runner.run_client.call_args.args[1]
                    brown, peer = (server, client) if role == "server" else (client, server)
                    self.assertEqual(peer, ["openssl-dtls",
                                            "client" if role == "server" else "server",
                                            dtls.SERVER_NAME, dtls.PORT, mode])
                    self.assertEqual(brown[-2:], ["--srtp", dtls_srtp.BROWNTLS_SRTP])
                    self.assertEqual(brown[brown.index("--tls") + 1], "1.2")
                    peer_role = "client" if role == "server" else "server"
                    for report in self.wrong_reports(peer_role, profile):
                        self.assertFalse(
                            self.run_exchange(role, srtp=profile, peer_lines=report)[0])
                    for fields in ({"srtp_profile": "none"}, {"srtp_keying_material": None},
                                   {"srtp_keying_material": "b6" * 56},
                                   {"srtp_client_write_master_salt": None}):
                        self.assertFalse(self.run_exchange(role, srtp=profile, fields=fields)[0])
                    # The usual evidence still counts.
                    self.assertFalse(self.run_exchange(role, srtp=profile, marker="")[0])
                    self.assertFalse(self.run_exchange(role, srtp=profile, peer_exit=1)[0])

    def test_openssl_srtp_is_dtls12_openssl_only(self):
        for args, kwargs in ((("client", ("1.3",)), {}), (("client", ("1.2", "1.3")), {}),
                             (("client", ("1.3",), "wolfssl"), {})):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    self.run_exchange(*args, srtp=dtls_srtp.SRTP_PROFILE, **kwargs)
        # Only the profiles the OpenSSL peer has a mode for.
        with self.assertRaises(ValueError):
            self.run_exchange("client", srtp="SRTP_AEAD_AES_256_GCM")

    def test_wolfssl_srtp_feature_compares_keys(self):
        feature = dtls.FEATURES["srtp"]
        self.assertEqual(feature.peer, ("--srtp",))
        for role in ("client", "server"):
            with self.subTest(role=role):
                self.assertEqual(feature.browntls[role], ("--srtp", dtls_srtp.BROWNTLS_SRTP))
                self.assertTrue(self.run_feature(role, "srtp")[0])
                peer_role = "client" if role == "server" else "server"
                for report in self.wrong_reports(peer_role):
                    self.assertFalse(self.run_feature(role, "srtp", peer_lines=report)[0])
                self.assertFalse(self.run_feature(
                    role, "srtp", fields={"srtp_keying_material": "b6" * 56})[0])
                self.assertFalse(self.run_feature(
                    role, "srtp", fields={"srtp_server_write_master_key": "b6" * 16})[0])

    def test_srtp_flag_runs_only_the_four_openssl_cases(self):
        calls = []

        def exchange(run, role, versions, mechanism=None, srtp=None):
            calls.append((run.suite, role, versions, mechanism, srtp))
            return True

        class Runner:
            def __init__(self, arch, suite, image):
                self.suite, self.peer = suite, "peer"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def generate_pki(self, name):
                pass

        argv = ["dtls.py", "--arch", "amd64", "--suite", "openssl", "--srtp", "--skip-peer-build"]
        with mock.patch("sys.argv", argv), mock.patch.object(dtls, "image_exists", return_value=True), \
                mock.patch.object(dtls, "Run", Runner), mock.patch.object(dtls, "exchange", exchange):
            self.assertEqual(dtls.main(), 0)
        self.assertEqual(calls, [(dtls.SUITES["openssl"], role, ("1.2",), None, profile)
                                 for profile in dtls_srtp.OPENSSL_MODES
                                 for role in ("client", "server")])
        for argv in (["dtls.py", "--arch", "amd64", "--suite", "wolfssl", "--srtp"],
                     ["dtls.py", "--arch", "amd64", "--suite", "openssl", "--srtp",
                      "--resumption"]):
            with self.subTest(argv=argv), mock.patch("sys.argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                dtls.main()


    def run_cbc(self, role, peer, case, fields=None, marker=None, peer_exit=0, copies=1):
        """Runs one CBC_CASES case against the OpenSSL or Mbed TLS suite."""
        suite = dtls.MBEDTLS_SUITE if peer == "mbedtls" else dtls.SUITES["openssl"]
        runner = Run(ARCHES["amd64"], suite, "brown:test")
        runner.start_server = mock.Mock()
        runner.wait_for_log = mock.Mock(return_value=True)
        runner.run_client = mock.Mock()
        runner.finish_server = mock.Mock()
        server = role == "server"
        _, browntls_suite, cid = case
        record = {
            "event": "connection", "role": role, "version": "DTLSv1_2",
            "suite": browntls_suite, "handshake": "Full", "peer_certificates": 1,
            "closed": True, "sent": dtls.REPLY if server else dtls.REQUEST,
            "received": dtls.REQUEST if server else dtls.REPLY, **(fields or {}),
        }
        brown = Container("brown", 0, (json.dumps(record) + "\n") * copies, "")
        oracle = Container("peer", peer_exit, dtls.cbc_marker(
            suite.implementation, browntls_suite, cid) if marker is None else marker, "")
        runner.run_client.return_value = oracle if server else brown
        runner.finish_server.return_value = brown if server else oracle
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            passed = dtls.cbc_exchange(runner, role, *case)
        return passed, runner

    def test_cbc_cases_need_the_suite_etm_and_cids_from_both_sides(self):
        for peer, cases in dtls.CBC_CASES.items():
            for case in cases:
                for role in ("client", "server"):
                    with self.subTest(peer=peer, case=case, role=role):
                        passed, runner = self.run_cbc(role, peer, case)
                        self.assertTrue(passed)
                        server = runner.start_server.call_args.args[1]
                        client = runner.run_client.call_args.args[1]
                        brown, oracle = (server, client) if role == "server" else (client, server)
                        peer_arg, suite, cid = case
                        self.assertEqual(oracle, [f"{peer}-dtls",
                                                  "client" if role == "server" else "server",
                                                  dtls.SERVER_NAME, dtls.PORT, peer_arg,
                                                  *(["cid"] if cid else [])])
                        self.assertEqual(brown[brown.index("--tls") + 1], "1.2")
                        self.assertEqual(brown[brown.index("--suite") + 1], suite)
                        self.assertEqual("--dtls-cid" in brown, cid)
                        marker = dtls.cbc_marker(peer, suite, cid)
                        if "_CBC_" in suite:
                            self.assertIn(", EtM", marker)
                        self.assertEqual("bidirectional CID" in marker, cid)
                        # Another suite, a missing marker or a failing side fail.
                        self.assertFalse(self.run_cbc(
                            role, peer, case, fields={"suite": dtls.TLS12_SUITE
                                                      if "_CBC_" in suite else
                                                      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"})[0])
                        self.assertFalse(self.run_cbc(role, peer, case, marker="")[0])
                        if ", EtM" in marker:
                            self.assertFalse(self.run_cbc(
                                role, peer, case, marker=marker.replace(", EtM", ""))[0])
                        self.assertFalse(self.run_cbc(role, peer, case, peer_exit=1)[0])
                        self.assertFalse(self.run_cbc(role, peer, case, copies=2)[0])
                        self.assertFalse(self.run_cbc(
                            role, peer, case, fields={"handshake": "Resumed"})[0])
                        self.assertFalse(self.run_cbc(
                            role, peer, case, fields={"version": "DTLSv1_3"})[0])

    def test_cbc_flag_selects_the_openssl_or_mbedtls_cases(self):
        for suite_name, suite in (("openssl", dtls.SUITES["openssl"]),
                                  ("mbedtls", dtls.MBEDTLS_SUITE)):
            calls = []

            def cbc_exchange(run, role, *case):
                calls.append((run.suite, role, case))
                return True

            class Runner:
                def __init__(self, arch, suite, image):
                    self.suite, self.peer = suite, "peer"

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def generate_pki(self, name):
                    pass

            argv = ["dtls.py", "--arch", "amd64", "--suite", suite_name, "--cbc",
                    "--skip-peer-build"]
            with self.subTest(suite=suite_name), mock.patch("sys.argv", argv), \
                    mock.patch.object(dtls, "image_exists", return_value=True), \
                    mock.patch.object(dtls, "Run", Runner), \
                    mock.patch.object(dtls, "cbc_exchange", cbc_exchange):
                self.assertEqual(dtls.main(), 0)
                self.assertEqual(calls, [(suite, role, case)
                                         for case in dtls.CBC_CASES[suite.implementation]
                                         for role in ("client", "server")])
        for argv in (["dtls.py", "--arch", "amd64", "--suite", "wolfssl", "--cbc"],
                     ["dtls.py", "--arch", "amd64", "--suite", "mbedtls"],
                     ["dtls.py", "--arch", "amd64", "--suite", "openssl", "--cbc", "--srtp"],
                     ["dtls.py", "--arch", "amd64", "--suite", "openssl", "--cbc",
                      "--resumption"]):
            with self.subTest(argv=argv), mock.patch("sys.argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                dtls.main()


if __name__ == "__main__":
    unittest.main()
