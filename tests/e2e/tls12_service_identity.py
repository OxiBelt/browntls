#!/usr/bin/env python3
"""Exercise explicit TLS 1.2 service identity across Docker peers.

The password and PSK are public test data. Generated keys stay in the
run-owned PKI volume. No case prints a credential or private key.
"""

import argparse
import dataclasses
import subprocess
import time

import e2e

IMAGE = "browntls-e2e:amd64"
PASSWORD = "browntls-e2e-identity-only"
REFERENCE = "dns:other-service.example"
NO_CERTIFICATE_SUITES = "no certificate-authenticated cipher suites for service identity"
OBSERVER_READY = "listening on"


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    server: tuple[str, ...]
    client: tuple[str, ...]
    suite: str
    version: str = "TLSv1_2"
    io: str | None = None
    peer_certificates: int = 0
    matched_identity: bool = False
    refused_for: str | None = None
    authentication: str | None = None


def tls12_flags(suite: str) -> tuple[str, ...]:
    return ("--tls", "1.2", "--suite", suite)


def client_flags(*extra: str, ca: str = "/pki/ecdsa-p256/ca.pem") -> tuple[str, ...]:
    return (
        "--connect", f"{e2e.SERVER_ALIAS}:{e2e.PORT}",
        "--server-name", e2e.SERVER_ALIAS,
        "--ca", ca,
        "--message", e2e.MESSAGE,
        *extra,
    )


def cases() -> tuple[Case, ...]:
    psk = (
        "--tls12-psk-file", e2e.TLS12_PSK_FILE,
        "--tls12-psk-identity", e2e.TLS12_PSK_IDENTITY,
    )
    out: list[Case] = []
    for mode, option, io in (
        ("buffered", (), None),
        ("tokio", ("--async",), "async"),
        ("unbuffered", ("--unbuffered",), "tokio-unbuffered"),
        ("dtls", ("--async",), "tokio-dtls"),
    ):
        datagram = mode == "dtls"
        suite = (
            "TLS_PSK_WITH_AES_128_GCM_SHA256" if datagram
            else "TLS_PSK_WITH_AES_256_GCM_SHA384"
        )
        common = (*tls12_flags(suite), *psk)
        server = (
            "dtls-server" if datagram else "server",
            "--listen", f"0.0.0.0:{e2e.PORT}", "--accept", "1", *common,
        )
        client = (
            "dtls-client" if datagram else "client",
            *client_flags(*common, *option),
        )
        version = "DTLSv1_2" if datagram else "TLSv1_2"
        for explicit in (False, True):
            out.append(Case(
                f"psk-{mode}-{'explicit' if explicit else 'control'}",
                server,
                (*client, *(("--reference-id", REFERENCE) if explicit else ())),
                suite,
                version,
                io,
                refused_for=NO_CERTIFICATE_SUITES if explicit else None,
                authentication="psk",
            ))

    for mode, suite, auth in (
        (
            "srp", "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
            ("--srp-user", "alice", "--srp-password", PASSWORD),
        ),
        (
            "pwd", "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
            ("--pwd-user", "alice", "--pwd-password", PASSWORD),
        ),
    ):
        common = (*tls12_flags(suite), *auth)
        server = ("server", "--listen", f"0.0.0.0:{e2e.PORT}", "--accept", "1", *common)
        client = ("client", *client_flags(*common))
        for explicit in (False, True):
            out.append(Case(
                f"{mode}-{'explicit' if explicit else 'control'}",
                server,
                (*client, *(("--reference-id", REFERENCE) if explicit else ())),
                suite,
                refused_for=NO_CERTIFICATE_SUITES if explicit else None,
                authentication=mode,
            ))

    suite = "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA"
    common = (*tls12_flags(suite), "--srp-user", "alice", "--srp-password", PASSWORD)
    server = (
        "server", "--listen", f"0.0.0.0:{e2e.PORT}", "--accept", "1", *common,
        "--cert", "/pki/rsa-2048/server.pem", "--key", "/pki/rsa-2048/server.key",
    )
    client = ("client", *client_flags(*common, ca="/pki/rsa-2048/ca.pem"))
    out.extend((
        Case(
            "srp-rsa-matching-identity", server,
            (*client, "--reference-id", f"dns:{e2e.SERVER_ALIAS}"), suite,
            peer_certificates=1, matched_identity=True, authentication="srp",
        ),
        Case(
            "srp-rsa-wrong-identity", server,
            (*client, "--reference-id", REFERENCE), suite,
            refused_for="NotValidForName", authentication="srp",
        ),
    ))
    return tuple(out)


def problems(case: Case, client: e2e.Container, server: e2e.Container) -> list[str]:
    client_events = [
        event for event in e2e.events(client.stdout)
        if event.get("event") == "connection" and event.get("role") == "client"
    ]
    server_events = [
        event for event in e2e.events(server.stdout)
        if event.get("event") == "connection" and event.get("role") == "server"
    ]
    errors = [
        event.get("message", "") for event in e2e.events(client.stdout)
        if event.get("event") == "error"
    ]
    if case.refused_for is not None:
        failures = []
        if client.exit_code == 0 or client_events:
            failures.append("client accepted a forbidden handshake")
        if server_events:
            failures.append("server exchanged application data")
        if not any(case.refused_for in error for error in errors):
            failures.append("client did not report the required identity error")
        if case.refused_for == NO_CERTIFICATE_SUITES:
            lines = [line.strip() for line in server.stdout.splitlines() if line.strip()]
            if lines != ["0"]:
                failures.append("observer did not confirm zero TLS/DTLS bytes")
            if OBSERVER_READY not in server.stderr:
                failures.append("observer did not confirm its listening socket")
            timeout = server.stderr.strip().splitlines()[-1:] == ["nc: timeout"]
            if not (server.exit_code == 0) and not (
                server.exit_code == 1 and timeout
            ):
                failures.append("observer did not exit after a valid read or UDP timeout")
        return failures

    failures = []
    if client.exit_code != 0 or server.exit_code != 0:
        failures.append("peer exited without a completed exchange")
    if len(client_events) != 1 or len(server_events) != 1:
        failures.append("expected one connection event from each peer")
        return failures
    observed = client_events[0]
    server_observed = server_events[0]
    expected = {
        "version": case.version,
        "suite": case.suite,
        "io": case.io,
        "peer_certificates": case.peer_certificates,
        "service_identity_matched": case.matched_identity,
        "sent": e2e.MESSAGE,
        "received": e2e.MESSAGE[::-1],
    }
    for field, value in expected.items():
        if observed.get(field) != value:
            failures.append(f"client {field} differs from expected value")
    if server_observed.get("received") != e2e.MESSAGE:
        failures.append("server did not receive the application request")
    if case.authentication == "psk":
        if observed.get("external_psk_identity") != e2e.TLS12_PSK_IDENTITY:
            failures.append("client did not authenticate with the test PSK")
    elif case.authentication == "srp":
        if server_observed.get("srp_username") != "alice":
            failures.append("server did not authenticate the SRP user")
    elif case.authentication == "pwd" and server_observed.get("pwd_username") != "alice":
        failures.append("server did not authenticate the TLS-PWD user")
    return failures


def observer_command(case: Case) -> tuple[str, ...]:
    datagram = case.version == "DTLSv1_2"
    protocol = "-u " if datagram else ""
    wait = 3 if datagram else 12
    script = f"set -o pipefail; nc -v {protocol}-l -p {e2e.PORT} -w {wait} | wc -c"
    return ("sh", "-ec", script)


def wait_for_observer(server: e2e.Container) -> bool:
    deadline = time.monotonic() + e2e.CONNECT_WAIT
    while time.monotonic() < deadline:
        logs = e2e.docker("logs", server.name, check=False)
        if OBSERVER_READY in logs.stderr:
            return True
        state = e2e.docker("inspect", "-f", "{{.State.Running}}", server.name, check=False)
        if state.stdout.strip() == "false":
            return False
        time.sleep(0.2)
    return False


def run(image: str, build_peer: bool) -> int:
    if not e2e.image_exists(image):
        raise RuntimeError(f"missing browntls image {image}")
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=e2e.REPO_ROOT, text=True,
        capture_output=True, check=True,
    ).stdout.strip()
    image_revision = e2e.docker(
        "image", "inspect", "-f",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}', image,
    ).stdout.strip()
    if image_revision != revision:
        raise RuntimeError(f"{image} revision label differs from checkout HEAD")
    peer = e2e.peer_image_tag(e2e.SUITES["browntls"].peer_image)
    if build_peer:
        e2e.build_peer_image(e2e.SUITES["browntls"].peer_image)
    elif not e2e.image_exists(peer):
        raise RuntimeError(f"missing peer image {peer}; use --build-peer")

    failures = 0
    with e2e.Run(e2e.ARCHES["amd64"], e2e.SUITES["browntls"], image) as run_state:
        run_state.generate_pki()
        for case in cases():
            observed = case.refused_for == NO_CERTIFICATE_SUITES
            server = run_state.start_server(
                peer if observed else image,
                observer_command(case) if observed else case.server,
                {},
            )
            ready = (
                wait_for_observer(server) if observed
                else run_state.wait_for_log(server, '"event":"listening"', e2e.CONNECT_WAIT)
            )
            if not ready:
                run_state.finish_server(server, 1)
                raise RuntimeError(f"{case.name}: server did not start listening")
            client = run_state.run_client(image, case.client, {})
            if observed:
                wait = 7 if case.version == "DTLSv1_2" else 17
            else:
                wait = 1 if case.refused_for else 20
            server = run_state.finish_server(server, wait)
            issues = problems(case, client, server)
            print(f"{'FAIL' if issues else 'ok  '} {case.name}", flush=True)
            for issue in issues:
                print(f"  {issue}", flush=True)
            failures += bool(issues)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--build-peer", action="store_true")
    args = parser.parse_args()
    return run(args.image, args.build_peer)


if __name__ == "__main__":
    raise SystemExit(main())
