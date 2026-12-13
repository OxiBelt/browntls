#!/usr/bin/env python3
"""Check TLS 1.2 OpenPGP-only policy after a shared-store X.509 handshake.

The attack case retains the TLS 1.2 session store while changing certificate
type policy. A fresh-store control disables resumption after its first
connection. The server accepts all four connections in one run-owned Docker
network and volume.
"""

from __future__ import annotations

import argparse
import subprocess

import e2e

IMAGE = "browntls-e2e:amd64"
OPENPGP_CERT = "/pki/openpgp-server.pgp"
OPENPGP_USER_ID = "browntls e2e pinned RSA key"
EXPECTED_CLIENT_ERROR = "IncorrectCertificateTypeExtension"
EXPECTED_SERVER_ALERT = "UnsupportedCertificate"


def generate_openpgp_certificate(run: e2e.Run) -> None:
    e2e.docker(
        "run",
        "--rm",
        *run.label(),
        "--user",
        "0:0",
        "-v",
        f"{run.volume}:/pki",
        "--platform",
        run.arch.platform,
        *e2e.qemu_env(run.arch),
        run.image,
        "openpgp-cert",
        "--key",
        "/pki/rsa-2048/server.key",
        "--user-id",
        OPENPGP_USER_ID,
        "--out",
        OPENPGP_CERT,
        timeout=300,
    )


def client_command(disable_resumption: bool) -> tuple[str, ...]:
    args = [
        "client",
        "--connect",
        f"{e2e.SERVER_ALIAS}:{e2e.PORT}",
        "--server-name",
        e2e.SERVER_ALIAS,
        "--ca",
        "/pki/rsa-2048/ca.pem",
        "--tls",
        "1.2",
        "--message",
        e2e.MESSAGE,
        "--connections",
        "2",
        "--openpgp-peer",
        OPENPGP_CERT,
        "--openpgp-only-after-first",
    ]
    if disable_resumption:
        args.append("--disable-resumption-after-first")
    return tuple(args)


def _events(container: e2e.Container) -> list[dict]:
    return e2e.events(container.stdout)


def client_problems(
    mode: str, container: e2e.Container, disable_resumption: bool
) -> list[str]:
    problems: list[str] = []
    evs = _events(container)
    connections = [
        event
        for event in evs
        if event.get("event") == "connection" and event.get("role") == "client"
    ]
    rejected = [event for event in evs if event.get("event") == "openpgp-policy-rejected"]
    if container.exit_code != 0:
        problems.append(f"{mode}: client exited with status {container.exit_code}")
    if len(connections) != 1 or connections[0].get("index") != 0:
        problems.append(f"{mode}: expected only the first client connection event")
    else:
        first = connections[0]
        for field, value in (
            ("version", "TLSv1_2"),
            ("handshake", "Full"),
            ("certificate_type", "X.509"),
            ("received", e2e.MESSAGE[::-1]),
        ):
            if first.get(field) != value:
                problems.append(f"{mode}: first connection {field}={first.get(field)!r}")
        if first.get("peer_certificates", 0) < 1:
            problems.append(f"{mode}: first connection did not authenticate the X.509 server")
    if len(rejected) != 1:
        problems.append(f"{mode}: expected one policy rejection event")
    else:
        event = rejected[0]
        expected_store = "disabled" if disable_resumption else "shared-store"
        if event.get("index") != 1:
            problems.append(f"{mode}: rejection was not the second connection")
        if event.get("error") != EXPECTED_CLIENT_ERROR:
            problems.append(f"{mode}: unexpected client rejection {event.get('error')!r}")
        if event.get("resumption_control") != expected_store:
            problems.append(f"{mode}: unexpected resumption control {event.get('resumption_control')!r}")
    if any(event.get("event") == "error" for event in evs):
        problems.append(f"{mode}: client emitted an unexpected error event")
    return problems


def server_problems(container: e2e.Container) -> list[str]:
    problems: list[str] = []
    evs = _events(container)
    connections = [
        event
        for event in evs
        if event.get("event") == "connection" and event.get("role") == "server"
    ]
    errors = [event for event in evs if event.get("event") == "error"]
    connection_errors = [event for event in errors if "index" in event]
    summary_errors = [event for event in errors if "index" not in event]
    if container.exit_code == 0:
        problems.append("server did not report its two expected failed handshakes")
    if [event.get("index") for event in connections] != [0, 2]:
        problems.append("server did not exchange application data only on connections 0 and 2")
    for event in connections:
        if event.get("received") != e2e.MESSAGE:
            problems.append(f"server connection {event.get('index')} received unexpected data")
    if [event.get("index") for event in connection_errors] != [1, 3]:
        problems.append("server did not reject connections 1 and 3")
    for event in connection_errors:
        if EXPECTED_SERVER_ALERT not in event.get("message", ""):
            problems.append(
                f"server connection {event.get('index')} did not report {EXPECTED_SERVER_ALERT}"
            )
    if len(summary_errors) != 1 or EXPECTED_SERVER_ALERT not in summary_errors[0].get("message", ""):
        problems.append("server did not summarize its expected failed handshakes")
    return problems


def run(image: str, build_peer: bool) -> int:
    if not e2e.image_exists(image):
        raise RuntimeError(f"missing browntls image {image}")
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=e2e.REPO_ROOT,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    image_revision = e2e.docker(
        "image",
        "inspect",
        "-f",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
        image,
    ).stdout.strip()
    if image_revision != revision:
        raise RuntimeError(f"{image} revision label differs from checkout HEAD")
    suite = e2e.SUITES["browntls"]
    peer = e2e.peer_image_tag(suite.peer_image)
    if build_peer:
        e2e.build_peer_image(suite.peer_image)
    elif not e2e.image_exists(peer):
        raise RuntimeError(f"missing peer image {peer}; use --build-peer")

    failures: list[str] = []
    with e2e.Run(e2e.ARCHES["amd64"], suite, image) as run_state:
        run_state.generate_pki()
        generate_openpgp_certificate(run_state)
        server = run_state.start_server(
            image,
            (
                "server",
                "--listen",
                f"0.0.0.0:{e2e.PORT}",
                "--accept",
                "4",
                "--tls",
                "1.2",
                "--cert",
                "/pki/rsa-2048/server.pem",
                "--key",
                "/pki/rsa-2048/server.key",
            ),
            {},
        )
        if not run_state.wait_for_log(server, '"event":"listening"', e2e.CONNECT_WAIT):
            run_state.finish_server(server, 1)
            raise RuntimeError("OpenPGP policy test server did not start listening")
        for mode, disable_resumption in (("shared-store", False), ("fresh-store", True)):
            client = run_state.run_client(image, client_command(disable_resumption), {})
            problems = client_problems(mode, client, disable_resumption)
            failures.extend(f"{mode}: {problem}" for problem in problems)
            print(f"{'FAIL' if problems else 'ok  '} {mode} client", flush=True)
            for problem in problems:
                print(f"  {problem}", flush=True)
        server = run_state.finish_server(server, 20)
        problems = server_problems(server)
        failures.extend(problems)
        print(f"{'FAIL' if problems else 'ok  '} X.509-only server", flush=True)
        for problem in problems:
            print(f"  {problem}", flush=True)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--build-peer", action="store_true")
    args = parser.parse_args()
    return run(args.image, args.build_peer)


if __name__ == "__main__":
    raise SystemExit(main())
