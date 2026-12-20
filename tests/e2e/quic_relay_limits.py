#!/usr/bin/env python3
"""Exercise QUIC client-facing relay limits in isolated Docker containers."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import socket
import sys
import time

import e2e


IMAGE = "browntls-e2e:amd64"
ALPN = "browntls-quic-relay-limits"
MEMORY_LIMIT = 64 * 1024 * 1024
START_TIMEOUT = 10.0
IO_TIMEOUT = 5.0
STOP_TIMEOUT = 5.0
POLL_INTERVAL = 0.05

HANDSHAKE = 0x01
ZERO_RTT_PACKET = 0x11
CLOSE = 0xFF
PROTOCOL_VIOLATION = 0x0A
MAX_FRAME = 1 << 16

PUBLIC_CERT = "/pki/ecdsa-p256/public.pem"
PUBLIC_KEY = "/pki/ecdsa-p256/public.key"
SERVER_CERT = "/pki/ecdsa-p256/server.pem"
SERVER_KEY = "/pki/ecdsa-p256/server.key"
ECH_CONFIG = "/pki/ech/current/ech-config"
ECH_KEY = "/pki/ech/current/ech-key"


def remaining(deadline: float, action: str) -> float:
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise RuntimeError(f"timed out {action}")
    return timeout


def send_frame(sock: socket.socket, kind: int, body: bytes, deadline: float) -> None:
    sock.settimeout(remaining(deadline, "sending a test frame"))
    sock.sendall(bytes((kind,)) + len(body).to_bytes(4, "big"))
    if body:
        sock.settimeout(remaining(deadline, "sending a test frame body"))
        sock.sendall(body)


def read_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        sock.settimeout(remaining(deadline, "reading a close frame"))
        try:
            part = sock.recv(size - len(data))
        except socket.timeout as error:
            raise RuntimeError("timed out reading a close frame") from error
        if not part:
            raise RuntimeError("connection ended before its complete close frame")
        data.extend(part)
    return bytes(data)


def expect_protocol_violation(sock: socket.socket) -> None:
    deadline = time.monotonic() + IO_TIMEOUT
    header = read_exact(sock, 5, deadline)
    kind, length = header[0], int.from_bytes(header[1:], "big")
    body = read_exact(sock, length, deadline)
    if kind != CLOSE or length != 8:
        raise RuntimeError(f"expected an 8-byte close, received type {kind:#04x}/{length}")
    code = int.from_bytes(body, "big")
    if code != PROTOCOL_VIOLATION:
        raise RuntimeError(f"expected PROTOCOL_VIOLATION, received {code:#06x}")


def front_command(accept: int) -> tuple[str, ...]:
    return (
        "quic-client-facing",
        "--listen",
        f"0.0.0.0:{e2e.PORT}",
        "--accept",
        str(accept),
        "--cert",
        PUBLIC_CERT,
        "--key",
        PUBLIC_KEY,
        "--alpn",
        ALPN,
        "--tls",
        "1.3",
        "--ech-config",
        ECH_CONFIG,
        "--ech-key",
        ECH_KEY,
        "--backend",
        f"{e2e.SERVER_ALIAS}={e2e.BACKEND_ALIAS}:{e2e.PORT}",
        "--wait",
        "2",
    )


def backend_command() -> tuple[str, ...]:
    return (
        "quic-server",
        "--listen",
        f"0.0.0.0:{e2e.PORT}",
        "--accept",
        "1",
        "--cert",
        SERVER_CERT,
        "--key",
        SERVER_KEY,
        "--alpn",
        ALPN,
        "--tls",
        "1.3",
        "--ech-backend",
    )


def inspect_json(name: str, template: str) -> object:
    result = e2e.docker("inspect", "-f", template, name)
    return json.loads(result.stdout)


def wait_stopped(name: str) -> dict:
    deadline = time.monotonic() + STOP_TIMEOUT
    while True:
        state = inspect_json(name, "{{json .State}}")
        if not isinstance(state, dict):
            raise RuntimeError(f"invalid state for {name}")
        if not state.get("Running"):
            return state
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{name} did not stop after rejecting its input")
        time.sleep(POLL_INTERVAL)


def start_front(run: e2e.Run, accept: int, case: str) -> tuple[e2e.Container, int]:
    name = run.next_name(f"front-{case}")
    e2e.docker(
        "run",
        "-d",
        "--name",
        name,
        *run.label(),
        "--network",
        run.network,
        "-v",
        f"{run.volume}:/pki:ro",
        "--platform",
        run.arch.platform,
        *e2e.qemu_env(run.arch),
        "--memory",
        str(MEMORY_LIMIT),
        "--memory-swap",
        str(MEMORY_LIMIT),
        "--publish",
        f"127.0.0.1::{e2e.PORT}",
        run.image,
        *front_command(accept),
        timeout=30,
    )
    front = e2e.Container(name)
    if not run.wait_for_log(front, '"event":"listening"', START_TIMEOUT):
        stopped = run.finish_server(front, 1)
        events = [event.get("event") for event in e2e.events(stopped.stdout)]
        raise RuntimeError(f"{case}: front did not listen; events={events}")

    host_config = inspect_json(name, "{{json .HostConfig}}")
    if not isinstance(host_config, dict) or (
        host_config.get("Memory") != MEMORY_LIMIT
        or host_config.get("MemorySwap") != MEMORY_LIMIT
    ):
        run.finish_server(front, 1)
        raise RuntimeError(f"{case}: Docker did not apply the 64 MiB memory/swap cap")
    bindings = inspect_json(
        name, f'{{{{json (index .NetworkSettings.Ports "{e2e.PORT}/tcp")}}}}'
    )
    if not isinstance(bindings, list) or len(bindings) != 1:
        run.finish_server(front, 1)
        raise RuntimeError(f"{case}: front has no unique published port")
    binding = bindings[0]
    if not isinstance(binding, dict) or binding.get("HostIp") != "127.0.0.1":
        run.finish_server(front, 1)
        raise RuntimeError(f"{case}: front port is not bound only to host loopback")
    try:
        port = int(binding["HostPort"])
    except (KeyError, TypeError, ValueError) as error:
        run.finish_server(front, 1)
        raise RuntimeError(f"{case}: invalid ephemeral host port") from error
    return front, port


def connect_front(port: int) -> socket.socket:
    try:
        return socket.create_connection(("127.0.0.1", port), timeout=IO_TIMEOUT)
    except OSError as error:
        raise RuntimeError(f"could not connect to front on host port {port}") from error


def finish_front(
    run: e2e.Run,
    front: e2e.Container,
    expected: list[tuple[int, str]],
) -> None:
    state = wait_stopped(front.name)
    finished = run.finish_server(front, 1)
    if state.get("OOMKilled"):
        raise RuntimeError(f"{front.name} was OOM-killed")
    if state.get("ExitCode") == 0:
        raise RuntimeError(f"{front.name} accepted its prohibited input")
    if "panicked at" in finished.stdout + finished.stderr:
        raise RuntimeError(f"{front.name} panicked")
    events = e2e.events(finished.stdout)
    indexed = [
        (event.get("index"), event.get("message", ""))
        for event in events
        if event.get("event") == "error" and "index" in event
    ]
    if sorted(index for index, _ in indexed) != sorted(index for index, _ in expected):
        raise RuntimeError(
            f"{front.name} error indexes {[index for index, _ in indexed]}, "
            f"expected {[index for index, _ in expected]}"
        )
    messages = dict(indexed)
    for index, wanted in expected:
        if wanted not in messages[index]:
            raise RuntimeError(f"{front.name} reported an unexpected rejection")


def count_limit(port: int) -> None:
    with connect_front(port) as sock:
        deadline = time.monotonic() + IO_TIMEOUT
        for _ in range(65):
            send_frame(sock, ZERO_RTT_PACKET, b"", deadline)
        expect_protocol_violation(sock)


def byte_limit(port: int) -> None:
    payload = bytes(MAX_FRAME)
    with connect_front(port) as sock:
        deadline = time.monotonic() + IO_TIMEOUT
        for _ in range(17):
            send_frame(sock, ZERO_RTT_PACKET, payload, deadline)
        expect_protocol_violation(sock)


def premature_handshake(port: int) -> None:
    with connect_front(port) as sock:
        send_frame(sock, HANDSHAKE, b"", time.monotonic() + IO_TIMEOUT)
        expect_protocol_violation(sock)


def assert_open(sock: socket.socket) -> None:
    sock.settimeout(0.2)
    try:
        data = sock.recv(1)
    except socket.timeout:
        return
    if not data:
        raise RuntimeError("first connection closed before the concurrency check")
    raise RuntimeError("first connection received unexpected data")


def concurrent_connection(port: int) -> None:
    with ExitStack() as stack:
        first = stack.enter_context(connect_front(port))
        second = stack.enter_context(connect_front(port))
        send_frame(second, HANDSHAKE, b"", time.monotonic() + IO_TIMEOUT)
        expect_protocol_violation(second)
        assert_open(first)
        send_frame(first, HANDSHAKE, b"", time.monotonic() + IO_TIMEOUT)
        expect_protocol_violation(first)


CASES = (
    ("frame-count-cap", 1, count_limit, [(0, "too many 0-RTT frames")]),
    ("byte-cap", 1, byte_limit, [(0, "too many 0-RTT frames")]),
    ("premature-handshake", 1, premature_handshake, [(0, "unexpected frame")]),
    (
        "concurrent-connection",
        2,
        concurrent_connection,
        [(1, "unexpected frame"), (0, "unexpected frame")],
    ),
)


def run(image: str, build_peer: bool) -> int:
    if not e2e.image_exists(image):
        raise RuntimeError(f"missing browntls image {image}")
    architecture = e2e.docker("image", "inspect", "-f", "{{.Architecture}}", image)
    if architecture.stdout.strip() != "amd64":
        raise RuntimeError(f"{image} is not an amd64 image")
    # The workflow runs this beside the Go QUIC suite, whose peer image
    # supplies the shared per-run PKI generator.
    suite = e2e.SUITES["go"]
    peer = e2e.peer_image_tag(suite.peer_image)
    if build_peer:
        e2e.build_peer_image(suite.peer_image)
    elif not e2e.image_exists(peer):
        raise RuntimeError(f"missing peer image {peer}; use --build-peer")

    failures: list[str] = []
    passed = 0
    run_state = e2e.Run(e2e.ARCHES["amd64"], suite, image)
    try:
        run_state.__enter__()
        run_state.generate_pki()
        run_state.generate_ech_keys()
        backend = run_state.start_server(
            image, backend_command(), {}, alias=e2e.BACKEND_ALIAS
        )
        if not run_state.wait_for_log(backend, '"event":"listening"', START_TIMEOUT):
            raise RuntimeError("real QUIC back-end did not start listening")

        for case, accept, exercise, expected in CASES:
            front: e2e.Container | None = None
            try:
                front, port = start_front(run_state, accept, case)
                exercise(port)
                finish_front(run_state, front, expected)
                front = None
                passed += 1
                print(f"ok  {case}", flush=True)
            except (OSError, RuntimeError, socket.timeout) as error:
                failures.append(f"{case}: {error}")
                print(f"FAIL {case}: {error}", flush=True)
            finally:
                if front is not None:
                    run_state.finish_server(front, 1)
        running = e2e.docker(
            "inspect", "-f", "{{.State.Running}}", backend.name, check=False
        )
        if running.stdout.strip() != "true":
            problem = "real QUIC back-end exited during the limit cases"
            failures.append(problem)
            print(f"FAIL backend: {problem}", flush=True)
    finally:
        run_state.cleanup()
    print(f"{passed}/{len(CASES)} cases passed", flush=True)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--build-peer", action="store_true")
    args = parser.parse_args()
    try:
        return run(args.image, args.build_peer)
    except (OSError, RuntimeError, e2e.DockerError) as error:
        print(f"QUIC relay limit E2E failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
