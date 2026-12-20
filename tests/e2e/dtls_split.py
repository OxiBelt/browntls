#!/usr/bin/env python3
"""Qualify protected DTLS ECH split forwarding over adversarial UDP paths."""

import argparse
import json
import sys
import time

import e2e

INNER = "dtls-inner.test"
TUNNEL = "dtls-tunnel.test"
PORT = 4433
RELAY_PORT = 4444
PROXY_RELAY_PORT = 4445
PROXY_CLIENT_PORT = 4446
INNER_PROXY_PORT = 4447
REQUEST = "protected DTLS split request"
REPLY = REQUEST[::-1]
PEER_IMAGE = e2e.peer_image_tag("alpine")
PROXY_IMAGE = "browntls-e2e-dtls-split-proxy:local"
CID_KEY = "/pki/dtls-split/cid-routing.key"


def auth_args(mode, side):
    """Command line credentials, all paths point into the run-owned volume."""
    if mode == "psk":
        return ["--tunnel-psk-file", "/pki/dtls-split/tunnel.psk",
                "--tunnel-psk-identity", "browntls-dtls-split"]
    if mode != "mtls":
        raise ValueError(f"unknown tunnel authentication mode: {mode}")
    prefix = "/pki/dtls-split/tunnel/ecdsa-p256"
    args = ["--tunnel-cert", f"{prefix}/{'client' if side == 'front' else 'server'}.pem",
            "--tunnel-key", f"{prefix}/{'client' if side == 'front' else 'server'}.key"]
    args += (["--tunnel-ca", f"{prefix}/ca.pem"] if side == "front"
             else ["--tunnel-client-ca", f"{prefix}/ca.pem"])
    return args


def front_command(mode, async_io, *, cid=False):
    return ["dtls-client-facing", "--listen", f"0.0.0.0:{PORT}",
            "--backend", f"{INNER}={e2e.SERVER_ALIAS}:{PROXY_RELAY_PORT}",
            "--tunnel-server-name", TUNNEL, *auth_args(mode, "front"),
            "--cert", "/pki/ecdsa-p256/public.pem", "--key", "/pki/ecdsa-p256/public.key",
            "--ech-config", "/pki/ech-inner/ech-config",
            "--ech-key", "/pki/ech-inner/ech-key", *( ["--async"] if async_io else [] ),
            *( ["--dtls-cid", "--dtls-cid-routing-key", CID_KEY] if cid else [] )]


def relay_command(mode, async_io, *, inner_proxy=False):
    return ["dtls-backend-relay", "--listen", f"0.0.0.0:{RELAY_PORT}",
            "--connect", f"127.0.0.1:{INNER_PROXY_PORT if inner_proxy else PORT}",
            "--tunnel-server-name", TUNNEL,
            *auth_args(mode, "relay"), *( ["--async"] if async_io else [] )]


def backend_command(*, cid=False):
    return ["dtls-server", "--listen", f"127.0.0.1:{PORT}",
            "--cert", "/pki/ecdsa-p256/server.pem", "--key", "/pki/ecdsa-p256/server.key",
            "--ech-backend", "--tls", "1.3",
            *( ["--dtls-cid-routing-key", CID_KEY] if cid else [] )]


def client_command(async_io, *, cid=False):
    return ["dtls-client", "--connect", f"front:{PORT}", "--server-name", INNER,
            "--ca", "/pki/ecdsa-p256/ca.pem", "--ech-config-list",
            "/pki/ech-inner/ech-config-list", "--message", REQUEST, "--expect-reply", REPLY,
            "--tls", "1.3", *( ["--async"] if async_io else [] ),
            *( ["--dtls-cid"] if cid else [] )]


def check_client(output, async_io):
    records = [row for row in e2e.events(output) if row.get("event") == "connection"]
    expected = {"role": "client", "version": "DTLSv1_3", "ech": "Accepted",
                "sent": REQUEST, "received": REPLY}
    if async_io:
        expected["io"] = "tokio-dtls"
    if len(records) != 1 or any(records[0].get(k) != v for k, v in expected.items()):
        observed = {key: records[0].get(key) for key in expected} if records else {}
        raise RuntimeError(f"DTLS client exchange mismatch: count={len(records)}, {observed}")


def forged_server_hello_fragment():
    """A raw epoch-zero DTLS ServerHello fragment with an intentionally invalid body."""
    body = bytes(43)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + b"\x00\x00\x00" + len(body).to_bytes(3, "big") + body
    record = b"\x16\xfe\xfd\x00\x00" + bytes(6) + len(handshake).to_bytes(2, "big") + handshake
    return record


def wait_log(container, marker, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        output = e2e.docker("logs", container, check=False).stdout
        if marker in output:
            return output
        alive = e2e.docker("inspect", "-f", "{{.State.Running}}", container,
                           check=False).stdout.strip()
        if alive == "false":
            raise RuntimeError(f"{container} exited before {marker}")
        time.sleep(0.2)
    raise RuntimeError(f"{container} did not report {marker}")


def _run_container(run, name, command, *, image=None, network=None, extra=(),
                   mount_pki=True, detached=True):
    args = ["run", "-d" if detached else "--rm", "--name", name, *run.label(),
            "--network", network or run.network]
    if mount_pki:
        args.extend(("-v", f"{run.volume}:/pki:ro"))
    args.extend(extra)
    return e2e.docker(*args, image or run.image, *command,
                      timeout=45 if detached else 90, check=detached)


def provision(run, mode):
    """Create only per-run credentials and ECH keys in Run.volume."""
    run.generate_pki(INNER)
    e2e.docker("run", "--rm", *run.label(), "--user", "0:0", "--platform", run.arch.platform,
               *e2e.qemu_env(run.arch), "-v", f"{run.volume}:/pki",
               run.image, "ech-keygen", "--out", "/pki/ech-inner",
               "--public-name", e2e.ECH_PUBLIC_NAME, "--config-id", "31", timeout=180)
    script = ("mkdir -p /pki/dtls-split; "
              "sh /usr/local/share/browntls-e2e/gen-pki.sh /pki/dtls-split/tunnel " + TUNNEL + "; "
              "openssl rand -out /pki/dtls-split/tunnel.psk 32; chmod 0644 /pki/dtls-split/tunnel.psk; "
              "openssl rand -out /pki/dtls-split/cid-routing.key 32; "
              "chmod 0644 /pki/dtls-split/cid-routing.key")
    e2e.docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki",
               "--entrypoint", "sh", PEER_IMAGE, "-ec", script, timeout=90)


def run_case(run, mode, async_io, *, attack=False, cid=False):
    if cid and (not async_io or attack):
        raise ValueError("CID split case needs Tokio and no forged-fragment attack")
    suffix = f"{mode}-{'tokio' if async_io else 'blocking'}{'-cid' if cid else ''}{'-attack' if attack else ''}"
    names = {key: run.next_name(f"{suffix}-{key}")
             for key in ("backend", "relay", "front", "proxy", "inner")}
    # The proxy is the relay's network peer and the client's front endpoint.
    backend_cmd = backend_command(cid=cid)
    backend_args = ["run", "-d", "--name", names["backend"], *run.label(), "--network",
                    run.network, "--network-alias", e2e.SERVER_ALIAS, "-v",
                    f"{run.volume}:/pki:ro", "--platform", run.arch.platform,
                    *e2e.qemu_env(run.arch), run.image, *backend_cmd]
    e2e.docker(*backend_args, timeout=45)
    if attack:
        _run_container(run, names["inner"], ["--inner-observer", "--listen-inner",
                       str(INNER_PROXY_PORT), "--backend-target", f"127.0.0.1:{PORT}"],
                       image=PROXY_IMAGE, network=f"container:{names['backend']}",
                       mount_pki=False)
        wait_log(names["inner"], '"role": "inner-observer"')
    _run_container(run, names["relay"], relay_command(mode, async_io, inner_proxy=attack),
                   network=f"container:{names['backend']}")
    if not e2e.image_exists(PEER_IMAGE):
        e2e.build_peer_image("alpine")
    proxy_command = ["--front", f"front:{PORT}",
                     "--relay", f"{e2e.SERVER_ALIAS}:{RELAY_PORT}",
                     "--listen-relay", str(PROXY_RELAY_PORT),
                     "--listen-client", str(PROXY_CLIENT_PORT), "--attack" if attack else "--relay-only"]
    proxy_extra = ("--network-alias", "adversary")
    _run_container(run, names["proxy"], proxy_command, image=PROXY_IMAGE,
                   extra=proxy_extra, mount_pki=False)
    front = front_command(mode, async_io, cid=cid)
    front[front.index("--backend") + 1] = f"{INNER}=adversary:{PROXY_RELAY_PORT}"
    front_args = ["run", "-d", "--name", names["front"], *run.label(), "--network",
                  run.network, "--network-alias", "front", "-v", f"{run.volume}:/pki:ro",
                  "--platform", run.arch.platform, *e2e.qemu_env(run.arch), run.image, *front]
    e2e.docker(*front_args, timeout=45)
    wait_log(names["backend"], "listening")
    wait_log(names["relay"], '"event":"listening"')
    wait_log(names["front"], '"event":"listening"')
    if attack:
        cmd = client_command(async_io, cid=cid)
        cmd[cmd.index("front:4433")] = f"adversary:{PROXY_CLIENT_PORT}"
        client_name = run.next_name(f"{suffix}-client")
        client = e2e.docker("run", "--rm", "--name", client_name, *run.label(),
                            "--network", run.network, "-v", f"{run.volume}:/pki:ro",
                            "--platform", run.arch.platform, *e2e.qemu_env(run.arch),
                            run.image, *cmd, timeout=90, check=False)
        e2e.docker("stop", names["proxy"], check=False)
        e2e.docker("stop", names["inner"], check=False)
        logs = e2e.docker("logs", names["front"], check=False).stdout
        proxy_logs = e2e.docker("logs", names["proxy"], check=False).stdout
        inner_logs = e2e.docker("logs", names["inner"], check=False).stdout
        stats = [row for row in e2e.events(proxy_logs) if row.get("event") == "attack-summary"]
        inner = [row for row in e2e.events(inner_logs) if row.get("event") == "inner-summary"]
        if any(row.get("event") == "validated" for row in e2e.events(logs)):
            events = [row.get("event") for row in e2e.events(logs)]
            raise RuntimeError(f"client address validated during attack: {events}, {stats}, {inner}")
        for role in ("front", "relay", "backend"):
            state = e2e.docker("inspect", "-f", "{{.State.Running}}", names[role],
                               check=False).stdout.strip()
            output = e2e.docker("logs", names[role], check=False)
            if state != "true" or "panicked at" in output.stdout + output.stderr:
                raise RuntimeError(f"{role} crashed during the negative attack case")
        required = {"injected": 1, "hrr_forwarded": True, "ch2_seen": True,
                    "replayed": 1, "mutated": 1}
        if len(stats) != 1 or any(stats[0].get(key) != value for key, value in required.items()):
            raise RuntimeError("attack did not forward the retry, observe CH2, and exercise injection/replay/mutation")
        if (len(inner) != 1 or not inner[0].get("hrr_digest")
                or inner[0].get("hrr_digest") != stats[0].get("hrr_digest")
                or inner[0].get("ch2_digest") != stats[0].get("ch2_digest")
                or inner[0].get("hrr_digest") != inner[0].get("ch2_digest")):
            raise RuntimeError("inner backend retry and returned cookie were not proven across both hops")
        if stats[0].get("output_bytes", 0) > 3 * max(1, stats[0].get("input_bytes", 0)):
            raise RuntimeError("forged-fragment run did not meet injection and 3x output bounds")
        if stats[0].get("plaintext_leaks"):
            raise RuntimeError("proxy observed unprotected inner request or handshake bytes")
        if client.returncode == 0:
            raise RuntimeError("client accepted a forged raw backend fragment")
        return
    client_args = ["run", "--rm", "--name", run.next_name(f"{suffix}-client"), *run.label(),
                   "--network", run.network, "-v", f"{run.volume}:/pki:ro", "--platform",
                   run.arch.platform, *e2e.qemu_env(run.arch), run.image,
                   *client_command(async_io, cid=cid)]
    client = e2e.docker(*client_args, timeout=90, check=False)
    if client.returncode:
        raise RuntimeError(f"{suffix}: client failed ({client.returncode}): {client.stderr[-1200:]}")
    check_client(client.stdout, async_io)
    e2e.docker("stop", names["proxy"], check=False)
    proxy_logs = e2e.docker("logs", names["proxy"], check=False).stdout
    proxy_summary = [row for row in e2e.events(proxy_logs) if row.get("event") == "attack-summary"]
    if len(proxy_summary) != 1 or proxy_summary[0].get("plaintext_leaks"):
        raise RuntimeError(f"{suffix}: proxy observed unprotected inner request or handshake bytes")
    front_logs = e2e.docker("logs", names["front"], check=False).stdout
    front_events = e2e.events(front_logs)
    if async_io:
        if not any(row.get("event") == "forward" and row.get("name") == INNER for row in front_events):
            raise RuntimeError(f"{suffix}: Tokio front did not report forwarding the inner name")
        backend_logs = e2e.docker("logs", names["backend"], check=False).stdout
        if not any(row.get("event") == "connection" for row in e2e.events(backend_logs)):
            raise RuntimeError(f"{suffix}: backend did not report its accepted DTLS connection")
    elif not any(row.get("event") == "validated" for row in front_events):
        raise RuntimeError(f"{suffix}: blocking front did not report backend-cookie address validation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="browntls-e2e:amd64")
    parser.add_argument("--arch", choices=e2e.ARCHES, default="amd64")
    parser.add_argument("--skip-proxy-build", action="store_true")
    parser.add_argument("--cid-only", action="store_true",
                        help="run only Tokio split with backend-routed CIDs")
    args = parser.parse_args()
    if not args.skip_proxy_build:
        e2e.docker("build", "--pull", "-t", PROXY_IMAGE, "-f",
                    str(e2e.E2E_DIR / "peer" / "dtls-split-proxy.Dockerfile"),
                    str(e2e.E2E_DIR / "peer"), timeout=300)
    if not e2e.image_exists(PROXY_IMAGE):
        raise RuntimeError(f"missing proxy image {PROXY_IMAGE}; build it or omit --skip-proxy-build")
    for mode in ("psk", "mtls"):
        if args.cid_only:
            suite = e2e.Suite("dtls-split-cid", "DTLS ECH split CID exchange",
                              "browntls", "alpine", frozenset())
            with e2e.Run(e2e.ARCHES[args.arch], suite, args.image) as run:
                provision(run, mode)
                run_case(run, mode, True, cid=True)
                print(f"{mode} Tokio: CID exchange through ECH split", flush=True)
            continue
        for async_io in (False, True):
            suite = e2e.Suite("dtls-split", "Protected DTLS ECH split", "browntls", "alpine", frozenset())
            with e2e.Run(e2e.ARCHES[args.arch], suite, args.image) as run:
                provision(run, mode)
                run_case(run, mode, async_io)
                print(f"{mode} {'Tokio' if async_io else 'blocking'}: accepted ECH and exchanged data", flush=True)
        suite = e2e.Suite("dtls-split-attack", "Protected DTLS ECH split attack", "browntls", "alpine", frozenset())
        with e2e.Run(e2e.ARCHES[args.arch], suite, args.image) as run:
            provision(run, mode)
            run_case(run, mode, False, attack=True)
            print(f"{mode}: forged-fragment negative case stayed unvalidated and within 3x", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (e2e.DockerError, RuntimeError, OSError, ValueError) as error:
        print(f"DTLS split E2E failed: {error}", file=sys.stderr)
        sys.exit(1)
