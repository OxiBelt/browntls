#!/usr/bin/env python3
"""Decrypt captured browntls connections with Wireshark and the browntls
key log (RFC 9850).

tshark (Wireshark 4.6.4 with patched/wireshark/wireshark-dtls-ech.patch,
tests/e2e/peer/tshark.Dockerfile) captures one connection between a
browntls client and a browntls server, each writing its own key log, then
decrypts the capture with each log in turn. Wireshark is the independent
reader: it must find the request and the reply in the decrypted application
data and decrypt the handshake messages that (D)TLS 1.3 encrypts (TLS and
DTLS 1.2: the Finished). With Encrypted Client Hello, over TLS 1.3 and DTLS
1.3, it must also decrypt the inner ClientHello with the log's `ECH_SECRET`
and `ECH_CONFIG` records (RFC 9850 §2.3) and show its server name; with
those two records removed it must decrypt nothing, since the traffic
secrets are logged under the inner ClientHello's random. Without ECH, an
empty key log must decrypt nothing either. Upstream Wireshark 4.6.4
decrypts ECH over TLS only; the patch adds DTLS 1.3 (RFC 9849 §5.1-§5.2).

With ECH, Wireshark computes the ServerHello's acceptance confirmation
from the inner transcript (RFC 9849 §7.2), and it must equal the one
received. The HelloRetryRequest cases (and every DTLS 1.3 one: the browntls
DTLS server always asks for a cookie) must also show the HelloRetryRequest's
confirmation equal to Wireshark's computation (§7.2.1) and an inner
ClientHello decrypted after the HelloRetryRequest. Once that confirmation
matched, Wireshark opens every ClientHello after the first with the HPKE
context's next nonce, so a retransmitted first ClientHello does not decrypt
there; it keeps the inner random, under which the secrets are logged, only
if the ServerHello's confirmation matched too. tshark reads the capture in
two passes: it computes a confirmation only after dissecting the message
that carries it, and shows the computation on the second pass.

The capture container owns the network namespace and the server's network
alias; the server joins it (`--network container:`), so the capture outlives
the server. Key logs and the capture stay in the run's volume, which the run
removes; nothing here prints a secret.

    python3 -B tests/e2e/e2e.py build --arch amd64 --key-log --tag browntls-e2e:key-log
    python3 -B tests/e2e/key_log_wireshark.py --image browntls-e2e:key-log --build-peer
"""

import argparse
import dataclasses
import re
import sys
import time

import e2e

NAME = e2e.SERVER_ALIAS
MESSAGE = "key log wireshark payload"
REPLY = MESSAGE[::-1]
SUITE = e2e.Suite("tshark", "Wireshark tshark 4.6", "wireshark", "tshark", frozenset())
CAPTURE = "/capture"
PCAP = f"{CAPTURE}/pcap/connection.pcapng"
KEYS = f"{CAPTURE}/keys"
PKI = "/pki/ecdsa-p256"
# browntls-e2e runs as this user and must write its key log.
BROWNTLS_UID = "65532:65532"
# Handshake messages that only a decrypting reader sees: EncryptedExtensions,
# Certificate, CertificateVerify and Finished in (D)TLS 1.3, the Finished in
# (D)TLS 1.2.
DECRYPTED_HANDSHAKE = {"1.3": {"8", "11", "15", "20"}, "1.2": {"20"}}


@dataclasses.dataclass(frozen=True)
class Case:
    """One connection: (D)TLS `version`, with or without ECH. `hrr`
    forces a HelloRetryRequest over TLS: the server takes P-256 alone and
    the client sends its first share for X25519MLKEM768."""

    name: str
    version: str
    dtls: bool = False
    ech: bool = False
    hrr: bool = False

    @property
    def retries(self) -> bool:
        """Whether the server sends a HelloRetryRequest: when forced, and
        always over DTLS 1.3, where the browntls server validates the
        client's address with a cookie (RFC 9147 §5.1)."""
        return self.hrr or (self.dtls and self.version == "1.3")

    @property
    def protocol(self) -> str:
        """Wireshark's dissector, which prefixes its field names."""
        return "dtls" if self.dtls else "tls"

    @property
    def decode_as(self) -> str:
        """Wireshark's `-d` for the server's port. Wireshark picks a UDP or
        TCP dissector by port, the lower first, and only then tries its
        heuristics; a client's ephemeral port that Wireshark registers for
        another protocol (44818 is EtherNet/IP) would otherwise claim every
        frame, and none would be read as (D)TLS."""
        transport = "udp" if self.dtls else "tcp"
        return f"{transport}.port=={e2e.PORT},{self.protocol}"


CASES = (
    Case("tls13", "1.3"),
    Case("tls13-ech", "1.3", ech=True),
    Case("tls13-ech-hrr", "1.3", ech=True, hrr=True),
    Case("tls12", "1.2"),
    Case("dtls13", "1.3", dtls=True),
    # DTLS ECH needs the patch (peer/patched/wireshark/).
    Case("dtls13-ech", "1.3", dtls=True, ech=True),
    Case("dtls13-ech-hrr", "1.3", dtls=True, ech=True, hrr=True),
    Case("dtls12", "1.2", dtls=True),
)


def commands(case: Case) -> tuple[list[str], list[str]]:
    """The browntls server and client of `case`, both writing key logs."""
    prefix = "dtls-" if case.dtls else ""
    server = [f"{prefix}server", "--listen", f"0.0.0.0:{e2e.PORT}", "--accept", "1"]
    server += ["--tls", case.version, "--cert", f"{PKI}/server.pem", "--key", f"{PKI}/server.key"]
    server.append("--key-log")
    client = [f"{prefix}client", "--connect", f"{NAME}:{e2e.PORT}", "--server-name", NAME]
    client += ["--ca", f"{PKI}/ca.pem", "--tls", case.version, "--message", MESSAGE]
    client += ["--wait", str(e2e.CONNECT_WAIT), "--key-log"]
    if case.ech:
        public = f"{e2e.ECH_PUBLIC_NAME},{PKI}/public.pem,{PKI}/public.key"
        server += ["--sni-cert", public]
        server += ["--ech-config", e2e.ech_file("current", "ech-config")]
        server += ["--ech-key", e2e.ech_file("current", "ech-key")]
        client += ["--ech-config-list", e2e.ech_file("current", "ech-config-list")]
    if case.hrr:
        server += ["--group", "secp256r1"]
        client += ["--group", "X25519MLKEM768", "--group", "secp256r1"]
    return server, client


# The columns of tshark_command's lines.
COLUMNS = 7


def tshark_command(case: Case, key_log: str) -> list[str]:
    """Reads the capture with `key_log` in two passes: one line per frame,
    the handshake types, server names, ClientHello types (0 outer, 1 inner),
    the ECH confirmations received in a HelloRetryRequest and in a
    ServerHello, the ones Wireshark computed for them, and application data
    in hex, tab-separated."""
    p = case.protocol
    fields = [
        f"{p}.handshake.type",
        f"{p}.handshake.extensions_server_name",
        f"{p}.ech.client_hello_type",
        f"{p}.ech.confirmation",
        f"{p}.handshake.ech_confirm",
        f"{p}.handshake.ech_confirm_compute",
        "data.data",
    ]
    cmd = ["tshark", "-n", "-2", "-r", PCAP, "-d", case.decode_as]
    cmd += ["-o", f"tls.keylog_file:{key_log}", "-Y", p]
    cmd += ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in fields:
        cmd += ["-e", f]
    return cmd


@dataclasses.dataclass
class Decrypted:
    """What tshark showed of a capture with one key log."""

    handshake: set[str] = dataclasses.field(default_factory=set)
    names: set[str] = dataclasses.field(default_factory=set)
    hello_types: set[str] = dataclasses.field(default_factory=set)
    # Frames holding an inner ClientHello, and those after the first
    # HelloRetryRequest. Both inner ClientHellos carry the same random (RFC
    # 8446 §4.1.2), which does not tell them apart.
    inner_hellos: int = 0
    inner_hellos_after_hrr: int = 0
    # ECH confirmations equal to Wireshark's computation, and the others
    # (different, or not computed).
    hrr_confirmed: int = 0
    server_hello_confirmed: int = 0
    unconfirmed: int = 0
    data: list[bytes] = dataclasses.field(default_factory=list)

    def saw(self, text: str) -> bool:
        return any(text.encode() in d for d in self.data)

    def summary(self) -> str:
        return (
            f"handshake types {sorted(self.handshake)}, server names {sorted(self.names)}, "
            f"ClientHello types {sorted(self.hello_types)}, {self.inner_hellos} inner "
            f"ClientHellos ({self.inner_hellos_after_hrr} after a HelloRetryRequest), "
            f"ECH confirmations matching Wireshark's: {self.hrr_confirmed} in a "
            f"HelloRetryRequest, {self.server_hello_confirmed} in a ServerHello, "
            f"{self.unconfirmed} not matching, request "
            f"{'found' if self.saw(MESSAGE) else 'missing'}, reply "
            f"{'found' if self.saw(REPLY) else 'missing'}"
        )


def values(column: str) -> list[str]:
    return [v for v in column.split(",") if v]


def parse(output: str) -> Decrypted:
    seen = Decrypted()
    after_hrr = False
    for line in output.splitlines():
        cols = (line.split("\t") + [""] * COLUMNS)[:COLUMNS]
        handshake, names, hello_types, hrr, server_hello, computed, data = cols
        seen.handshake.update(values(handshake))
        seen.names.update(values(names))
        types = values(hello_types)
        seen.hello_types.update(types)
        seen.inner_hellos += "1" in types
        seen.inner_hellos_after_hrr += after_hrr and "1" in types
        # Wireshark adds its computation after each received confirmation,
        # the HelloRetryRequest's before the ServerHello's.
        received = [("hrr", v) for v in values(hrr)] + [("sh", v) for v in values(server_hello)]
        computed_values = values(computed)
        if len(computed_values) != len(received):
            seen.unconfirmed += len(received)
        else:
            for (where, v), c in zip(received, computed_values):
                if v != c:
                    seen.unconfirmed += 1
                elif where == "hrr":
                    seen.hrr_confirmed += 1
                else:
                    seen.server_hello_confirmed += 1
        after_hrr = after_hrr or bool(values(hrr))
        for chunk in data.split(","):
            if chunk:
                try:
                    seen.data.append(bytes.fromhex(chunk.replace(":", "")))
                except ValueError:
                    raise RuntimeError("tshark printed application data that is not hex") from None
    return seen


def problems(case: Case, seen: Decrypted) -> list[str]:
    """What is missing from a decryption with a complete key log."""
    out = []
    missing = DECRYPTED_HANDSHAKE[case.version] - seen.handshake
    if missing:
        out.append(f"encrypted handshake messages {sorted(missing)} not decrypted")
    for what, text in (("request", MESSAGE), ("reply", REPLY)):
        if not seen.saw(text):
            out.append(f"the {what} is not in the decrypted application data")
    if case.ech:
        if NAME not in seen.names or e2e.ECH_PUBLIC_NAME not in seen.names:
            out.append(f"server names {sorted(seen.names)}: the inner one is not decrypted")
        if "1" not in seen.hello_types:
            out.append("no inner ClientHello")
        if seen.server_hello_confirmed == 0:
            out.append("no ServerHello ECH confirmation equal to Wireshark's")
        if seen.unconfirmed:
            out.append(f"{seen.unconfirmed} ECH confirmations not equal to Wireshark's")
        if case.retries:
            if seen.hrr_confirmed == 0:
                out.append("no HelloRetryRequest ECH confirmation equal to Wireshark's")
            if seen.inner_hellos_after_hrr == 0:
                out.append("no inner ClientHello decrypted after the HelloRetryRequest")
    return out


def control_problems(case: Case, seen: Decrypted) -> list[str]:
    """What a key log without the ECH records (or an empty one) must not
    decrypt."""
    out = []
    if seen.saw(MESSAGE) or seen.saw(REPLY):
        out.append("application data decrypted")
    if seen.handshake & DECRYPTED_HANDSHAKE[case.version] - {"20"}:
        out.append("encrypted handshake messages decrypted")
    if case.ech and NAME in seen.names:
        out.append("the inner server name decrypted")
    return out


def key_log_labels(text: str) -> set[str]:
    """The labels of a key log, without reading anything else of it."""
    return {line.split(" ", 1)[0] for line in text.splitlines() if line and line[0] != "#"}


class CaptureRun(e2e.Run):
    def _common(self, name: str, browntls: bool) -> list[str]:
        return [*super()._common(name, browntls), "-v", f"{self.volume}:{CAPTURE}"]

    def peer_shell(self, script: str, read_only: bool = True) -> str:
        mode = ":ro" if read_only else ""
        return e2e.docker(
            "run", "--rm", "--log-driver=none", *self.label(),
            "-v", f"{self.volume}:{CAPTURE}{mode}", "--entrypoint", "sh", self.peer, "-ec", script,
            timeout=120,
        ).stdout

    def capture(self, case: Case) -> e2e.Container:
        """Starts tshark on its own network namespace, which carries the
        server's alias, and waits until it captures."""
        self.peer_shell(
            f"rm -rf {KEYS} {CAPTURE}/pcap && mkdir -m 700 {KEYS} {CAPTURE}/pcap"
            f" && chown {BROWNTLS_UID} {KEYS}",
            read_only=False,
        )
        name = self.next_name("capture")
        transport = "udp" if case.dtls else "tcp"
        e2e.docker(
            "run", "-d", "--name", name, *self.label(), "--network", self.network,
            "--network-alias", NAME, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            "-v", f"{self.volume}:{CAPTURE}", "--entrypoint", "tshark", self.peer,
            "-n", "-i", "eth0", "-f", f"{transport} port {e2e.PORT}", "-w", PCAP,
        )
        # tshark prints "Capturing on" before it starts dumpcap; dumpcap
        # writes and flushes the file's header only once the interface is
        # open, so a header means the capture has begun.
        deadline = time.monotonic() + e2e.CONNECT_WAIT
        while time.monotonic() < deadline:
            if e2e.docker("exec", name, "test", "-s", PCAP, check=False).returncode == 0:
                return e2e.Container(name)
            time.sleep(0.2)
        logs = e2e.docker("logs", name, check=False)
        tail = " | ".join(line for line in (logs.stdout + logs.stderr).splitlines()[-3:] if line.strip())
        raise RuntimeError(f"tshark did not start capturing: {tail}")

    def frames(self, capture: e2e.Container) -> int:
        """Frames in the capture file so far."""
        out = e2e.docker(
            "exec", capture.name, "sh", "-c",
            f"tshark -n -r {PCAP} -T fields -e frame.number 2>/dev/null | wc -l", check=False,
        ).stdout
        return int(out.strip() or 0)

    def drain(self, capture: e2e.Container) -> None:
        """Waits until the capture file stops growing. libpcap's TPACKET_V3
        ring hands packets to dumpcap only when a block fills or its 250 ms
        timeout expires, and dumpcap stops without draining the ring, so
        stopping it right after a short connection can lose all of it."""
        deadline = time.monotonic() + e2e.CONNECT_WAIT
        last = -1
        while time.monotonic() < deadline:
            time.sleep(0.5)
            count = self.frames(capture)
            if count > 0 and count == last:
                return
            last = count

    def start_in(self, capture: e2e.Container, cmd: list[str], env: dict[str, str]) -> e2e.Container:
        """Starts the browntls server in the capture's network namespace."""
        name = self.next_name("server")
        args = ["run", "-d", "--name", name, *self.label(), "--network", f"container:{capture.name}"]
        args += ["-v", f"{self.volume}:/pki:ro", "-v", f"{self.volume}:{CAPTURE}"]
        args += ["--platform", self.arch.platform]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        e2e.docker(*args, self.image, *cmd)
        return e2e.Container(name)

    def stop_capture(self, capture: e2e.Container) -> str:
        e2e.docker("kill", "-s", "INT", capture.name, check=False)
        e2e.docker("wait", capture.name, timeout=30, check=False)
        logs = e2e.docker("logs", capture.name, check=False)
        e2e.docker("rm", "-f", capture.name, check=False)
        return logs.stdout + logs.stderr


def connection_problems(case: Case, events: list[dict]) -> list[str]:
    """What a side's `connection` events say against `case`: the ECH
    status, and the HelloRetryRequest when the case forces one."""
    ech = "Accepted" if case.ech else "NotOffered"
    if not any(e.get("ech") == ech for e in events):
        return [f"no connection with ECH {ech}"]
    if case.hrr and not any(e.get("handshake") == "FullWithHelloRetryRequest" for e in events):
        return ["no connection with a HelloRetryRequest"]
    return []


def connection(run: CaptureRun, case: Case) -> None:
    """Runs and captures the connection of `case`."""
    server_cmd, client_cmd = commands(case)
    capture = run.capture(case)
    server = run.start_in(capture, server_cmd, {"SSLKEYLOGFILE": f"{KEYS}/server.keys"})
    if not run.wait_for_log(server, '"event":"listening"', e2e.CONNECT_WAIT):
        raise RuntimeError("browntls server did not start listening")
    client = run.run_client(run.image, client_cmd, {"SSLKEYLOGFILE": f"{KEYS}/client.keys"})
    server = run.finish_server(server, 20)
    run.drain(capture)
    captured = run.stop_capture(capture)
    if client.exit_code != 0 or server.exit_code != 0:
        raise RuntimeError(
            f"connection failed (client status {client.exit_code}, server status "
            f"{server.exit_code}): {client.stderr.strip()[-300:]}"
        )
    for role, c in (("client", client), ("server", server)):
        events = [e for e in e2e.events(c.stdout) if e.get("event") == "connection"]
        for p in connection_problems(case, events):
            raise RuntimeError(f"browntls {role} reported {p}")
    count = re.search(r"^(\d+) packets? captured", captured, re.MULTILINE)
    if count is None or count.group(1) == "0":
        tail = " | ".join(line for line in captured.splitlines()[-3:] if line.strip())
        raise RuntimeError(f"tshark captured nothing: {tail}")


def capture_summary(run: CaptureRun, case: Case) -> str:
    """What the capture holds, without any payload: for a failure."""
    out = run.peer_shell(
        f"tshark -n -r {PCAP} -d {case.decode_as} -T fields -e frame.protocols"
        " -e tcp.flags.syn 2>/dev/null"
    )
    frames = [line.split("\t") for line in out.splitlines() if line]
    decoded = sum(case.protocol in f[0].split(":") for f in frames)
    syn = any(len(f) > 1 and f[1] in ("1", "True") for f in frames)
    return f"capture: {len(frames)} frames, {decoded} {case.protocol}, SYN {'seen' if syn else 'not seen'}"


def qualify(run: CaptureRun, case: Case) -> list[str]:
    connection(run, case)
    found = []
    labels = {"ECH_SECRET", "ECH_CONFIG"} if case.ech else set()
    for role in ("client", "server"):
        log = f"{KEYS}/{role}.keys"
        have = key_log_labels(run.peer_shell(f"cat {log}"))
        if not labels <= have:
            found.append(f"{role} key log has no {sorted(labels - have)}")
        seen = parse(run.peer_shell(" ".join(tshark_command(case, log)) + " 2>/dev/null"))
        found += [f"with the {role} key log: {p} ({seen.summary()})" for p in problems(case, seen)]
        # The control: the same log without its ECH records, or no log.
        control = "/tmp/no-ech.keys" if case.ech else "/dev/null"
        script = f"grep -v '^ECH_' {log} > {control}; " if case.ech else ""
        script += " ".join(tshark_command(case, control)) + " 2>/dev/null"
        seen = parse(run.peer_shell(script))
        what = "without its ECH records" if case.ech else "replaced by an empty one"
        found += [
            f"with the {role} key log {what}: {p} ({seen.summary()})"
            for p in control_problems(case, seen)
        ]
    if found:
        found.append(capture_summary(run, case))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", required=True, help="browntls E2E image built with --key-log")
    parser.add_argument("--build-peer", action="store_true", help="build the tshark peer image first")
    parser.add_argument("--case", action="append", choices=[c.name for c in CASES])
    args = parser.parse_args()
    if args.build_peer:
        e2e.build_peer_image(SUITE.peer_image)
    if not e2e.image_exists(args.image) or not e2e.image_exists(e2e.peer_image_tag(SUITE.peer_image)):
        print("the key-log image and the tshark image are required", file=sys.stderr)
        return 1
    cases = [c for c in CASES if not args.case or c.name in args.case]
    failed = 0
    with CaptureRun(e2e.ARCHES["amd64"], SUITE, args.image) as run:
        run.generate_pki(NAME)
        run.generate_ech_keys()
        version = run.peer_shell("tshark --version 2>/dev/null | head -n 1").strip()
        print(f"peer: {version}", flush=True)
        for case in cases:
            try:
                found = qualify(run, case)
            except (OSError, RuntimeError, e2e.DockerError) as error:
                found = [str(error)]
            print(f"{'ok  ' if not found else 'FAIL'} {case.name}", flush=True)
            for p in found:
                print(f"     {p}", flush=True)
            failed += bool(found)
    print(f"{len(cases) - failed}/{len(cases)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
