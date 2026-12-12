#!/usr/bin/env python3
"""Two-leg UDP proxy with bounded plaintext and amplification observations."""

import argparse
import hashlib
import json
import selectors
import signal
import socket

HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def endpoint(value):
    host, port = value.rsplit(":", 1)
    return host, int(port)


def raw_forged_fragment():
    body = bytes(43)
    hello = (b"\x02" + len(body).to_bytes(3, "big") + b"\x00\x00\x00"
             + len(body).to_bytes(3, "big") + body)
    return b"\x16\xfe\xfd\x00\x00" + bytes(6) + len(hello).to_bytes(2, "big") + hello


def dtls_records(packet):
    """Yield (content type, epoch) for complete records in one UDP datagram."""
    offset = 0
    while offset < len(packet):
        first = packet[offset]
        if first & 0xe0 == 0x20:
            # The split tunnel uses the no-CID DTLS 1.3 unified header:
            # first byte, 16-bit sequence number, and 16-bit record length.
            if offset + 5 > len(packet):
                return
            size = int.from_bytes(packet[offset + 3:offset + 5], "big")
            end = offset + 5 + size
            if end > len(packet):
                return
            yield 23, first & 0x03
            offset = end
            continue
        if offset + 13 > len(packet):
            return
        size = int.from_bytes(packet[offset + 11:offset + 13], "big")
        end = offset + 13 + size
        if end > len(packet):
            return
        yield first, int.from_bytes(packet[offset + 3:offset + 5], "big")
        offset = end


def handshake_fragments(packet):
    """Yield bounded epoch-zero DTLS handshake fragments from a datagram."""
    offset = 0
    while offset + 13 <= len(packet):
        if packet[offset] & 0xe0 == 0x20:
            return
        size = int.from_bytes(packet[offset + 11:offset + 13], "big")
        end = offset + 13 + size
        if end > len(packet):
            return
        if packet[offset] == 22 and packet[offset + 3:offset + 5] == b"\x00\x00":
            body = packet[offset + 13:end]
            at = 0
            while at + 12 <= len(body):
                total = int.from_bytes(body[at + 1:at + 4], "big")
                start = int.from_bytes(body[at + 6:at + 9], "big")
                length = int.from_bytes(body[at + 9:at + 12], "big")
                following = at + 12 + length
                if following > len(body):
                    break
                if total <= 65536 and start + length <= total:
                    seq = int.from_bytes(body[at + 4:at + 6], "big")
                    yield body[at], seq, total, start, body[at + 12:following]
                at = following
        offset = end


class HelloReassembler:
    """Small test-only reassembler for fragmented plaintext hello messages."""

    def __init__(self):
        self.pending = {}

    def push(self, packet):
        for kind, seq, total, offset, fragment in handshake_fragments(packet):
            if kind not in (1, 2) or total == 0:
                continue
            key = (kind, seq, total)
            if key not in self.pending:
                if len(self.pending) >= 8:
                    self.pending.clear()
                self.pending[key] = (bytearray(total), bytearray(total), 0)
            data, mask, received = self.pending[key]
            conflict = False
            for index, byte in enumerate(fragment, offset):
                if mask[index]:
                    if data[index] != byte:
                        conflict = True
                        break
                else:
                    data[index] = byte
                    mask[index] = 1
                    received += 1
            if conflict:
                self.pending.pop(key, None)
                continue
            if received == total:
                self.pending.pop(key, None)
                yield kind, bytes(data)
            else:
                self.pending[key] = (data, mask, received)


def handshake_messages(packet):
    """Yield complete epoch-zero messages contained in one datagram."""
    yield from HelloReassembler().push(packet)


def hello_cookie(body, *, client):
    """Read the RFC 8446 cookie extension from a complete DTLS hello."""
    if len(body) < 35:
        return None
    at = 34
    try:
        at += 1 + body[at]  # legacy session ID
        if client:
            at += 1 + body[at]  # DTLS legacy cookie
            at += 2 + int.from_bytes(body[at:at + 2], "big")  # cipher suites
            at += 1 + body[at]  # compression methods
        else:
            at += 3  # selected cipher suite and compression method
        limit = at + 2 + int.from_bytes(body[at:at + 2], "big")
        at += 2
        if limit != len(body):
            return None
        while at + 4 <= limit:
            kind = int.from_bytes(body[at:at + 2], "big")
            length = int.from_bytes(body[at + 2:at + 4], "big")
            at += 4
            if at + length > limit:
                return None
            if kind == 44 and length >= 3:
                value = body[at:at + length]
                cookie_len = int.from_bytes(value[:2], "big")
                return value[2:] if cookie_len == length - 2 else None
            at += length
    except IndexError:
        return None
    return None


def cookie_digest(cookie):
    return hashlib.sha256(cookie).hexdigest() if cookie else None


def clear_epoch_zero_server_hello(packet):
    """Detect a clear ServerHello after any coalesced protected records.

    Return None for a truncated record, which must fail observation.
    """
    offset = 0
    while offset < len(packet):
        if packet[offset] & 0xe0 == 0x20:
            if offset + 5 > len(packet):
                return None
            size = int.from_bytes(packet[offset + 3:offset + 5], "big")
            end = offset + 5 + size
        else:
            if offset + 13 > len(packet):
                return None
            size = int.from_bytes(packet[offset + 11:offset + 13], "big")
            end = offset + 13 + size
            epoch = int.from_bytes(packet[offset + 3:offset + 5], "big")
            if (packet[offset] == 22 and epoch == 0 and size >= 13
                    and packet[offset + 13] == 2):
                return True
        if end > len(packet):
            return None
        offset = end
    return False


def run(args):
    selector = selectors.DefaultSelector()
    relay_in = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_in = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for sock, port in ((relay_in, args.listen_relay), (client_in, args.listen_client)):
        sock.bind(("0.0.0.0", port))
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ, ("ingress", None))
    relay_peer = endpoint(args.relay)
    client_peer = endpoint(args.front)
    relay_out = client_out = None
    front_addr = None
    client_addr = None
    injected = 0
    replayed = 0
    mutated = 0
    hrr_forwarded = False
    ch2_seen = False
    hrr_digest = None
    ch2_digest = None
    client_hello_meta = []
    first_app_packet = None
    input_bytes = output_bytes = observed = 0
    leaks = []
    protected_seen = False
    running = True
    client_hello_reader = HelloReassembler()
    client_retry_reader = HelloReassembler()

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def observe_outer(data):
        nonlocal protected_seen
        if b"protected DTLS split request" in data or b"dtls-inner.test" in data:
            leaks.append("known plaintext marker appeared in outer UDP")
        records = list(dtls_records(data))
        if any(kind == 23 and epoch == 3 for kind, epoch in records):
            protected_seen = True
        if protected_seen:
            clear = clear_epoch_zero_server_hello(data)
            if clear is None:
                leaks.append("truncated outer UDP datagram")
            elif clear:
                leaks.append("clear epoch-zero ServerHello/HelloRetryRequest after protected data")

    def observe_client_hello(data):
        nonlocal ch2_seen, ch2_digest
        for kind, body in client_hello_reader.push(data):
            if kind == 1:
                digest = cookie_digest(hello_cookie(body, client=True))
                if len(client_hello_meta) < 8:
                    client_hello_meta.append((len(body), body.find(b"\x00\x2c"), digest))
            if kind == 1 and hrr_digest is not None:
                if digest == hrr_digest:
                    ch2_seen = True
                    ch2_digest = digest

    def observe_client_retry(data):
        nonlocal hrr_forwarded, hrr_digest
        for kind, body in client_retry_reader.push(data):
            if kind == 2 and body[2:34] == HRR_RANDOM:
                digest = cookie_digest(hello_cookie(body, client=False))
                if digest is not None:
                    hrr_forwarded = True
                    hrr_digest = digest

    while running:
        for key, _ in selector.select(0.25):
            sock = key.fileobj
            kind, peer = key.data
            data, address = sock.recvfrom(65535)
            if kind == "ingress" and sock is relay_in:
                front_addr = address
                if relay_out is None:
                    relay_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    relay_out.connect(relay_peer)
                    relay_out.setblocking(False)
                    selector.register(relay_out, selectors.EVENT_READ, ("relay-reply", None))
                observed += 1
                observe_outer(data)
                records = list(dtls_records(data))
                if any(kind == 23 and epoch == 3 for kind, epoch in records):
                    if first_app_packet is None:
                        first_app_packet = data
                    if args.attack and ch2_seen and injected == 0:
                        relay_out.send(first_app_packet)
                        replayed = 1
                        changed = bytearray(data)
                        changed[-1] ^= 1
                        relay_out.send(changed)
                        mutated = 1
                        relay_in.sendto(raw_forged_fragment(), front_addr)
                        injected = 1
                relay_out.send(data)
            elif kind == "ingress" and sock is client_in:
                client_addr = address
                input_bytes += len(data)
                observe_client_hello(data)
                if client_out is None:
                    client_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    client_out.connect(client_peer)
                    client_out.setblocking(False)
                    selector.register(client_out, selectors.EVENT_READ, ("client-reply", None))
                client_out.send(data)
            elif kind == "client-reply":
                if client_addr is not None:
                    observe_client_retry(data)
                    client_in.sendto(data, client_addr)
                    output_bytes += len(data)
            elif kind == "relay-reply":
                observe_outer(data)
                if front_addr is not None and (not args.attack or not ch2_seen):
                    relay_in.sendto(data, front_addr)
    print(json.dumps({"event": "attack-summary", "injected": injected,
                      "hrr_forwarded": hrr_forwarded, "ch2_seen": ch2_seen,
                      "hrr_digest": hrr_digest, "ch2_digest": ch2_digest,
                      "client_hello_meta": client_hello_meta,
                      "replayed": replayed, "mutated": mutated,
                      "input_bytes": input_bytes, "output_bytes": output_bytes,
                      "outer_datagrams": observed, "plaintext_leaks": leaks}), flush=True)


def run_inner(args):
    """Observe actual backend retry and second hello on the loopback hop."""
    incoming = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    incoming.bind(("127.0.0.1", args.listen_inner))
    backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    backend.connect(endpoint(args.backend_target))
    incoming.setblocking(False)
    backend.setblocking(False)
    selector = selectors.DefaultSelector()
    selector.register(incoming, selectors.EVENT_READ, "from-relay")
    selector.register(backend, selectors.EVENT_READ, "from-backend")
    print(json.dumps({"event": "listening", "role": "inner-observer"}), flush=True)
    relay_addr = None
    hrr_digest = None
    ch2_digest = None
    relay_hello_meta = []
    running = True
    relay_hello_reader = HelloReassembler()
    backend_retry_reader = HelloReassembler()

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while running:
        for key, _ in selector.select(0.25):
            data, address = key.fileobj.recvfrom(65535)
            if key.data == "from-relay":
                relay_addr = address
                for kind, body in relay_hello_reader.push(data):
                    if kind == 1:
                        digest = cookie_digest(hello_cookie(body, client=True))
                        if len(relay_hello_meta) < 8:
                            relay_hello_meta.append((len(body), body.find(b"\x00\x2c"), digest))
                    if kind == 1 and hrr_digest is not None:
                        if digest == hrr_digest:
                            ch2_digest = digest
                backend.send(data)
            else:
                for kind, body in backend_retry_reader.push(data):
                    if kind == 2 and body[2:34] == HRR_RANDOM:
                        hrr_digest = cookie_digest(hello_cookie(body, client=False))
                if relay_addr is not None:
                    incoming.sendto(data, relay_addr)
    print(json.dumps({"event": "inner-summary", "hrr_digest": hrr_digest,
                      "ch2_digest": ch2_digest,
                      "relay_hello_meta": relay_hello_meta}), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--front")
    parser.add_argument("--relay")
    parser.add_argument("--listen-relay", type=int)
    parser.add_argument("--listen-client", type=int)
    parser.add_argument("--listen-inner", type=int)
    parser.add_argument("--backend-target")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--attack", action="store_true")
    mode.add_argument("--relay-only", action="store_true")
    mode.add_argument("--inner-observer", action="store_true")
    args = parser.parse_args()
    if args.inner_observer:
        if args.listen_inner is None or args.backend_target is None:
            parser.error("--inner-observer requires --listen-inner and --backend-target")
        run_inner(args)
    else:
        if None in (args.front, args.relay, args.listen_relay, args.listen_client):
            parser.error("front/relay addresses and listen ports are required")
        run(args)


if __name__ == "__main__":
    main()
