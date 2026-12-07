#!/usr/bin/env python3
"""Reference model of TLS-PWD (RFC 8492), written from the RFC text alone.

This script is test tooling, not part of browntls. It is an independent,
straightforward (variable-time, unblinded) model of the parts of RFC 8492
that browntls implements, used to produce known-answer vectors for curves
that the RFC's own example does not cover:

1. It replays RFC 8492 Appendix A (brainpoolP256r1, which browntls does
   not implement) as corrected by the verified erratum 5727
   (https://www.rfc-editor.org/errata/eid5727; the published appendix
   used a password element from an earlier draft) and checks every value
   it prints: the salted base (section 3.4), the password element's
   x-coordinate (section 4.4.1), both commits (section 4.4.4), the
   premaster secret (section 4.6) and the TLS 1.2 master secret. This
   pins down the interpretation of the hunting-and-pecking loop (counter
   and prime encoding, PRF, the n-bit value, the choice of y by the
   seed's low bit).
2. It writes vectors.json: password elements, commits and premaster
   secrets for secp256r1, secp384r1 and secp521r1 with SHA-256 and SHA-384,
   and AES-SIV username protection (section 4.3) on secp256r1,
   secp384r1 and secp521r1, which the Rust tests check browntls against.

Only the Python standard library is used. Run from anywhere:

    python3 -B generate.py            # check Appendix A, rewrite vectors
    python3 -B generate.py --check    # check Appendix A and the vectors

The model takes RFC 8492's "[0..n]" for the n-bit value of a longer PRF
output as its first n bits read as a big-endian integer (only secp521r1,
where n = 585 is not a multiple of eight, depends on this).
"""

import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors.json")

LABEL = b"TLS-PWD Hunting And Pecking"


class Curve:
    def __init__(self, name, p, a, b, gx, gy, q):
        self.name, self.p, self.a, self.b, self.q = name, p, a, b, q
        self.g = (gx, gy)
        self.bits = p.bit_length()
        self.len = (self.bits + 7) // 8

    def on_curve(self, pt):
        x, y = pt
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        (x1, y1), (x2, y2) = p1, p2
        p = self.p
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if p1 == p2:
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, k, pt):
        acc = None
        while k:
            if k & 1:
                acc = self.add(acc, pt)
            pt = self.add(pt, pt)
            k >>= 1
        return acc

    def neg(self, pt):
        return (pt[0], (-pt[1]) % self.p)

    def sqrt(self, v):
        assert self.p % 4 == 3
        r = pow(v, (self.p + 1) // 4, self.p)
        return r if r * r % self.p == v % self.p else None

    def encode(self, pt):
        return b"\x04" + pt[0].to_bytes(self.len, "big") + pt[1].to_bytes(self.len, "big")


def h(n):
    return int(n.replace(" ", "").replace("\n", ""), 16)


BRAINPOOL_P256R1 = Curve(
    "brainpoolP256r1",
    h("a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377"),
    h("7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9"),
    h("26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6"),
    h("8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262"),
    h("547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997"),
    h("a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7"),
)
P256 = Curve(
    "secp256r1",
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    -3,
    h("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    h("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    h("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    h("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
)
P384 = Curve(
    "secp384r1",
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    -3,
    h("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
      "c656398d8a2ed19d2a85c8edd3ec2aef"),
    h("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
      "5502f25dbf55296c3a545e3872760ab7"),
    h("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
      "0a60b1ce1d7e819d7a431d7c90ea0e5f"),
    h("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
      "581a0db248b0a77aecec196accc52973"),
)
P521 = Curve(
    "secp521r1",
    2**521 - 1,
    -3,
    h("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1"
      "09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50"
      "3f00"),
    h("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
      "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5"
      "bd66"),
    h("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e"
      "662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd1"
      "6650"),
    h("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
      "fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138"
      "6409"),
)


def tls12_prf(hashname, secret, label, seed, length):
    def mac(key, data):
        return hmac.new(key, data, hashname).digest()

    out, a = b"", mac(secret, label + seed)
    while len(out) < length:
        out += mac(secret, a + label + seed)
        a = mac(secret, a)
    return out[:length]


def salted_base(salt, username, password):
    """RFC 8492 section 3.4: base = HMAC-SHA256(salt, username | password)."""
    return hmac.new(salt, username + password, "sha256").digest()


def password_element(curve, hashname, base, context, m=40):
    """RFC 8492 section 4.4.1, Figure 3, without blinding (a model only).

    H(x) is HMAC with an all-zero key (section 3.3); the prime is encoded
    in len(p) octets and the counter in one octet. Returns the point and
    the number of the iteration that found it.
    """
    p = curve.p
    n = curve.bits + 64
    nbytes = (n + 7) // 8
    zero_key = bytes(hashlib.new(hashname).digest_size)
    found, counter, x, save, found_at = False, 0, None, None, None
    while not found or counter < m:
        counter += 1
        assert counter < 256
        seed = hmac.new(
            zero_key,
            base + bytes([counter]) + p.to_bytes(curve.len, "big"),
            hashname,
        ).digest()
        tmp = tls12_prf(hashname, seed, LABEL, context, nbytes)
        tmp = int.from_bytes(tmp, "big") >> (8 * nbytes - n)
        val = tmp % (p - 1) + 1
        rhs = (val**3 + curve.a * val + curve.b) % p
        if pow(rhs, (p - 1) // 2, p) == 1 and not found:
            x, save, found, found_at = val, seed, True, counter
            base = os.urandom(32)
    y = curve.sqrt((x**3 + curve.a * x + curve.b) % p)
    if (y & 1) != (save[-1] & 1):
        y = p - y
    return (x, y), found_at


def commit(curve, pe, private, mask):
    """RFC 8492 section 4.4.4."""
    scalar = (private + mask) % curve.q
    assert scalar > 1
    element = curve.neg(curve.mul(mask, pe))
    return scalar, element


def shared_z(curve, pe, private, peer_scalar, peer_element):
    """RFC 8492 section 4.6: F(private * (peer_element + peer_scalar * PE))."""
    k = curve.mul(private, curve.add(peer_element, curve.mul(peer_scalar, pe)))
    assert k is not None
    return k[0].to_bytes(curve.len, "big")


def tls12_premaster(z):
    return z.lstrip(b"\x00")


def appendix_a():
    """Checks every value RFC 8492 Appendix A prints, as corrected by
    erratum 5727 (the salt, base, randoms, private values, masks and
    scalars are unchanged by it)."""
    c = BRAINPOOL_P256R1
    salt = bytes.fromhex(
        "963c77cdc13a2a8d75cdddd1e04499298437 11c21d47ce6e6383cdda37e47da3".replace(" ", "")
    )
    base = salted_base(salt, b"fred", b"barney")
    assert base.hex() == (
        "6e7c79821b9f8e8021e9e7e826e9ed28c4a18aefc8750c726f74c70961d70075"
    ), base.hex()
    client_random = bytes.fromhex(
        "528fbf52175de2c869845fdbfa8344f7d732712ebfa679d8643cd31a880e043d"
    )
    server_random = bytes.fromhex(
        "528fbf524378a1b13b8d2cbd247090721369f8bfa3ceeb3cfcd85cbfcdd58eaa"
    )
    pe, _ = password_element(c, "sha256", base, client_random + server_random)
    assert pe[0] == h(
        "00686b0d3fc49894dd621ec04f925e029b2b1528ededca46007254281e9a6edc"
    ), hex(pe[0])
    s_priv = h("21d99d341c9797b3ae72dfd289971f1b74ce9de68ad4b9abf54888d8f6c5043c")
    s_mask = h("0d96ab624d082c71255be3648dcd303f6ab0ca61a95034a553e3308d1d3744e5")
    c_priv = h("171de8caa5352d36ee96a39979b5b72fa189ae7a6a09c77f7b438af16df4a88b")
    c_mask = h("4f745bdfc295d3b38429f7eb3025a48883728b07d88605c0ee202316a072d1bd")
    s_scalar, s_element = commit(c, pe, s_priv, s_mask)
    assert s_scalar == h(
        "2f704896699fc424d3cec33717644f5adf7f68483424ee51492bb96613fc4921"
    )
    assert c.encode(s_element).hex() == (
        "047bdea77c038edcd566169981c58707fadba8a8d83ec90c37e3c0666a5a6799"
        "1140d6851a6c81a5017564d526b157dbcd97a6427cb0e47ee5caa4396633e05131"
    )
    c_scalar, c_element = commit(c, pe, c_priv, c_mask)
    assert c_scalar == h(
        "669244aa67cb00ea72c09b84a9db5bb824fc3982428fcd406963ae080e677a48"
    )
    assert c.encode(c_element).hex() == (
        "048907f20ca8ff2badbfa63edec5934df1ecff10753f7aa4f750ba8a2dbd9263"
        "333daff943a21cd079d77507b92782ee77989198b90ad778de3846c319c7bcd245"
    )
    z_server = shared_z(c, pe, s_priv, c_scalar, c_element)
    z_client = shared_z(c, pe, c_priv, s_scalar, s_element)
    assert z_server == z_client
    premaster = tls12_premaster(z_server)
    assert premaster.hex() == (
        "a13e9ea0d356ab1d9755a0f7339ef1c121b343f52ff2e67faa4c35713bedafb1"
    )
    master = tls12_prf(
        "sha256", premaster, b"master secret", client_random + server_random, 48
    )
    assert master.hex() == (
        "f773ba1ddca9894c8b7131485af95fdd06835e181326ddb78f3603ef787567fb"
        "01e9adba7de0d60e89280b43748d2f53"
    )
    print("RFC 8492 Appendix A (erratum 5727): all values reproduced")


# AES-SIV (RFC 5297) and username protection (RFC 8492 section 4.3) need
# AES, which the standard library lacks; vectors for them are produced
# with the system's `openssl enc` when it is available.


def aes_ecb(key, block):
    import subprocess

    cipher = {16: "aes-128-ecb", 24: "aes-192-ecb", 32: "aes-256-ecb"}[len(key)]
    return subprocess.run(
        ["openssl", "enc", "-" + cipher, "-K", key.hex(), "-nopad"],
        input=block,
        capture_output=True,
        check=True,
    ).stdout


def dbl(block):
    v = int.from_bytes(block, "big") << 1
    if v >> 128:
        v ^= 0x87
    return (v & (2**128 - 1)).to_bytes(16, "big")


def cmac(key, msg):
    l = aes_ecb(key, bytes(16))
    k1 = dbl(l)
    k2 = dbl(k1)
    if msg and len(msg) % 16 == 0:
        blocks = [msg[i : i + 16] for i in range(0, len(msg), 16)]
        last = bytes(a ^ b for a, b in zip(blocks[-1], k1))
    else:
        blocks = [msg[i : i + 16] for i in range(0, len(msg), 16)] or [b""]
        padded = blocks[-1] + b"\x80" + bytes(15 - len(blocks[-1]))
        last = bytes(a ^ b for a, b in zip(padded, k2))
    x = bytes(16)
    for b in blocks[:-1]:
        x = aes_ecb(key, bytes(i ^ j for i, j in zip(x, b)))
    return aes_ecb(key, bytes(i ^ j for i, j in zip(x, last)))


def s2v(key, strings):
    d = cmac(key, bytes(16))
    for s in strings[:-1]:
        d = bytes(a ^ b for a, b in zip(dbl(d), cmac(key, s)))
    last = strings[-1]
    if len(last) >= 16:
        t = last[:-16] + bytes(a ^ b for a, b in zip(last[-16:], d))
    else:
        padded = last + b"\x80" + bytes(15 - len(last))
        t = bytes(a ^ b for a, b in zip(dbl(d), padded))
    return cmac(key, t)


def ctr(key, iv, data):
    q = bytearray(iv)
    q[8] &= 0x7F
    q[12] &= 0x7F
    ctr_int = int.from_bytes(q, "big")
    out = b""
    for i in range(0, len(data), 16):
        ks = aes_ecb(key, ((ctr_int + i // 16) % 2**128).to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i : i + 16], ks))
    return out


def siv_encrypt(key, ad_list, plaintext):
    k1, k2 = key[: len(key) // 2], key[len(key) // 2 :]
    v = s2v(k1, ad_list + [plaintext])
    return v + ctr(k2, v, plaintext)


def hkdf(hashname, ikm, length):
    prk = hmac.new(bytes(hashlib.new(hashname).digest_size), ikm, hashname).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + bytes([i]), hashname).digest()
        out += t
        i += 1
    return out[:length]


def protect_username(curve, server_public, c, username, pad_to=128):
    """RFC 8492 section 4.3.1 with the client's secret c given."""
    hashname, keylen = {
        256: ("sha256", 32),
        384: ("sha384", 48),
        521: ("sha512", 64),
    }[curve.bits]
    cpub = curve.mul(c, curve.g)
    z = curve.mul(c, server_public)
    k = hkdf(hashname, z[0].to_bytes(curve.len, "big"), keylen)
    padded = username + bytes(max(0, pad_to - len(username)))
    return cpub[0].to_bytes(curve.len, "big") + siv_encrypt(k, [], padded)


def rfc5297_check():
    """RFC 5297 Appendix A.1 (deterministic mode)."""
    key = bytes.fromhex(
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
    )
    ad = bytes.fromhex("101112131415161718191a1b1c1d1e1f2021222324252627")
    pt = bytes.fromhex("112233445566778899aabbccddee")
    out = siv_encrypt(key, [ad], pt)
    assert out.hex() == (
        "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c"
    ), out.hex()


def det_int(label, curve, i):
    """A deterministic value in [1, q - 1] for the vectors (not secret)."""
    v = int.from_bytes(
        hashlib.sha512(f"{label}/{curve.name}/{i}".encode()).digest()
        + hashlib.sha512(f"{label}/{curve.name}/{i}/2".encode()).digest(),
        "big",
    )
    return v % (curve.q - 1) + 1


def make_vectors():
    out = {"dragonfly": [], "protect": []}
    cases = [
        (P256, "sha256"),
        (P256, "sha384"),
        (P384, "sha384"),
        (P384, "sha256"),
        (P521, "sha256"),
        (P521, "sha384"),
    ]
    for i, (curve, hashname) in enumerate(cases):
        salt = hashlib.sha256(f"salt/{i}".encode()).digest()
        username = f"user{i}".encode()
        password = f"correct horse {i}".encode()
        base = salted_base(salt, username, password)
        context = hashlib.sha512(f"context/{i}".encode()).digest()
        pe, found_at = password_element(curve, hashname, base, context)
        s_priv, s_mask = det_int("sp", curve, i), det_int("sm", curve, i)
        c_priv, c_mask = det_int("cp", curve, i), det_int("cm", curve, i)
        s_scalar, s_element = commit(curve, pe, s_priv, s_mask)
        c_scalar, c_element = commit(curve, pe, c_priv, c_mask)
        z = shared_z(curve, pe, s_priv, c_scalar, c_element)
        assert z == shared_z(curve, pe, c_priv, s_scalar, s_element)
        L = curve.len
        out["dragonfly"].append(
            {
                "curve": curve.name,
                "hash": hashname,
                "salt": salt.hex(),
                "username": username.decode(),
                "password": password.decode(),
                "base": base.hex(),
                "context": context.hex(),
                "found_at": found_at,
                "pe": curve.encode(pe).hex(),
                "server_private": s_priv.to_bytes(L, "big").hex(),
                "server_mask": s_mask.to_bytes(L, "big").hex(),
                "server_scalar": s_scalar.to_bytes(L, "big").hex(),
                "server_element": curve.encode(s_element).hex(),
                "client_private": c_priv.to_bytes(L, "big").hex(),
                "client_mask": c_mask.to_bytes(L, "big").hex(),
                "client_scalar": c_scalar.to_bytes(L, "big").hex(),
                "client_element": curve.encode(c_element).hex(),
                "z": z.hex(),
            }
        )
    for curve in (P256, P384, P521):
        s = det_int("protect-s", curve, 0)
        c = det_int("protect-c", curve, 0)
        spub = curve.mul(s, curve.g)
        for name in (b"fred", b"a" * 130):
            out["protect"].append(
                {
                    "curve": curve.name,
                    "server_private": s.to_bytes(curve.len, "big").hex(),
                    "server_public": curve.encode(spub).hex(),
                    "client_secret": c.to_bytes(curve.len, "big").hex(),
                    "username": name.decode(),
                    "protected": protect_username(curve, spub, c, name).hex(),
                }
            )
    return out


def main():
    appendix_a()
    rfc5297_check()
    print("RFC 5297 Appendix A.1: reproduced")
    vectors = make_vectors()
    text = json.dumps(vectors, indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv[1:]:
        with open(VECTORS, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit("vectors.json differs from the model's output")
        print("vectors.json matches")
    else:
        with open(VECTORS, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote", VECTORS)


if __name__ == "__main__":
    main()
