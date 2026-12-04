"""DTLS-SRTP (RFC 5764) evidence for the DTLS runner.

browntls offers (or accepts) two profiles, the peer only one of them, so
both roles must select the peer's. Each side reports the RFC 5764 §4.2
exporter output (label EXTRACTOR-dtls_srtp, no context) and its split into
the client and server master keys and salts: browntls in its connection
record, the OpenSSL or wolfSSL peer in an "srtp" event. Neither peer library
splits the material itself: the peer programs cut the exported block at the
RFC 5764 section 4.2 offsets. Equal material is the evidence that both sides
derived the same keys; equal parts check browntls's split against those
offsets.
"""

import re

from e2e import events

SRTP_PROFILE = "SRTP_AEAD_AES_128_GCM"
CM80_PROFILE = "SRTP_AES128_CM_HMAC_SHA1_80"
# browntls's offer or accepted list, which holds either peer profile.
BROWNTLS_SRTP = f"{CM80_PROFILE},{SRTP_PROFILE}"
# Master key and salt lengths in bytes (RFC 5764 §4.1.2, RFC 7714 §14.2).
LENGTHS = {CM80_PROFILE: (16, 14), SRTP_PROFILE: (16, 12)}
# The OpenSSL peer's final argument for each profile it offers or accepts
# alone; the wolfSSL peer uses SRTP_PROFILE only.
OPENSSL_MODES = {SRTP_PROFILE: "srtp", CM80_PROFILE: "srtp-cm80"}
# The parts of RFC 5764 §4.2, in order; browntls prefixes them with srtp_.
PARTS = ("client_write_master_key", "server_write_master_key",
         "client_write_master_salt", "server_write_master_salt")


def material_hex(profile: str) -> int:
    """The length of the profile's keying material in hex digits."""
    key, salt = LENGTHS[profile]
    return 2 * 2 * (key + salt)


def _well_formed(value: object, digits: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{digits}}}", value) is not None


def srtp_matches(records: list[dict], peer_stdout: str, peer_role: str,
                 profile: str = SRTP_PROFILE) -> bool:
    """Whether the only browntls connection and the peer's only "srtp" event
    agree on the profile, the keying material and its four parts, which
    must be well formed and make up the material in order."""
    reported = [event for event in events(peer_stdout) if event.get("event") == "srtp"]
    if len(records) != 1 or len(reported) != 1:
        return False
    peer, brown = reported[0], records[0]
    material = peer.get("keying_material")
    key, salt = LENGTHS[profile]
    parts = [peer.get(part) for part in PARTS]
    return (
        peer.get("role") == peer_role
        and peer.get("profile") == profile
        and brown.get("srtp_profile") == profile
        and _well_formed(material, material_hex(profile))
        and brown.get("srtp_keying_material") == material
        and all(_well_formed(value, 2 * length)
                for value, length in zip(parts, (key, key, salt, salt)))
        and "".join(parts) == material
        and [brown.get(f"srtp_{part}") for part in PARTS] == parts
    )
