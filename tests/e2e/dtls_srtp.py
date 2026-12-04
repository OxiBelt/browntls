"""DTLS-SRTP (RFC 5764) evidence for the DTLS runner.

browntls offers (or accepts) two profiles, the peer only
SRTP_AEAD_AES_128_GCM, so both roles must select it. Each side reports the
RFC 5764 §4.2 exporter output (label EXTRACTOR-dtls_srtp, no context):
browntls in its connection record, the OpenSSL or wolfSSL peer in an
"srtp" event. Equal keying material proves that both derived the same
SRTP master keys and salts.
"""

import re

from e2e import events

SRTP_PROFILE = "SRTP_AEAD_AES_128_GCM"
# browntls's offer or accepted list; the peer's single profile comes second.
BROWNTLS_SRTP = f"SRTP_AES128_CM_HMAC_SHA1_80,{SRTP_PROFILE}"
# 2 * (16-byte master key + 12-byte master salt), in hex.
KEYING_MATERIAL_HEX = 2 * 2 * (16 + 12)


def srtp_matches(records: list[dict], peer_stdout: str, peer_role: str) -> bool:
    """Whether the only browntls connection and the peer's only "srtp" event
    agree on the profile and on well-formed keying material."""
    reported = [event for event in events(peer_stdout) if event.get("event") == "srtp"]
    if len(records) != 1 or len(reported) != 1:
        return False
    peer, brown = reported[0], records[0]
    material = peer.get("keying_material")
    return (
        peer.get("role") == peer_role
        and peer.get("profile") == SRTP_PROFILE
        and brown.get("srtp_profile") == SRTP_PROFILE
        and isinstance(material, str)
        and re.fullmatch(f"[0-9a-f]{{{KEYING_MATERIAL_HEX}}}", material) is not None
        and brown.get("srtp_keying_material") == material
    )
