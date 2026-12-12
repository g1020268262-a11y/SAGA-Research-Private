"""Canonical message signed by the Provider for one OTK allocation."""
import json


def grant_message(sender: str, sender_pac: bytes, receiver: str,
                  receiver_pac: bytes, otk: bytes) -> bytes:
    """Use registered identity fields, never identity claims from the grant."""
    if any(len(key) != 32 for key in (sender_pac, receiver_pac, otk)):
        raise ValueError("Invalid X25519 key length")
    fields = [sender, sender_pac.hex(), receiver, receiver_pac.hex(), otk.hex()]
    return b"SAGA/OTK-grant/v1\x00" + json.dumps(
        fields, ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")
