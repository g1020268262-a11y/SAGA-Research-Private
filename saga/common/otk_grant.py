"""Provider authentication of a single OTK allocation (research extension)."""
import base64
import hashlib
import json
import re
import secrets


def _body(sender, sender_pac, receiver, receiver_pac, otk, issuance_id):
    if any(len(k) != 32 for k in (sender_pac, receiver_pac, otk)):
        raise ValueError("Invalid X25519 key length")
    if not isinstance(issuance_id, str) or not re.fullmatch("[0-9a-f]{32}", issuance_id):
        raise ValueError("Malformed issuance identifier")
    return {
        "purpose": "SAGA/OTK-grant",
        "version": 1,
        "issuance_id": issuance_id,
        "requester_aid": sender,
        "requester_pac": sender_pac.hex(),
        "receiver_aid": receiver,
        "receiver_pac": receiver_pac.hex(),
        "otk_sha256": hashlib.sha256(otk).hexdigest(),
    }


def _encode(body):
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")
    return b"SAGA/OTK-grant/v1\x00" + data


def issue_grant(signing_key, sender, sender_pac, receiver, receiver_pac, otk):
    body = _body(sender, sender_pac, receiver, receiver_pac, otk, secrets.token_hex(16))
    signature = signing_key.sign(_encode(body))
    return {"body": body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_grant(provider_key, grant, sender, sender_pac, receiver, receiver_pac, otk):
    """Reject missing/extra fields and require the caller's authenticated context."""
    if not isinstance(grant, dict) or set(grant) != {"body", "signature"}:
        raise ValueError("Missing or malformed Provider grant")
    body = grant["body"]
    if not isinstance(body, dict) or not isinstance(grant["signature"], str):
        raise ValueError("Invalid grant encoding")
    expected = _body(sender, sender_pac, receiver, receiver_pac, otk, body.get("issuance_id"))
    payload = _encode(expected)
    if _encode(body) != payload:
        raise ValueError("Grant does not match the authenticated request")
    provider_key.verify(base64.b64decode(grant["signature"], validate=True), payload)
