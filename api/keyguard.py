"""共有鍵（HMAC の秘密）として使うバイト列を確かめる。"""
import json

MIN_SECRET_BYTES = 32


class KeyRejected(Exception):
    """共有鍵として使えないバイト列。"""


def prepare_mac_key(raw: bytes) -> bytes:
    """共有鍵として使えるバイト列ならそのまま返し、使えないものは KeyRejected にする。"""
    if len(raw) < MIN_SECRET_BYTES:
        raise KeyRejected("secret_too_short")
    head = raw.lstrip()
    if head.startswith(b"-----BEGIN"):
        raise KeyRejected("public_key_material")
    if head.startswith(b"{"):
        try:
            parsed = json.loads(raw)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict) and "kty" in parsed:
            raise KeyRejected("public_key_material")
    return raw
