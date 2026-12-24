"""トークン（JWS のコンパクト形式）の検証。"""
import base64
import binascii
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import keyguard

MAX_TOKEN_CHARS = 8192
ACCEPTED_ALGS = ("HS256", "HS384", "RS256", "RS384", "PS256")
MAC_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384}
RSA_HASHES = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "PS256": hashes.SHA256}


class InvalidToken(Exception):
    """受け付けられないトークン。"""


@dataclass(frozen=True)
class VerificationKey:
    kid: str
    issuer: str
    raw: bytes


def b64url_decode(text: str) -> bytes:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidToken("malformed") from exc


def load_public_key(raw: bytes) -> rsa.RSAPublicKey:
    """JWK（JSON）または DER の RSA 公開鍵を読み込む。"""
    try:
        jwk = json.loads(raw)
    except ValueError:
        jwk = None
    try:
        if jwk is None:
            key = serialization.load_der_public_key(raw)
        else:
            n = int.from_bytes(b64url_decode(jwk["n"]), "big")
            e = int.from_bytes(b64url_decode(jwk["e"]), "big")
            key = rsa.RSAPublicNumbers(e, n).public_key()
    except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise InvalidToken("key_mismatch") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise InvalidToken("key_mismatch")
    return key


def check_signature(alg: str, raw_key: bytes, signing_input: bytes, signature: bytes) -> None:
    if alg in MAC_HASHES:
        try:
            secret = keyguard.prepare_mac_key(raw_key)
        except keyguard.KeyRejected as exc:
            raise InvalidToken("key_mismatch") from exc
        expected = hmac.new(secret, signing_input, MAC_HASHES[alg]).digest()
        if not hmac.compare_digest(expected, signature):
            raise InvalidToken("bad_signature")
        return
    digest = RSA_HASHES[alg]()
    if alg.startswith("PS"):
        pad = padding.PSS(padding.MGF1(digest), digest.digest_size)
    else:
        pad = padding.PKCS1v15()
    try:
        load_public_key(raw_key).verify(signature, signing_input, pad, digest)
    except InvalidSignature as exc:
        raise InvalidToken("bad_signature") from exc


def verify_token(token: str, keys: dict[str, VerificationKey], audience: str) -> dict:
    """署名とクレームを確かめ、クレームを返す。受け付けられないものは InvalidToken にする。"""
    parts = token.split(".")
    if len(token) > MAX_TOKEN_CHARS or len(parts) != 3:
        raise InvalidToken("malformed")
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
    except (ValueError, RecursionError) as exc:
        raise InvalidToken("malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise InvalidToken("malformed")

    alg, kid = header.get("alg"), header.get("kid")
    if not isinstance(alg, str) or not isinstance(kid, str):
        raise InvalidToken("malformed")
    if alg not in ACCEPTED_ALGS:
        raise InvalidToken("alg_not_allowed")
    key = keys.get(kid)
    if key is None:
        raise InvalidToken("unknown_key")
    check_signature(alg, key.raw, f"{parts[0]}.{parts[1]}".encode("ascii"), b64url_decode(parts[2]))

    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= time.time():
        raise InvalidToken("expired")
    if claims.get("aud") != audience:
        raise InvalidToken("wrong_audience")
    if not isinstance(claims.get("iss"), str) or not isinstance(claims.get("sub"), str):
        raise InvalidToken("malformed")
    return claims
