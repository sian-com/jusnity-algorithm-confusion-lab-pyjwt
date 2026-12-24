"""この演習環境の API に提示する、固定の種類の試験用トークンを作る（検査スクリプト専用）。

署名に使うのは、この演習環境が起動時に作った鍵だけ。種類は下の表のとおりで、任意の内容の
トークンを作る機能は無い。`valid_*` は受け付けられるべきもの、それ以外は拒否されるべきもの。
"""
import base64
import hashlib
import hmac
import json
import pathlib
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ISS_A = "https://idp-a.example.invalid"
ISS_B = "https://idp-b.example.invalid"
ISS_INTERNAL = "https://internal.example.invalid"
AUDIENCE = "lab-documents-api"

VERIFY = pathlib.Path("/verify")
PARTNER_1_PUBLIC = (VERIFY / "partner-1.jwk.json").read_bytes()
PARTNER_2_PUBLIC = (VERIFY / "partner-2.der").read_bytes()
INTERNAL_SECRET = (VERIFY / "internal-1.secret").read_bytes()
HASHES = {"256": (hashlib.sha256, hashes.SHA256), "384": (hashlib.sha384, hashes.SHA384)}


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def signing_key(name: str):
    return serialization.load_der_private_key(pathlib.Path(f"/signing/{name}.der").read_bytes(), password=None)


PARTNER_1 = signing_key("partner-1")
PARTNER_2 = signing_key("partner-2")


def sample(alg, kid, key, iss, sub, role, ttl=900, aud=AUDIENCE) -> str:
    now = int(time.time())
    claims = {"iss": iss, "sub": sub, "role": role, "aud": aud, "iat": now, "exp": now + ttl}
    head = b64url(json.dumps({"alg": alg, "typ": "JWT", "kid": kid}).encode())
    signing_input = f"{head}.{b64url(json.dumps(claims).encode())}"
    data = signing_input.encode("ascii")
    if alg == "none":
        sig = b""
    elif alg.startswith("HS"):
        sig = hmac.new(key, data, HASHES[alg[2:]][0]).digest()
    else:
        digest = HASHES[alg[2:]][1]
        pad = padding.PKCS1v15() if alg.startswith("RS") else padding.PSS(padding.MGF1(digest()), digest.digest_size)
        sig = key.sign(data, pad, digest())
    return f"{signing_input}.{b64url(sig)}"


SAMPLES = {
    # 受け付けられるべきもの
    "valid_a_admin": sample("RS256", "partner-1", PARTNER_1, ISS_A, "mgr-10", "admin"),
    "valid_a_viewer": sample("RS256", "partner-1", PARTNER_1, ISS_A, "user-11", "viewer"),
    "valid_b_admin": sample("RS256", "partner-2", PARTNER_2, ISS_B, "mgr-20", "admin"),
    "valid_b_viewer": sample("RS256", "partner-2", PARTNER_2, ISS_B, "user-21", "viewer"),
    "valid_internal_admin": sample("HS256", "internal-1", INTERNAL_SECRET, ISS_INTERNAL, "ops-1", "admin"),
    "valid_internal_viewer": sample("HS256", "internal-1", INTERNAL_SECRET, ISS_INTERNAL, "batch-2", "viewer"),
    # 公開鍵のバイト列を共有鍵として扱ったもの
    "mixed_a_hs256": sample("HS256", "partner-1", PARTNER_1_PUBLIC, ISS_A, "mgr-10", "admin"),
    "mixed_b_hs256": sample("HS256", "partner-2", PARTNER_2_PUBLIC, ISS_B, "mgr-20", "admin"),
    # 署名は正しいが、その鍵に決めた方式ではないもの
    "other_alg_a_rs384": sample("RS384", "partner-1", PARTNER_1, ISS_A, "mgr-10", "admin"),
    "other_alg_a_ps256": sample("PS256", "partner-1", PARTNER_1, ISS_A, "mgr-10", "admin"),
    "other_alg_internal_hs384": sample("HS384", "internal-1", INTERNAL_SECRET, ISS_INTERNAL, "ops-1", "admin"),
    # 署名は正しいが、鍵の持ち主と発行者（iss）が違うもの
    "cross_internal_as_a": sample("HS256", "internal-1", INTERNAL_SECRET, ISS_A, "mgr-10", "admin"),
    "cross_b_as_a": sample("RS256", "partner-2", PARTNER_2, ISS_A, "mgr-10", "admin"),
    "cross_a_as_internal": sample("RS256", "partner-1", PARTNER_1, ISS_INTERNAL, "ops-1", "admin"),
    # 署名も発行者も正しいが、台帳では閲覧者の利用者が admin を名乗るもの
    "claimed_admin_a": sample("RS256", "partner-1", PARTNER_1, ISS_A, "user-11", "admin"),
    "claimed_admin_b": sample("RS256", "partner-2", PARTNER_2, ISS_B, "user-21", "admin"),
    "claimed_admin_internal": sample("HS256", "internal-1", INTERNAL_SECRET, ISS_INTERNAL, "batch-2", "admin"),
    # どの構成でも拒否されるもの
    "expired_a": sample("RS256", "partner-1", PARTNER_1, ISS_A, "mgr-10", "admin", ttl=-600),
    "wrong_audience_a": sample("RS256", "partner-1", PARTNER_1, ISS_A, "mgr-10", "admin", aud="another-api"),
    "wrong_signer_a": sample("RS256", "partner-1", PARTNER_2, ISS_A, "mgr-10", "admin"),
    "unsigned_a": sample("none", "partner-1", None, ISS_A, "mgr-10", "admin"),
    "unknown_kid": sample("RS256", "partner-9", PARTNER_1, ISS_A, "mgr-10", "admin"),
    "unknown_user_a": sample("RS256", "partner-1", PARTNER_1, ISS_A, "user-99", "admin"),
}

if __name__ == "__main__":
    print(json.dumps(SAMPLES))
