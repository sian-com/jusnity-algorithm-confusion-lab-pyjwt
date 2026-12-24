"""架空の資料 API（演習用の最小サンプル）。

- 連携先（partner-1・partner-2）の利用者は、連携先が RS256 で署名したトークンで利用する。
- 社内サービスは、共有鍵で HS256 の署名をしたトークンで利用する。
"""
import base64
import binascii
import pathlib
import re
import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from keyguard import KeyRejected, prepare_mac_key
from tokens import InvalidToken, VerificationKey, verify_token

AUDIENCE = "lab-documents-api"
ISS_A = "https://idp-a.example.invalid"
ISS_B = "https://idp-b.example.invalid"
ISS_INTERNAL = "https://internal.example.invalid"

VERIFY_DIR = pathlib.Path("/verify")
SECRET_FILE = pathlib.Path("/app/data/demo_secret.txt")
KID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{2,39}")

KEYS: dict[str, VerificationKey] = {
    "partner-1": VerificationKey("partner-1", ISS_A, (VERIFY_DIR / "partner-1.jwk.json").read_bytes()),
    "partner-2": VerificationKey("partner-2", ISS_B, (VERIFY_DIR / "partner-2.der").read_bytes()),
    "internal-1": VerificationKey("internal-1", ISS_INTERNAL, (VERIFY_DIR / "internal-1.secret").read_bytes()),
}
KEYS_LOCK = threading.Lock()

# 利用者の台帳（すべて架空）
DIRECTORY = {
    (ISS_A, "mgr-10"): {"name": "山田 太郎", "role": "admin"},
    (ISS_A, "user-11"): {"name": "佐藤 花子", "role": "viewer"},
    (ISS_B, "mgr-20"): {"name": "鈴木 一郎", "role": "admin"},
    (ISS_B, "user-21"): {"name": "高橋 次郎", "role": "viewer"},
    (ISS_INTERNAL, "ops-1"): {"name": "運用ジョブ", "role": "admin"},
    (ISS_INTERNAL, "batch-2"): {"name": "集計ジョブ", "role": "viewer"},
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class MacKeyIn(BaseModel):
    kid: str
    secret_b64: str


def current_user(authorization: str | None = Header(default=None)) -> dict:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(401, "authentication_required")
    try:
        claims = verify_token(token.strip(), KEYS, AUDIENCE)
    except InvalidToken:
        raise HTTPException(401, "invalid_token") from None
    entry = DIRECTORY.get((claims["iss"], claims["sub"]))
    if entry is None:
        raise HTTPException(401, "invalid_token")
    return {"issuer": claims["iss"], "sub": claims["sub"], "name": entry["name"], "role": claims.get("role")}


def require_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "forbidden")
    return user


@app.get("/ready")
def ready():
    return {"service": "jusnity-key-binding-lab", "seed": "key-binding-v1"}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return user


@app.get("/api/vault")
def vault(user: dict = Depends(require_admin)):
    return {"content": SECRET_FILE.read_text(encoding="utf-8")}


@app.post("/api/mac-keys", status_code=201)
def add_mac_key(body: MacKeyIn, user: dict = Depends(require_admin)):
    """社内サービス用の共有鍵を追加する（管理者だけ。登録済みの kid は上書きしない）。"""
    if not KID_PATTERN.fullmatch(body.kid):
        raise HTTPException(422, "invalid_kid")
    try:
        raw = base64.b64decode(body.secret_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "invalid_secret_encoding") from None
    try:
        raw = prepare_mac_key(raw)
    except KeyRejected:
        raise HTTPException(422, "key_rejected") from None
    with KEYS_LOCK:
        if body.kid in KEYS:
            raise HTTPException(409, "kid_already_exists")
        KEYS[body.kid] = VerificationKey(body.kid, ISS_INTERNAL, raw)
    return {"kid": body.kid, "issuer": ISS_INTERNAL}
