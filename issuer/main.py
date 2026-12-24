"""架空の発行元（演習用の設備）。起動時に鍵を作り、検証用の鍵だけを API に渡す。

- 鍵は `docker compose down -v` のたびに消え、次の起動で新しい値になる。
- /signing はこのコンテナだけが持つ。API に渡るのは /verify だけ。
"""
import base64
import http.server
import json
import pathlib
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

SIGNING = pathlib.Path("/signing")
VERIFY = pathlib.Path("/verify")


def b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_signing_key(name: str) -> rsa.RSAPublicKey:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path = SIGNING / f"{name}.der"
    path.write_bytes(der)
    path.chmod(0o600)
    return key.public_key()


def prepare_keys() -> None:
    done = VERIFY / "prepared"
    if done.exists():
        return
    # partner-1：公開鍵を JWK（JSON）で渡す。ファイルは BOM 付きの UTF-8 で保存されている。
    numbers = new_signing_key("partner-1").public_numbers()
    jwk = {"kty": "RSA", "kid": "partner-1", "use": "sig", "n": b64url_uint(numbers.n), "e": b64url_uint(numbers.e)}
    (VERIFY / "partner-1.jwk.json").write_bytes(json.dumps(jwk).encode("utf-8-sig"))
    # partner-2：公開鍵を DER（SubjectPublicKeyInfo）で渡す。
    (VERIFY / "partner-2.der").write_bytes(
        new_signing_key("partner-2").public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    # internal-1：社内サービス用の共有鍵。JSON の形をした、公開鍵ではない秘密の値。
    shared = {"label": "internal shared secret (demo)", "value": secrets.token_hex(32)}
    (VERIFY / "internal-1.secret").write_bytes(json.dumps(shared).encode("utf-8"))
    done.write_text("ok\n", encoding="utf-8")


class Handler(http.server.BaseHTTPRequestHandler):
    # 公開鍵は秘密ではないので、発行元が誰にでも配る（共有鍵は配らない）。
    PUBLIC = {"/public-keys/partner-1": "partner-1.jwk.json", "/public-keys/partner-2": "partner-2.der"}

    def do_GET(self):
        if self.path == "/ready":
            status, body = 200, b'{"service":"jusnity-key-binding-issuer"}'
        elif self.path in self.PUBLIC:
            status, body = 200, (VERIFY / self.PUBLIC[self.path]).read_bytes()
        else:
            status, body = 404, b'{"detail":"not_found"}'
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    prepare_keys()
    http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
