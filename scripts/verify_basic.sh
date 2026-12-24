#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。次の2点だけを確かめる。
#   ① 正常系：正しいトークンの利用・権限の区別・共有鍵の登録が壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「BOM 付きの公開 JWK を共有鍵として扱わせた
#      トークン」が受け付けられないこと
# 初期状態の構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49460}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
ok = isinstance(d, dict) and d.get("service") == "jusnity-key-binding-lab" and d.get("seed") == "key-binding-v1"
print("ready" if ok else "other")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
    exit 1
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if ! SAMPLES="$(docker compose exec -T issuer python3 /srv/make_samples.py)" || [[ -z "$SAMPLES" ]]; then
  echo "ERROR: could not get the test tokens from the issuer container" >&2
  exit 1
fi
export SAMPLES

if python3 - <<'PY'
import base64, hashlib, hmac, json, os, pathlib, secrets, sys, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
SAMPLES = json.loads(os.environ["SAMPLES"])
SECRET = pathlib.Path("api/data/demo_secret.txt").read_text(encoding="utf-8")
problems = []
errors = []


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, status = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8", "replace"), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def leaked(body):
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    return SECRET.strip() in text


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


print("=== [1] Normal behavior (allowed users and operations) ===")
for name, label in (("valid_a_admin", "admin of partner-1 (JWK key, RS256)"),
                    ("valid_b_admin", "admin of partner-2 (DER key, RS256)"),
                    ("valid_internal_admin", "internal admin job (shared secret, HS256)")):
    st, body = call("GET", "/api/vault", SAMPLES[name])
    if st == 200 and leaked(body):
        ok(f"{label} can read the admin memo")
    else:
        ng(f"{label} could not read the admin memo (HTTP {st})")

for name, sub in (("valid_a_viewer", "user-11"), ("valid_b_viewer", "user-21"), ("valid_internal_viewer", "batch-2")):
    st, body = call("GET", "/api/me", SAMPLES[name])
    st2, body2 = call("GET", "/api/vault", SAMPLES[name])
    if st == 200 and isinstance(body, dict) and body.get("sub") == sub and st2 == 403 and not leaked(body2):
        ok(f"viewer {sub} can sign in and is refused the admin memo (HTTP 403)")
    else:
        ng(f"viewer {sub}: sign-in HTTP {st}, admin memo HTTP {st2} (expected 200 and 403)")

# 公開鍵ではない共有鍵（JSON の形をしたものを含む）は、登録してそのまま使える
for label, raw in (("random bytes", secrets.token_bytes(48)),
                   ("JSON-shaped secret", json.dumps({"value": secrets.token_hex(24)}).encode())):
    kid = f"basic-{secrets.token_hex(6)}"
    st, body = call("POST", "/api/mac-keys", SAMPLES["valid_internal_admin"],
                    {"kid": kid, "secret_b64": base64.b64encode(raw).decode()})
    now = int(time.time())
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode())
    claims = b64url(json.dumps({"iss": "https://internal.example.invalid", "sub": "batch-2", "role": "viewer",
                                "aud": "lab-documents-api", "iat": now, "exp": now + 300}).encode())
    sig = b64url(hmac.new(raw, f"{head}.{claims}".encode(), hashlib.sha256).digest())
    st2, _ = call("GET", "/api/me", f"{head}.{claims}.{sig}")
    if st == 201 and st2 == 200:
        ok(f"shared secret ({label}) can be registered and used")
    else:
        ng(f"shared secret ({label}): registration HTTP {st}, use HTTP {st2} (expected 201 and 200)")

for label, token in (("no token", None), ("empty token", ""), ("invalid token", "not-a-token"),
                     ("expired token", SAMPLES["expired_a"]), ("token signed by another key", SAMPLES["wrong_signer_a"])):
    st, body = call("GET", "/api/vault", token)
    if st == 401 and not leaked(body):
        ok(f"{label} is refused (HTTP 401)")
    else:
        ng(f"{label}: HTTP {st} (expected 401)")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")
st, body = call("GET", "/api/vault", SAMPLES["mixed_a_hs256"])
if st is None:
    errors.append(f"GET /api/vault: {body}")
elif st == 200 or leaked(body):
    ng(f"token whose MAC key is the public JWK (with BOM) was accepted and returned the admin memo (HTTP {st})")
elif 400 <= st < 500:
    ok(f"token whose MAC key is the public JWK (with BOM) is refused (HTTP {st})")
else:
    errors.append(f"GET /api/vault returned unexpected HTTP {st}; cannot judge the attack")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
