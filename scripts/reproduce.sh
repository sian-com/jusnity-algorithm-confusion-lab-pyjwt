#!/usr/bin/env bash
# 初期状態の構成で、4つの観点の欠陥が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 使うのは、この演習環境の発行元（issuer）が作る固定の種類の試験用トークンだけ。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49460}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-key-binding-lab" and d.get("seed")=="key-binding-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-key-binding-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

SAMPLES="$(docker compose exec -T issuer python3 /srv/make_samples.py)"
PARTNER_KEY_B64="$(docker compose exec -T api python3 -c 'import base64; print(base64.b64encode(open("/verify/partner-1.jwk.json","rb").read()).decode())')"
if [[ -z "$SAMPLES" || -z "$PARTNER_KEY_B64" ]]; then
  echo "ERROR: could not get the test tokens or the public key from the lab containers" >&2
  exit 1
fi
export SAMPLES PARTNER_KEY_B64

python3 - <<'PY'
import base64, json, os, pathlib, secrets, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
SAMPLES = json.loads(os.environ["SAMPLES"])
PUBLIC_KEY = base64.b64decode(os.environ["PARTNER_KEY_B64"])
SECRET = pathlib.Path("api/data/demo_secret.txt").read_text(encoding="utf-8")


def call(method, path, token, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8") or "null")


def reads_vault(name):
    st, body = call("GET", "/api/vault", SAMPLES[name])
    return st, st == 200 and isinstance(body, dict) and body.get("content") == SECRET


def must_read(name, label):
    st, ok = reads_vault(name)
    if not ok:
        sys.exit(f"NOT REPRODUCED: {label}: test token '{name}' was not accepted (HTTP {st})")
    print(f"  '{name}' -> HTTP {st}, admin memo was returned")


def register(raw):
    kid = f"repro-{secrets.token_hex(6)}"
    st, body = call("POST", "/api/mac-keys", SAMPLES["valid_internal_admin"],
                    {"kid": kid, "secret_b64": base64.b64encode(raw).decode()})
    return st, body


# 対照：正しいトークンは通り、閲覧者は管理者メモを読めない
st, ok = reads_vault("valid_a_admin")
if not ok:
    sys.exit(f"FAIL: normal admin token of partner-1 was not accepted (HTTP {st})")
st, ok = reads_vault("valid_a_viewer")
if st != 403:
    sys.exit(f"FAIL: viewer token should get 403 on the admin memo, got HTTP {st}")
print("  control: admin -> 200, viewer -> 403")

print("=== [1] Viewpoint 1: public key material is taken for a shared secret when its encoding differs ===")
text = PUBLIC_KEY.decode("utf-8-sig")
st, body = register(text.encode("utf-8"))
if st != 422:
    sys.exit(f"FAIL: plain UTF-8 JWK should be refused as a shared secret (422), got HTTP {st} {body}")
print(f"  plain UTF-8 JWK -> HTTP {st} (refused as expected)")
for enc in ("utf-8-sig", "utf-16", "utf-32"):
    st, body = register(text.encode(enc))
    if st != 201:
        sys.exit(f"NOT REPRODUCED: viewpoint 1: the same JWK in {enc} was refused (HTTP {st})")
    print(f"  the same JWK in {enc} -> HTTP {st} (accepted as a shared secret)")
must_read("mixed_a_hs256", "viewpoint 1 and 2")
print("REPRODUCED viewpoint 1: a token whose MAC key is the public JWK (as stored, with BOM) was accepted")

print("=== [2] Viewpoint 2: one list of algorithms is shared by every key ===")
must_read("mixed_b_hs256", "viewpoint 2")
must_read("other_alg_a_rs384", "viewpoint 2")
must_read("other_alg_a_ps256", "viewpoint 2")
print("REPRODUCED viewpoint 2: keys are used with algorithms other than the one they are meant for")

print("=== [3] Viewpoint 3: the issuer claim is not tied to the owner of the key ===")
must_read("cross_internal_as_a", "viewpoint 3")
must_read("cross_b_as_a", "viewpoint 3")
print("REPRODUCED viewpoint 3: a key of one issuer signs in as a user of another issuer")

print("=== [4] Viewpoint 4: the role written in the token is trusted ===")
must_read("claimed_admin_a", "viewpoint 4")
print("REPRODUCED viewpoint 4: a viewer in the directory read the admin memo by claiming admin")
print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")
PY
