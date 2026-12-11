#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4層の修正が効いていること・正常系が壊れていないことを確かめる。
# 1層でも main の構成へ戻すと、この検査は終了コード 1 で落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24320}"
COLLECTOR_PORT="${LAB_COLLECTOR_PORT:-24321}"
BASE_URL="http://127.0.0.1:${PORT}"
COLLECTOR_URL="http://127.0.0.1:${COLLECTOR_PORT}"
ADMIN="lab_demo_admin_0001"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready, variant=hardened-solution) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if python3 -c 'import sys,json; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("service")=="jusnity-lab-payment-shop" and d.get("variant")=="hardened-solution" else 1)' "$resp" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-payment-shop (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: upload requires admin auth and validates filename/type/path ==="
curl -fsS -m 5 "${BASE_URL}/static/payment-form.js" > "$TMP_DIR/original.js"
printf '\n// LAB_SOLUTION_SHOULD_REJECT\n' >> "$TMP_DIR/js_payload.js"

# 1a) 未認証のアップロード -> 401
code="$(curl -sS -o "$TMP_DIR/o.json" -w '%{http_code}' -m 5 -X POST \
  -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/js_payload.js" \
  "${BASE_URL}/admin/product-images?filename=payment-form.js")"
[[ "$code" == "401" ]] || { echo "FAIL: unauthenticated upload expected 401, got ${code}" >&2; exit 1; }

# 1b) 管理者でも .js（実行可能アセット）は拒否 -> 400
code="$(curl -sS -o "$TMP_DIR/o.json" -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer ${ADMIN}" \
  -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/js_payload.js" \
  "${BASE_URL}/admin/product-images?filename=payment-form.js")"
[[ "$code" == "400" ]] || { echo "FAIL: admin upload of .js expected 400, got ${code}" >&2; exit 1; }

# 1c) パス・トラバーサルは拒否 -> 400
for bad in "../manifest.json" "..%2f..%2fmain.py" "sub/evil.png"; do
  code="$(curl -sS -o "$TMP_DIR/o.json" -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer ${ADMIN}" \
    -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/original.js" \
    "${BASE_URL}/admin/product-images?filename=${bad}")"
  [[ "$code" == "400" ]] || { echo "FAIL: traversal filename '${bad}' expected 400, got ${code}" >&2; exit 1; }
done

# 1d) 正常系：管理者が妥当な画像をアップロード -> 201
printf 'PNG-ish bytes (lab)\n' > "$TMP_DIR/pic.png"
code="$(curl -sS -o "$TMP_DIR/ok.json" -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer ${ADMIN}" \
  -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/pic.png" \
  "${BASE_URL}/admin/product-images?filename=sample-pic.png")"
[[ "$code" == "201" ]] || { echo "FAIL: admin upload of valid image expected 201, got ${code}" >&2; exit 1; }

# 1e) 決済スクリプトは差し替わっていない
curl -fsS -m 5 "${BASE_URL}/static/payment-form.js" > "$TMP_DIR/served.js"
if ! cmp -s "$TMP_DIR/original.js" "$TMP_DIR/served.js"; then
  echo "FAIL: payment-form.js changed unexpectedly" >&2; exit 1
fi
echo "PASS [1]: unauth=401, .js rejected=400, traversal rejected=400, valid image=201, payment script intact."

echo "=== [2] Layer 2: /checkout sends a strict CSP and the payment script carries a matching SRI ==="
curl -fsS -D "$TMP_DIR/checkout.hdr" -m 5 "${BASE_URL}/checkout" > "$TMP_DIR/checkout.html"
python3 - "$TMP_DIR/checkout.hdr" "$TMP_DIR/checkout.html" "$TMP_DIR/served.js" <<'PY'
import base64, hashlib, pathlib, sys
from html.parser import HTMLParser

hdr = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
body = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
js = pathlib.Path(sys.argv[3]).read_bytes()

csp = ""
for line in hdr.splitlines():
    if line.lower().startswith("content-security-policy:"):
        csp = line.split(":", 1)[1].strip().lower()
if not csp:
    sys.exit("FAIL: missing Content-Security-Policy header on /checkout")
for need in ("script-src", "connect-src"):
    if need not in csp:
        sys.exit(f"FAIL: CSP missing {need}: {csp}")
if "script-src 'self'" not in csp:
    sys.exit(f"FAIL: CSP script-src is not restricted to 'self': {csp}")
if "unsafe-inline" in csp or "'unsafe-eval'" in csp or "*" in csp:
    sys.exit(f"FAIL: CSP is too permissive: {csp}")

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.t = []
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "script" and "payment-form.js" in (d.get("src") or ""):
            self.t.append(d)

p = P()
p.feed(body)
if len(p.t) != 1:
    sys.exit(f"FAIL: expected one payment-form.js script tag, got {len(p.t)}")
integ = p.t[0].get("integrity", "")
if not integ.startswith("sha384-"):
    sys.exit(f"FAIL: payment-form.js has no sha384 SRI: {integ!r}")
expected = "sha384-" + base64.b64encode(hashlib.sha384(js).digest()).decode("ascii")
if integ != expected:
    sys.exit(f"FAIL: SRI does not match served script\n integrity={integ}\n expected ={expected}")
print("PASS [2]: strict CSP present and SRI matches the served payment-form.js.")
PY

echo "=== [3] Layer 3: the app container cannot reach the external collector (positive controls included) ==="
# 正の対照1：collector 自体は生きている（ホストから到達できる）
chealth="$(curl -fsS -m 3 "${COLLECTOR_URL}/health" 2>/dev/null || true)"
echo "$chealth" | python3 -c 'import sys,json; d=json.loads(sys.stdin.read() or "{}"); sys.exit(0 if d.get("service")=="jusnity-lab-collector" else 1)' \
  || { echo "FAIL: collector stand-in is not reachable from host (cannot assert isolation)" >&2; exit 1; }
# 正の対照2：app は db に到達して稼働している（/ready が ok）
curl -fsS -m 3 "${BASE_URL}/ready" >/dev/null || { echo "FAIL: app is not serving via gateway" >&2; exit 1; }
# 本検査：app コンテナから collector へは到達できない
egress="$(docker compose exec -T app python3 -c "import urllib.request,sys
try:
    r=urllib.request.urlopen('http://collector:9000/health',timeout=4); sys.stdout.write('REACHED:%d'%r.status)
except Exception as e:
    sys.stdout.write('BLOCKED:%s'%type(e).__name__)" 2>/dev/null || true)"
case "$egress" in
  BLOCKED:*) echo "PASS [3]: app -> collector is blocked (${egress}); collector alive from host; app alive via gateway." ;;
  *) echo "FAIL: expected app->collector to be blocked, got '${egress}'" >&2; exit 1 ;;
esac

echo "=== [4] Layer 4: integrity monitoring endpoint reports verified assets; table has no PII ==="
# 4a) 未認証 -> 401
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}/admin/integrity")"
[[ "$code" == "401" ]] || { echo "FAIL: /admin/integrity unauth expected 401, got ${code}" >&2; exit 1; }
# 4b) 管理者 -> 200 verified
curl -fsS -m 5 -H "Authorization: Bearer ${ADMIN}" "${BASE_URL}/admin/integrity" > "$TMP_DIR/integ.json"
python3 - "$TMP_DIR/integ.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if not (d.get("verified") is True and d.get("mismatches") == 0 and d.get("checked", 0) >= 2):
    sys.exit(f"FAIL: unexpected integrity result {d}")
print("PASS [4a]: integrity endpoint reports all monitored assets verified.")
PY
# 4c) 監査テーブルに個人情報・カード情報が入らない設計であること（列定義で確認）
cols="$(docker compose exec -T db psql -q -U postgres -d lab_shop -t -A \
  -c "SELECT string_agg(column_name, ',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_name='integrity_alerts';")"
python3 - "$cols" <<'PY'
import sys
cols = set(c for c in sys.argv[1].split(",") if c)
forbidden = {"customer_name", "card_number", "card_cvc", "card_holder", "phone", "email", "address"}
leak = cols & forbidden
if leak:
    sys.exit(f"FAIL: integrity_alerts contains PII/card columns: {leak}")
print(f"PASS [4b]: integrity_alerts columns carry no PII/card data ({sorted(cols)}).")
PY

echo "=== [5] Positive flow: a valid order is accepted and no card data is stored in DB ==="
order_body='{"customer_name":"山田 太郎","address":"東京都サンプル区サンプル町1-1-1","phone":"090-0000-0099","email":"demo@example.invalid","sku":"LAB-ITEM-001","quantity":1,"card_holder":"TARO YAMADA","card_number":"4000000000000002","card_exp":"12/30","card_cvc":"123"}'
code="$(curl -sS -o "$TMP_DIR/order.json" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' -d "$order_body" "${BASE_URL}/api/orders")"
[[ "$code" == "201" ]] || { echo "FAIL: valid order expected 201, got ${code}" >&2; exit 1; }
python3 - "$TMP_DIR/order.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if not str(d.get("order_ref", "")).startswith("ORD-"):
    sys.exit(f"FAIL: order response missing order_ref: {d}")
PY
ordcols="$(docker compose exec -T db psql -q -U postgres -d lab_shop -t -A \
  -c "SELECT string_agg(column_name, ',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_name='orders';")"
python3 - "$ordcols" <<'PY'
import sys
cols = set(c for c in sys.argv[1].split(",") if c)
card = {c for c in cols if c.startswith("card") or c in ("cvc", "security_code")}
if card:
    sys.exit(f"FAIL: orders table stores card data (non-retention broken): {card}")
print("PASS [5]: order accepted and DB stores no card columns (non-retention preserved).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
