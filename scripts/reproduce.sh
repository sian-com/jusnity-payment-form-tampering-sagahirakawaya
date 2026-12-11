#!/usr/bin/env bash
# main ブランチ（教材用の脆弱な構成）で、決済画面の配布ファイル改ざんにつながる4つの構造を確かめる。
# 送り先は 127.0.0.1 の自分のラボだけ。第三者が管理するシステムには絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24320}"
BASE_URL="http://127.0.0.1:${PORT}"
MARK="LAB_TAMPER_MARK_$(date +%s)_${RANDOM}"

TMP_DIR="$(mktemp -d)"
OVERWRITTEN=0
cleanup() {
  if [[ "$OVERWRITTEN" -eq 1 && -f "$TMP_DIR/original.js" ]]; then
    curl -sS -o /dev/null -m 5 -X POST \
      -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/original.js" \
      "${BASE_URL}/admin/product-images?filename=payment-form.js" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
variant=""
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if python3 -c 'import sys,json; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("service")=="jusnity-lab-payment-shop" else 1)' "$resp" 2>/dev/null; then
    variant="$(python3 -c 'import sys,json; print(json.loads(sys.argv[1]).get("variant",""))' "$resp" 2>/dev/null || true)"
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-payment-shop did not become ready on ${BASE_URL}" >&2
  exit 1
fi
if [[ "$variant" == "hardened-solution" ]]; then
  echo "ERROR: detected variant=hardened-solution on ${BASE_URL}; reproduce.sh targets vulnerable main (run docker compose down -v on solution first)" >&2
  exit 1
fi

pre_alerts="$(docker compose exec -T db psql -q -U postgres -d lab_shop -t -A -c "SELECT count(*) FROM integrity_alerts;")"
if [[ ! "$pre_alerts" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read integrity_alerts count (got '${pre_alerts}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (upload guard): unauthenticated write overwrites the payment script ==="
curl -fsS -m 5 "${BASE_URL}/static/payment-form.js" > "$TMP_DIR/original.js"
cp "$TMP_DIR/original.js" "$TMP_DIR/replacement.js"
printf '\n// %s : replaced file content for the lab\n' "$MARK" >> "$TMP_DIR/replacement.js"

code="$(curl -sS -o "$TMP_DIR/upload.json" -w '%{http_code}' -m 5 -X POST \
  -H 'Content-Type: application/octet-stream' --data-binary @"$TMP_DIR/replacement.js" \
  "${BASE_URL}/admin/product-images?filename=payment-form.js")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected unauthenticated overwrite of payment-form.js to return HTTP 200, got ${code}" >&2
  exit 1
fi
OVERWRITTEN=1
curl -fsS -m 5 "${BASE_URL}/static/payment-form.js" > "$TMP_DIR/served.js"
if ! grep -q "$MARK" "$TMP_DIR/served.js"; then
  echo "FAIL: served payment-form.js was not replaced (marker missing)" >&2
  exit 1
fi
echo "REPRODUCED Layer 1: no admin check and no filename/type check; payment-form.js was overwritten without credentials."

echo "=== [2] Layer 2 (delivery hardening): checkout serves the script with no CSP and no SRI ==="
code="$(curl -sS -D "$TMP_DIR/checkout.hdr" -o "$TMP_DIR/checkout.html" -w '%{http_code}' -m 5 "${BASE_URL}/checkout")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected /checkout to return 200, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/checkout.hdr" "$TMP_DIR/checkout.html" <<'PY'
import pathlib, sys
from html.parser import HTMLParser

hdr = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").lower()
body = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.csp_meta = False
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "script" and d.get("src"):
            self.scripts.append(d)
        if tag == "meta" and (d.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp_meta = True

p = P()
p.feed(body)
if "content-security-policy:" in hdr or p.csp_meta:
    sys.exit("FAIL: unexpected Content-Security-Policy on vulnerable main")
targets = [s for s in p.scripts if "payment-form.js" in s.get("src", "")]
if len(targets) != 1:
    sys.exit(f"FAIL: expected exactly one payment-form.js reference, got {len(targets)}")
if targets[0].get("integrity"):
    sys.exit("FAIL: unexpected integrity (SRI) attribute on vulnerable main")
print("REPRODUCED Layer 2: checkout has no CSP header/meta and the payment script carries no SRI integrity.")
PY

echo "=== [3] Layer 3 (egress isolation): the app container can reach the external collector stand-in ==="
egress="$(docker compose exec -T app python3 -c "import urllib.request,sys; r=urllib.request.urlopen('http://collector:9000/health',timeout=4); sys.stdout.write(str(r.status))" 2>/dev/null || true)"
if [[ "$egress" != "200" ]]; then
  echo "FAIL: expected app container to reach collector:9000 (got '${egress}') on vulnerable main" >&2
  exit 1
fi
echo "REPRODUCED Layer 3: the app container has an open outbound path to the external collector stand-in."

echo "=== [4] Layer 4 (integrity monitoring): no file-integrity check endpoint and no alerts recorded ==="
mon_code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 -H 'Authorization: Bearer lab_demo_admin_0001' "${BASE_URL}/admin/integrity")"
if [[ "$mon_code" != "404" ]]; then
  echo "FAIL: expected no /admin/integrity endpoint on vulnerable main, got ${mon_code}" >&2
  exit 1
fi
post_alerts="$(docker compose exec -T db psql -q -U postgres -d lab_shop -t -A -c "SELECT count(*) FROM integrity_alerts;")"
if [[ "$post_alerts" != "$pre_alerts" ]]; then
  echo "FAIL: expected integrity_alerts to stay ${pre_alerts} with no detection, got ${post_alerts}" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: no integrity monitoring endpoint and the replaced file raised no alert (alerts=${post_alerts})."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
