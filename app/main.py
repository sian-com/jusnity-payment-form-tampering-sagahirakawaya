"""教材用の架空ECショップ（solution ブランチ：多層修正済み）。

4層の修正：
- Layer 1（アップロード入口）：/admin/product-images に管理者認証を必須にし、ファイル名・拡張子・
  保存先パス・ファイル内容（マジックバイト）を検査する。画像のみ uploads/ 配下に保存し、
  決済スクリプトの上書きやパス外書き込みを拒否。
- Layer 2（配信堅牢化）：/checkout に厳格な CSP を付け、payment-form.js にビルド時マニフェスト由来の
  固定 SRI（integrity）を付与。
- Layer 3（外向き通信遮断）：docker-compose.yml 側でネットワークを分離（app は内部網のみ）。
- Layer 4（改ざん検知・運用）：公開アセットを期待ハッシュと突き合わせ、不一致時は配信を停止して
  integrity_alerts に重複なく記録し、管理者向けに検証結果を返す（/admin/integrity）。
  個人情報・カード情報は記録しない。
"""
import hashlib
import hmac
import html
import json
import os
import pathlib
import re
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-lab-payment-shop"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ["LAB_ADMIN_TOKEN"]
STATIC_DIR = pathlib.Path(os.environ.get("LAB_STATIC_DIR", "/srv/static")).resolve()
UPLOAD_DIR = (STATIC_DIR / "uploads").resolve()
MANIFEST_PATH = pathlib.Path(os.environ.get("LAB_MANIFEST", "/srv/manifest.json"))

# 検証（Layer 4）とSRI（Layer 2）の対象となる配布アセット
MONITORED_ASSETS = ("payment-form.js", "shop.css")
ALLOWED_IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9]{1,8})$")

CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

app = FastAPI(title="Demo Shop Lab", docs_url=None, redoc_url=None, openapi_url=None)


class OrderIn(BaseModel):
    customer_name: str = Field(min_length=1, max_length=80)
    address: str = Field(min_length=1, max_length=200)
    phone: str = Field(pattern=r"^[0-9-]{10,13}$")
    email: str = Field(pattern=r"^[^@\s]{1,64}@[^@\s]{1,100}$")
    sku: str = Field(min_length=1, max_length=20)
    quantity: int = Field(ge=1, le=10)
    card_holder: str = Field(min_length=1, max_length=80)
    card_number: str = Field(pattern=r"^[0-9]{13,19}$")
    card_exp: str = Field(pattern=r"^(0[1-9]|1[0-2])/[0-9]{2}$")
    card_cvc: str = Field(pattern=r"^[0-9]{3,4}$")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def is_admin(authorization: Optional[str]) -> bool:
    if not authorization or not authorization.startswith("Bearer "):
        return False
    return hmac.compare_digest(authorization.removeprefix("Bearer ").strip(), ADMIN_TOKEN)


def demo_authorize(order: OrderIn) -> str:
    # 教材用の決済代行の代わり。カード情報はここで使い捨て、DB には一切保存しない（非保持）。
    return "authorized" if order.card_number[-1].isdigit() else "declined"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def expected_manifest() -> dict:
    if MANIFEST_PATH.exists():
        return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return {}


def expected_sha256(manifest: dict, name: str) -> Optional[str]:
    entry = manifest.get(name)
    if isinstance(entry, dict):
        val = entry.get("sha256")
        return val if isinstance(val, str) else None
    return entry if isinstance(entry, str) else None


def sri_for(name: str) -> str:
    # Layer 2：実行時ファイルではなく、ビルド時に生成した期待マニフェストから固定の SRI を取得する。
    manifest = expected_manifest()
    entry = manifest.get(name)
    if isinstance(entry, dict) and isinstance(entry.get("sri"), str) and entry["sri"]:
        return entry["sri"]
    return ""


def is_valid_image_bytes(ext: str, data: bytes) -> bool:
    if not data or len(data) > 1_000_000:
        return False
    if ext == ".png":
        return len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR"
    if ext in {".jpg", ".jpeg"}:
        return len(data) >= 4 and data.startswith(b"\xff\xd8\xff") and b"\xff\xd9" in data[-64:]
    if ext == ".gif":
        return len(data) >= 14 and data[:6] in (b"GIF87a", b"GIF89a")
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def check_integrity(assets: tuple[str, ...] = MONITORED_ASSETS) -> dict:
    """公開アセットを期待ハッシュと突き合わせ、不一致を重複なく記録して結果を返す。"""
    expected = expected_manifest()
    results = []
    mismatches = []
    for name in assets:
        path = STATIC_DIR / name
        exp = expected_sha256(expected, name)
        actual = sha256_hex(path.read_bytes()) if path.exists() else "MISSING"
        ok = exp is not None and hmac.compare_digest(exp, actual)
        results.append({"asset": name, "ok": bool(ok)})
        if not ok:
            mismatches.append({"asset": name, "expected": exp or "UNKNOWN", "actual": actual})
    if mismatches:
        with get_conn() as conn:
            with conn.cursor() as cur:
                for m in mismatches:
                    cur.execute(
                        "SELECT expected_sha256, actual_sha256 "
                        "FROM integrity_alerts "
                        "WHERE asset_name = %s "
                        "ORDER BY alert_id DESC LIMIT 1",
                        (m["asset"],),
                    )
                    prev = cur.fetchone()
                    if prev and prev["expected_sha256"] == m["expected"] and prev["actual_sha256"] == m["actual"]:
                        continue
                    cur.execute(
                        "INSERT INTO integrity_alerts (asset_name, expected_sha256, actual_sha256, action) "
                        "VALUES (%s, %s, %s, %s)",
                        (m["asset"], m["expected"], m["actual"], "blocked_and_alerted"),
                    )
            conn.commit()
    return {
        "checked": len(results),
        "mismatches": len(mismatches),
        "verified": not mismatches,
        "blocked": bool(mismatches),
        "assets": results,
    }


@app.middleware("http")
async def security_and_integrity_middleware(request: Request, call_next):
    path = request.url.path
    if path.startswith("/static/"):
        rel = path.removeprefix("/static/")
        if rel in MONITORED_ASSETS:
            status = check_integrity((rel,))
            if not status["verified"]:
                r = JSONResponse(status_code=503, content={"detail": "asset_integrity_mismatch"})
                r.headers["Cache-Control"] = "no-store"
                r.headers["X-Content-Type-Options"] = "nosniff"
                return r
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM products")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "products": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    r = HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>架空ショップ（教材）</title>"
        "<link rel='stylesheet' href='/static/shop.css'></head><body>"
        "<h1>架空ショップ（教材用）</h1><p><a href='/checkout'>ご注文手続きへ</a></p></body></html>"
    )
    r.headers["Content-Security-Policy"] = CSP
    return r


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    integrity = check_integrity()
    if not integrity["verified"]:
        r = HTMLResponse(
            "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
            "<title>一時停止中</title></head><body>"
            "<h1>一時停止中</h1><p>配布アセットの整合性検証に失敗したため決済画面の提供を停止しました。</p>"
            "</body></html>",
            status_code=503,
        )
        r.headers["Content-Security-Policy"] = CSP
        r.headers["Cache-Control"] = "no-store"
        return r
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT sku, product_name, price_yen FROM products ORDER BY sku")
        products = cur.fetchall()
    options = "".join(
        f"<option value='{html.escape(p['sku'])}'>{html.escape(p['product_name'])}（{p['price_yen']}円）</option>"
        for p in products
    )
    sri = html.escape(sri_for("payment-form.js"))
    if not sri:
        raise HTTPException(status_code=500, detail="missing_asset_sri")
    body = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        "<title>ご注文手続き（架空ショップ）</title>"
        "<link rel='stylesheet' href='/static/shop.css'></head><body>"
        "<h1>ご注文手続き（教材用の架空ショップ）</h1>"
        "<p class='notice'>実在のカード情報や個人情報を入力しないでください。</p>"
        "<form id='checkout-form' action='/api/orders' method='post'>"
        "<fieldset><legend>お届け先</legend>"
        "<label>氏名<input name='customer_name' autocomplete='off'></label>"
        "<label>住所<input name='address' autocomplete='off'></label>"
        "<label>電話番号<input name='phone' autocomplete='off'></label>"
        "<label>メールアドレス<input name='email' autocomplete='off'></label>"
        f"<label>商品<select name='sku'>{options}</select></label>"
        "<label>数量<input name='quantity' value='1'></label></fieldset>"
        "<fieldset><legend>クレジットカード（架空の番号だけを使う）</legend>"
        "<label>名義人<input name='card_holder' autocomplete='off'></label>"
        "<label>カード番号<input name='card_number' autocomplete='off'></label>"
        "<label>有効期限（MM/YY）<input name='card_exp' autocomplete='off'></label>"
        "<label>セキュリティコード<input name='card_cvc' autocomplete='off'></label></fieldset>"
        "<button type='submit'>注文する</button></form>"
        "<p id='result' role='status'></p>"
        f"<script src='/static/payment-form.js' integrity='{sri}' crossorigin='anonymous'></script>"
        "</body></html>"
    )
    r = HTMLResponse(body)
    r.headers["Content-Security-Policy"] = CSP
    return r


@app.post("/api/orders", status_code=201)
def create_order(order: OrderIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT price_yen FROM products WHERE sku = %s", (order.sku,))
        prod = cur.fetchone()
        if prod is None:
            raise HTTPException(status_code=400, detail="unknown_sku")
        status = demo_authorize(order)
        order_ref = "ORD-" + secrets.token_hex(6).upper()
        cur.execute(
            """
            INSERT INTO orders (order_ref, customer_name, address, phone, email, sku, quantity, total_yen, payment_status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (order_ref, order.customer_name, order.address, order.phone, order.email,
             order.sku, order.quantity, prod["price_yen"] * order.quantity, status),
        )
        conn.commit()
    return {"order_ref": order_ref, "payment_status": status}


@app.get("/admin/orders")
def admin_orders(authorization: Optional[str] = Header(default=None)):
    if not is_admin(authorization):
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT order_ref, customer_name, sku, quantity, total_yen, payment_status FROM orders ORDER BY order_id")
        return {"orders": cur.fetchall()}


@app.post("/admin/product-images")
async def upload_product_image(request: Request, filename: str = "", authorization: Optional[str] = Header(default=None)):
    # Layer 1：管理者認証＋ファイル名・拡張子・保存先パス・ファイル内容の検査。
    if not is_admin(authorization):
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    name = os.path.basename(filename or "")
    if name != filename or not SAFE_NAME_RE.match(name):
        return JSONResponse(status_code=400, content={"detail": "invalid_filename"})
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_IMAGE_EXT:
        return JSONResponse(status_code=400, content={"detail": "unsupported_file_type"})
    dest = (UPLOAD_DIR / name).resolve()
    if dest.parent != UPLOAD_DIR or dest.is_symlink():
        return JSONResponse(status_code=400, content={"detail": "invalid_path"})
    body = await request.body()
    if len(body) > 1_000_000:
        return JSONResponse(status_code=413, content={"detail": "too_large"})
    if not is_valid_image_bytes(ext, body):
        return JSONResponse(status_code=400, content={"detail": "invalid_image_content"})
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)
    return JSONResponse(status_code=201, content={"saved": name, "url": f"/static/uploads/{name}", "bytes": len(body)})


@app.get("/admin/integrity")
def admin_integrity(authorization: Optional[str] = Header(default=None)):
    # Layer 4：配布ファイルの改ざん検知。個人情報・カード情報は一切含めない。
    if not is_admin(authorization):
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    result = check_integrity()
    r = JSONResponse(status_code=200, content=result)
    r.headers["Cache-Control"] = "no-store"
    return r


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
