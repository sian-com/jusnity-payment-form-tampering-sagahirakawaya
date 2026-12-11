"""教材用の架空ECショップ（main ブランチ：意図的に脆弱な構成）。

学ぶ構造：
- 商品画像のアップロード口に管理者確認がなく、ファイル名・種類も確かめず、
  決済画面のスクリプトと同じ公開ディレクトリへ保存する（不正なファイルを置ける入口）。
- 決済画面に CSP も SRI もなく、差し替えられたスクリプトがそのまま動き、どこへでも送信できる。
- 配布ファイルの改ざんを検知する仕組みがない（integrity_alerts は空のまま）。
- アプリのコンテナが外部の送信先へ自由に通信できる（サーバー側の処理が改ざんされた場合の持ち出し経路）。
カード情報は DB に保存しない（非保持）が、それでも画面の入力は写し取られ得る。
"""
import hmac
import html
import os
import pathlib
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-lab-payment-shop"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ["LAB_ADMIN_TOKEN"]
STATIC_DIR = pathlib.Path(os.environ.get("LAB_STATIC_DIR", "/srv/static"))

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


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM products")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "products": cnt}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>架空ショップ（教材）</title>"
        "<link rel='stylesheet' href='/static/shop.css'></head><body>"
        "<h1>架空ショップ（教材用）</h1><p><a href='/checkout'>ご注文手続きへ</a></p></body></html>"
    )


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT sku, product_name, price_yen FROM products ORDER BY sku")
        products = cur.fetchall()
    options = "".join(
        f"<option value='{html.escape(p['sku'])}'>{html.escape(p['product_name'])}（{p['price_yen']}円）</option>"
        for p in products
    )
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
        "<script src='/static/payment-form.js'></script>"
        "</body></html>"
    )
    return HTMLResponse(body)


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
async def upload_product_image(request: Request, filename: str = ""):
    # 脆弱：管理者確認がない（/admin/orders にはあるのに、ここだけ抜けている）。
    # 脆弱：ファイル名・拡張子・中身を確かめず、決済スクリプトと同じ公開ディレクトリに上書き保存する。
    body = await request.body()
    dest = STATIC_DIR / filename
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)
    return {"saved": filename, "url": f"/static/{filename}", "bytes": len(body)}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
