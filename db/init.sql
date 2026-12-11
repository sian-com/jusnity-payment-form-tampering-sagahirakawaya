-- 教材用の架空ECショップのデータベース初期化スクリプト（データはすべて架空）
-- カード情報（番号・有効期限・セキュリティコード）の列は持たない「非保持」の設計。
-- それでも決済画面のスクリプトが改ざんされると、ブラウザの入力が外部へ写される、という構造を学ぶための教材。

CREATE ROLE shop_app WITH
    LOGIN
    PASSWORD 'shop_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_shop FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_shop TO shop_app;
GRANT USAGE ON SCHEMA public TO shop_app;

CREATE TABLE products (
    sku TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    price_yen INTEGER NOT NULL CHECK (price_yen > 0)
);

INSERT INTO products (sku, product_name, price_yen) VALUES
    ('LAB-ITEM-001', 'サンプル詰め合わせA（架空）', 3240),
    ('LAB-ITEM-002', 'サンプル詰め合わせB（架空）', 4320),
    ('LAB-ITEM-003', 'お試しセット（架空）', 1980);

CREATE TABLE orders (
    order_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    order_ref TEXT NOT NULL UNIQUE,
    customer_name TEXT NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL,
    sku TEXT NOT NULL REFERENCES products(sku),
    quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10),
    total_yen INTEGER NOT NULL,
    payment_status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO orders (order_ref, customer_name, address, phone, email, sku, quantity, total_yen, payment_status) VALUES
    ('ORD-SEED-0001', '山田 太郎', '東京都サンプル区サンプル町1-1-1', '090-0000-0011', 'taro.yamada@example.invalid', 'LAB-ITEM-001', 1, 3240, 'authorized'),
    ('ORD-SEED-0002', '佐藤 花子', '東京都サンプル区サンプル町2-2-2', '090-0000-0022', 'hanako.sato@example.invalid', 'LAB-ITEM-002', 2, 8640, 'cash_on_delivery');

-- 決済画面の配布ファイルの改ざんを検知したときの記録（main では使われない）
CREATE TABLE integrity_alerts (
    alert_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_name TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    actual_sha256 TEXT NOT NULL,
    action TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT SELECT ON products TO shop_app;
GRANT SELECT, INSERT ON orders TO shop_app;
GRANT SELECT, INSERT ON integrity_alerts TO shop_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO shop_app;
