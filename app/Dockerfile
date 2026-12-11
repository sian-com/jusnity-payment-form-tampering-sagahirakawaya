FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY static/ /srv/static/

# Layer 4：ビルド時点の正しい配布アセットの期待ハッシュ（SHA-256 と SRI）を公開ディレクトリの外に作る。
# 期待ハッシュと配信アセットは root 所有にして appuser からの改ざんを防ぎ、書き込み権限は uploads/ に限定する。
RUN python3 -c "import base64, hashlib, json, pathlib; \
d = pathlib.Path('/srv/static'); \
names = ('payment-form.js', 'shop.css'); \
m = {n: {'sha256': hashlib.sha256((d / n).read_bytes()).hexdigest(), 'sri': 'sha384-' + base64.b64encode(hashlib.sha384((d / n).read_bytes()).digest()).decode('ascii')} for n in names}; \
pathlib.Path('/srv/manifest.json').write_text(json.dumps(m), encoding='utf-8')" \
    && mkdir -p /srv/static/uploads \
    && chown -R root:root /app /srv \
    && chmod 0755 /app /srv /srv/static \
    && chmod 0644 /srv/manifest.json /srv/static/payment-form.js /srv/static/shop.css \
    && chown -R appuser:appuser /srv/static/uploads \
    && chmod 0755 /srv/static/uploads

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
