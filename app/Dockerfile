FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY static/ /srv/static/

# Layer 4：ビルド時点の正しい配布アセットの期待ハッシュ（manifest）を公開ディレクトリの外に作る。
# 実行時に /admin/integrity がこの manifest と突き合わせて改ざんを検知する。
RUN python3 -c "import hashlib, json, pathlib; \
d = pathlib.Path('/srv/static'); \
m = {n: hashlib.sha256((d / n).read_bytes()).hexdigest() for n in ('payment-form.js', 'shop.css')}; \
pathlib.Path('/srv/manifest.json').write_text(json.dumps(m), encoding='utf-8')" \
    && chown -R appuser:appuser /app /srv

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
