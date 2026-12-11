"""教材用の「外部の送信先」役（ラボ内だけで動く受け口。実在の送信先ではない）。

改ざんされた決済画面のスクリプトや、改ざんされたサーバー側の処理が、
注文フォームの入力をどこへ写すのかを目で見るための受け口。受け取った内容はメモリにだけ置く。
"""
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE_ID = "jusnity-lab-collector"
MAX_BODY = 64 * 1024
_items: list[dict] = []
_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-collector"
    sys_version = ""

    def _send(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": SERVICE_ID})
        elif self.path == "/collected":
            with _lock:
                self._send(200, {"service": SERVICE_ID, "count": len(_items), "items": list(_items[-20:])})
        else:
            self._send(404, {"detail": "not_found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/collect":
            self._send(404, {"detail": "not_found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(max(length, 0), MAX_BODY))
        item = {
            "received_at": datetime.now(timezone.utc).isoformat(),
            "bytes": len(raw),
            "body": raw.decode("utf-8", "replace")[:2000],
        }
        with _lock:
            _items.append(item)
        self._send(200, {"received": True})

    def log_message(self, fmt, *args):
        print(f"collector: {self.command} {self.path}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
