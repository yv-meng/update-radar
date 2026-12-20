"""Update Radar 1.0.1 本地测试：发现去重/历史、Notify 单条与摘要、自动检查调度、报告。"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / "app" / "bin" / "radar_server.py"
SOCK = "/tmp/update-radar-101-test.sock"
DATA = tempfile.mkdtemp(prefix="update-radar-101-data-")
SCAN = tempfile.mkdtemp(prefix="update-radar-101-scan-")


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, str]:
    import http.client

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(20)
    client.connect(SOCK)

    class UnixConnection(http.client.HTTPConnection):
        def __init__(self):
            super().__init__("localhost")

        def connect(self):
            self.sock = client

    conn = UnixConnection()
    conn.request(method, path, body=body, headers=headers or {})
    response = conn.getresponse()
    payload = response.read().decode("utf-8", "replace")
    conn.close()
    return response.status, payload


RECEIVED: list[dict] = []


class NotifyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            body = {}
        RECEIVED.append({"token": self.headers.get("X-Webhook-Token") or "", "body": body})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "11")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')


def main() -> int:
    app_dir = Path(SCAN) / "demo"
    app_dir.mkdir(parents=True)
    (app_dir / "config.ini").write_text(json.dumps({
        "id": "demo", "version": "1.0.0", "application_type": "docker",
    }), encoding="utf-8")
    (app_dir / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: nginx:1.25.0\n", encoding="utf-8")
    # 预置 registry 缓存：避免测试依赖外网；nginx:1.25.1 高于当前 1.25.0
    Path(DATA).mkdir(parents=True, exist_ok=True)
    cache = {"docker.io/library/nginx": {"ts": time.time(), "tags": ["1.25.0", "1.25.1"], "error": ""}}
    (Path(DATA) / "registry_cache.json").write_text(json.dumps(cache), encoding="utf-8")

    notify_server = ThreadingHTTPServer(("127.0.0.1", 0), NotifyHandler)
    notify_port = notify_server.server_address[1]
    threading.Thread(target=notify_server.serve_forever, daemon=True).start()

    if os.path.exists(SOCK):
        os.unlink(SOCK)
    env = {
        **os.environ, "SOCKET_PATH": SOCK, "DATA_DIR": DATA, "AUTH_DISABLED": "0",
        "UPDATE_RADAR_ROOTS": SCAN, "UPDATE_RADAR_SCHEDULE_FAST": "1",
    }
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "TOS_HTTP_PROXY"):
        env.pop(k, None)
    proc = subprocess.Popen([sys.executable, str(SERVER)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    failures = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail[:260]}")
        if not ok:
            failures.append(name)

    try:
        for _ in range(30):
            if os.path.exists(SOCK):
                break
            time.sleep(0.3)
        check("socket_ready", os.path.exists(SOCK))
        status, _ = request("GET", "/api/health")
        check("auth_401", status == 401, str(status))
        auth = {"Cookie": "TMSESSNAME=test; X-Csrf-Token=csrf", "X-Csrf-Token": "csrf"}
        status, body = request("GET", "/api/health", headers=auth)
        check("auth_200", status == 200 and "update-radar" in body, body[:160])

        cfg_body = json.dumps({
            "notify_url": f"http://127.0.0.1:{notify_port}/api/webhook/update-radar",
            "webhook_token": "tok-101", "auto_check_minutes": 0,
        }).encode()
        status, body = request("POST", "/api/config", body=cfg_body, headers={**auth, "Content-Type": "application/json"})
        check("config_write", status == 200 and "tok-101" in body and "auto_check_minutes" in body, body[:220])

        status, body = request("GET", "/api/updates", headers=auth)
        ur = json.loads(body) if status == 200 else {}
        summ = ur.get("summary") or {}
        ups = ur.get("updates") or []
        check("updates_new", status == 200 and summ.get("updates") == 1 and summ.get("new_updates") == 1 and summ.get("notified") == 1 and ups and ups[0].get("suggested_tag") == "1.25.1" and ups[0].get("new") is True, body[:280])
        check("notify_single", len(RECEIVED) == 1 and RECEIVED[0]["token"] == "tok-101" and RECEIVED[0]["body"].get("event") == "update-available" and "1.25.1" in RECEIVED[0]["body"].get("title", ""), json.dumps(RECEIVED[:1])[:260])

        status, body = request("GET", "/api/updates", headers=auth)
        ur2 = json.loads(body) if status == 200 else {}
        check("dedupe_second_run", status == 200 and ur2.get("summary", {}).get("new_updates") == 0 and ur2.get("summary", {}).get("notified") == 0 and len(RECEIVED) == 1, body[:240])

        status, body = request("GET", "/api/history", headers=auth)
        hist = json.loads(body) if status == 200 else {}
        entries = hist.get("entries") or []
        check("history", status == 200 and entries and entries[0].get("suggested_tag") == "1.25.1" and entries[0].get("notified") is True, body[:260])

        status, body = request("POST", "/api/notify", body=b"{}", headers={**auth, "Content-Type": "application/json"})
        dg = json.loads(body) if status == 200 else {}
        check("digest", status == 200 and dg.get("notified") is True and dg.get("updates") == 1 and len(RECEIVED) == 2 and RECEIVED[1]["body"].get("event") == "update-digest", body[:240])

        # 新 tag 出现 + 自动检查调度
        cache2 = {"docker.io/library/nginx": {"ts": time.time(), "tags": ["1.25.0", "1.25.1", "1.25.2"], "error": ""}}
        (Path(DATA) / "registry_cache.json").write_text(json.dumps(cache2), encoding="utf-8")
        cfg2 = json.dumps({"auto_check_minutes": 0.05}).encode()
        status, body = request("POST", "/api/config", body=cfg2, headers={**auth, "Content-Type": "application/json"})
        check("config_auto", status == 200 and '"auto_check_minutes": 0.05' in body, body[:200])

        auto_ok = False
        deadline = time.time() + 14
        while time.time() < deadline:
            status, body = request("GET", "/api/history?limit=10", headers=auth)
            hist2 = json.loads(body) if status == 200 else {}
            if any(e.get("suggested_tag") == "1.25.2" and e.get("notified") is True for e in hist2.get("entries") or []):
                auto_ok = True
                break
            time.sleep(0.4)
        check("auto_check_new_update", auto_ok, body[:260])
        check("auto_notify_sent", len(RECEIVED) >= 3 and any("1.25.2" in (r["body"].get("title") or "") for r in RECEIVED), json.dumps([r["body"].get("title") for r in RECEIVED])[:240])

        status, body = request("GET", "/api/audit?limit=80", headers=auth)
        check("audit_auto", status == 200 and '"kind": "auto_check"' in body and '"kind": "digest"' in body, body[:200])

        status, body = request("GET", "/api/report", headers=auth)
        check("report", status == 200 and "# TOS Update Radar Report" in body and "1.25.2" in body, body[:200])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        notify_server.shutdown()
        shutil.rmtree(DATA, ignore_errors=True)
        shutil.rmtree(SCAN, ignore_errors=True)

    print("failures", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
