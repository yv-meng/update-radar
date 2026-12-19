"""Update Radar 本地测试：socket auth、扫描镜像、配置、审计。"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / "app" / "bin" / "radar_server.py"
SOCK = "/tmp/update-radar-test.sock"
DATA = tempfile.mkdtemp(prefix="update-radar-data-")
SCAN = tempfile.mkdtemp(prefix="update-radar-scan-")


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, str]:
    import http.client

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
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


def main() -> int:
    demo = Path(SCAN) / "demo"
    demo.mkdir(parents=True)
    (demo / "config.ini").write_text(json.dumps({"id": "demo", "version": "1.0.0", "application_type": "docker"}), encoding="utf-8")
    (demo / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:1.25.0\n", encoding="utf-8")

    if os.path.exists(SOCK):
        os.unlink(SOCK)
    env = {**os.environ, "SOCKET_PATH": SOCK, "DATA_DIR": DATA, "AUTH_DISABLED": "0", "UPDATE_RADAR_ROOTS": SCAN}
    proc = subprocess.Popen([sys.executable, str(SERVER)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    failures = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail[:200]}")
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
        status, body = request("GET", "/api/scan", headers=auth)
        check("scan", status == 200 and '"apps": 1' in body and '"images": 1' in body and "nginx:1.25.0" in body, body[:200])
        check("scan_tag", '"tag": "1.25.0"' in body, body[:200])
        cfg_body = json.dumps({"roots": ["/nonexistent-root"], "notify_url": ""}).encode()
        status, body = request("POST", "/api/config", body=cfg_body, headers={**auth, "Content-Type": "application/json"})
        check("config_write", status == 200 and "/nonexistent-root" in body, body[:200])
        status, body = request("GET", "/api/audit?limit=20", headers=auth)
        check("audit", status == 200 and '"kind": "scan"' in body and '"kind": "config"' in body, body[:200])
        # 清空扫描目录后检查 /api/updates（无镜像 → 不发网络请求）
        shutil.rmtree(demo)
        status, body = request("GET", "/api/updates", headers=auth)
        check("updates_empty", status == 200 and '"updates": 0' in body, body[:200])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(DATA, ignore_errors=True)
        shutil.rmtree(SCAN, ignore_errors=True)

    print("failures", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
