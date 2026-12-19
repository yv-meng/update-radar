#!/usr/bin/env python3
"""TOS Update Radar：扫描已装应用的镜像版本并与 registry 对比发现可用更新；.sock 认证 + 审计 + 可转发 Notify Hub。"""

import json
import os
import re
import socketserver
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path

APP_ID = "update-radar"
DATA_DIR = Path(os.environ.get("DATA_DIR") or f"/usr/local/{APP_ID}/data")
SOCKET_PATH = os.environ.get("SOCKET_PATH") or f"/var/api/{APP_ID}.sock"
AUTH_DISABLED = os.environ.get("AUTH_DISABLED") == "1"
DEFAULT_ROOTS = [p.strip() for p in (os.environ.get("UPDATE_RADAR_ROOTS") or "/usr/local,/Volume1/@apps/DockerEngine/application,/Volume2/@apps/DockerEngine/application").split(",") if p.strip()]
CONFIG_PATH = DATA_DIR / "config.json"
CACHE_PATH = DATA_DIR / "registry_cache.json"
AUDIT_PATH = DATA_DIR / "audit.log"
CACHE_TTL = 6 * 3600

DATA_DIR.mkdir(parents=True, exist_ok=True)


def audit(entry: dict) -> None:
    try:
        if AUDIT_PATH.is_file() and AUDIT_PATH.stat().st_size > 2 * 1024 * 1024:
            AUDIT_PATH.replace(AUDIT_PATH.with_suffix(".log.1"))
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def load_config() -> dict:
    cfg = {"roots": [], "notify_url": "", "webhook_token": ""}
    stored = read_json(CONFIG_PATH)
    if isinstance(stored, dict):
        cfg.update({k: stored.get(k) for k in cfg if k in stored})
    if not isinstance(cfg.get("roots"), list):
        cfg["roots"] = []
    return cfg


def save_config(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_cache() -> dict:
    cache = read_json(CACHE_PATH)
    return cache if isinstance(cache, dict) else {}


def save_cache(cache: dict) -> None:
    try:
        CACHE_PATH.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def parse_image(image: str):
    text = str(image or "").strip().strip("\"'")
    if not text or "$" in text:
        return None
    digest = ""
    if "@sha256:" in text:
        text, digest = text.split("@", 1)
    host = "docker.io"
    first, sep, rest = text.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        host = first
        path = rest
    else:
        path = text
    tag = ""
    last = path.rsplit("/", 1)[-1]
    if ":" in last:
        path, tag = path.rsplit(":", 1)
    repo = path
    if host == "docker.io" and "/" not in repo:
        repo = "library/" + repo
    return {"raw": text + ("@" + digest if digest else ""), "registry": host, "repo": repo, "tag": tag, "digest": digest}


def scan_root(root: Path) -> list:
    apps = []
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return apps
    for app_dir in entries:
        if not app_dir.is_dir() or app_dir.name.startswith("."):
            continue
        config = read_json(app_dir / "config.ini") or {}
        compose = None
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            candidate = app_dir / name
            if candidate.is_file():
                compose = candidate
                break
        if not config and compose is None:
            continue
        images = {}
        if compose is not None:
            try:
                text = compose.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            for match in re.finditer(r"(?m)^\s*image:\s*[\"']?([^\s\"'#]+)", text):
                parsed = parse_image(match.group(1))
                if parsed:
                    images.setdefault(parsed["raw"], parsed)
        apps.append({
            "app_id": str(config.get("id") or app_dir.name),
            "version": str(config.get("version") or ""),
            "type": str(config.get("application_type") or ("docker" if compose is not None else "unknown")),
            "root": str(root),
            "images": list(images.values()),
            "compose_readable": compose is not None,
        })
    return apps


def scan_all() -> dict:
    cfg = load_config()
    roots = []
    for r in DEFAULT_ROOTS + [str(x) for x in cfg.get("roots") or [] if str(x).strip()]:
        if r and r not in roots:
            roots.append(r)
    apps, skipped, seen = [], [], set()
    for r in roots:
        root = Path(r)
        if not root.is_dir():
            skipped.append({"root": r, "reason": "not_found"})
            continue
        if not os.access(str(root), os.R_OK):
            skipped.append({"root": r, "reason": "permission_denied"})
            continue
        try:
            for app in scan_root(root):
                key = (app["app_id"], app["root"])
                if key in seen:
                    continue
                seen.add(key)
                apps.append(app)
        except PermissionError:
            skipped.append({"root": r, "reason": "permission_denied"})
    all_images = [img for app in apps for img in app["images"]]
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "roots": roots,
        "skipped_roots": skipped,
        "summary": {
            "apps": len(apps),
            "images": len(all_images),
            "pinned": sum(1 for i in all_images if i.get("digest")),
            "unpinned_or_latest": sum(1 for i in all_images if not i.get("digest") and i.get("tag") in ("", "latest")),
        },
        "apps": apps,
    }


def _proxy_opener():
    proxy = os.environ.get("TOS_HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener()


OPENER = _proxy_opener()


def http_json(url: str, timeout: int = 8, headers: dict | None = None):
    req = urllib.request.Request(url, headers={"User-Agent": "tos-update-radar/1.0", "Accept": "application/json", **(headers or {})})
    with OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def fetch_tags(registry: str, repo: str) -> list:
    if registry == "docker.io":
        data = http_json(f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=50&ordering=last_updated")
        return [str(t.get("name")) for t in data.get("results") or [] if t.get("name")]
    if registry == "ghcr.io":
        token_data = http_json(f"https://ghcr.io/token?scope=repository:{repo}:pull&service=ghcr.io")
        token = token_data.get("token") or token_data.get("access_token")
        if not token:
            return []
        data = http_json(f"https://ghcr.io/v2/{repo}/tags/list?n=50", headers={"Authorization": f"Bearer {token}"})
        return [str(t) for t in data.get("tags") or []]
    if registry == "quay.io":
        data = http_json(f"https://quay.io/api/v1/repository/{repo}/tag/?limit=50&onlyActiveTags=true")
        return [str(t.get("name")) for t in data.get("tags") or [] if t.get("name")]
    return []


def version_tuple(tag: str):
    nums = re.findall(r"\d+", tag or "")
    if not nums:
        return None
    return tuple(int(n) for n in nums[:6])


def is_prerelease(tag: str) -> bool:
    return bool(re.search(r"(?i)(alpha|beta|rc\d|dev|nightly|snapshot|unstable|test)", tag or ""))


def check_image(img: dict, cache: dict) -> dict:
    registry, repo, tag, digest = img["registry"], img["repo"], img.get("tag") or "", img.get("digest") or ""
    key = f"{registry}/{repo}"
    now = time.time()
    entry = cache.get(key) if isinstance(cache.get(key), dict) else None
    if not entry or now - float(entry.get("ts") or 0) > CACHE_TTL:
        try:
            tags = fetch_tags(registry, repo)
            entry = {"ts": now, "tags": tags, "error": ""}
        except Exception as exc:  # noqa: BLE001
            entry = {"ts": now, "tags": (entry or {}).get("tags") or [], "error": f"{type(exc).__name__}: {str(exc)[:120]}"}
        cache[key] = entry
    tags = entry.get("tags") or []
    result = {
        "registry": registry, "repo": repo, "current_tag": tag, "pinned_digest": bool(digest),
        "latest_tags": tags[:8], "error": entry.get("error") or "", "update_available": False, "suggested_tag": "",
    }
    if digest or registry not in ("docker.io", "ghcr.io", "quay.io"):
        return result
    current = version_tuple(tag) if tag and tag != "latest" else None
    if current is None:
        return result
    candidates = []
    for t in tags:
        if t == "latest" or is_prerelease(t):
            continue
        if tag.startswith("v") != t.startswith("v"):
            continue
        vt = version_tuple(t)
        if vt is not None:
            candidates.append((vt, t))
    if candidates:
        best_v, best_t = max(candidates, key=lambda x: x[0])
        if best_v > current:
            result["update_available"] = True
            result["suggested_tag"] = best_t
    return result


def check_updates() -> dict:
    report = scan_all()
    cache = load_cache()
    updates = []
    checked = 0
    for app in report["apps"]:
        for img in app["images"]:
            if not isinstance(img, dict):
                continue
            checked += 1
            res = check_image(img, cache)
            if res["update_available"]:
                updates.append({
                    "app_id": app["app_id"], "repo": res["repo"], "registry": res["registry"],
                    "current_tag": res["current_tag"], "suggested_tag": res["suggested_tag"],
                    "pinned_digest": res["pinned_digest"], "error": res["error"],
                })
    save_cache(cache)
    cfg = load_config()
    notify_sent = 0
    if cfg.get("notify_url") and updates:
        headers = {"Content-Type": "application/json"}
        if cfg.get("webhook_token"):
            headers["X-Webhook-Token"] = str(cfg["webhook_token"])
        for item in updates[:20]:
            payload = {
                "source": "update-radar", "event": "update-available", "severity": "medium",
                "title": f"Update available: {item['repo']} {item['suggested_tag']}",
                "body": f"{item['app_id']}: {item['current_tag'] or 'latest'} -> {item['suggested_tag']}",
                "project": item["app_id"],
            }
            try:
                req = urllib.request.Request(str(cfg["notify_url"]), data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
                OPENER.open(req, timeout=4).read()
                notify_sent += 1
            except Exception:  # noqa: BLE001
                pass
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "summary": {"apps": report["summary"]["apps"], "images": report["summary"]["images"], "checked": checked,
                    "updates": len(updates), "skipped_roots": len(report["skipped_roots"]), "notified": notify_sent},
        "updates": updates,
    }


def to_markdown(updates_report: dict) -> str:
    lines = ["# TOS Update Radar Report", "", f"- Generated: {updates_report['generated_at']}",
             f"- Apps: {updates_report['summary']['apps']}, images: {updates_report['summary']['checked']}, updates: {updates_report['summary']['updates']}", "",
             "| App | Registry | Repo | Current | Suggested |", "|---|---|---|---|---|"]
    for item in updates_report.get("updates") or []:
        lines.append(f"| {item['app_id']} | {item['registry']} | {item['repo']} | {item['current_tag'] or '-'} | {item['suggested_tag']} |")
    return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "UpdateRadar/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, status: int, payload, content_type: str = "application/json") -> None:
        if isinstance(payload, bytes):
            body = payload
        elif content_type.startswith("text/"):
            body = str(payload).encode("utf-8")
        else:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Csrf-Token, Cookie")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if AUTH_DISABLED:
            return True
        return bool((self.headers.get("X-Csrf-Token") or "").strip()) and bool((self.headers.get("Cookie") or "").strip())

    def do_OPTIONS(self):  # noqa: N802
        self._send(204, b"")

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path in ("/", f"/{APP_ID}", f"/{APP_ID}/"):
            self._send(200, {"app": APP_ID, "status": "running"})
            return
        if not self._authorized():
            self._send(401, {"error": "unauthorized", "reason": "missing Cookie/X-Csrf-Token"})
            return
        if path.endswith("/api/health"):
            self._send(200, {"ok": True, "app": APP_ID, "roots": DEFAULT_ROOTS + list(load_config().get("roots") or [])})
        elif path.endswith("/api/scan"):
            report = scan_all()
            audit({"ts": report["generated_at"], "kind": "scan", "apps": report["summary"]["apps"], "images": report["summary"]["images"]})
            self._send(200, report)
        elif path.endswith("/api/updates"):
            report = check_updates()
            audit({"ts": report["generated_at"], "kind": "updates", "updates": report["summary"]["updates"]})
            self._send(200, report)
        elif path.endswith("/api/report"):
            report = check_updates()
            audit({"ts": report["generated_at"], "kind": "report", "updates": report["summary"]["updates"]})
            self._send(200, to_markdown(report), "text/markdown; charset=utf-8")
        elif path.endswith("/api/config"):
            self._send(200, load_config())
        elif path.endswith("/api/audit"):
            query = urllib.parse.parse_qs(parsed.query)
            try:
                limit = min(500, max(1, int((query.get("limit") or ["50"])[0])))
            except ValueError:
                limit = 50
            records = []
            try:
                lines = AUDIT_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
                for line in lines:
                    try:
                        records.append(json.loads(line))
                    except ValueError:
                        continue
            except OSError:
                pass
            self._send(200, records)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        if path.endswith("/api/config"):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._send(400, {"error": "invalid json"})
                return
            cfg = load_config()
            if isinstance(payload.get("roots"), list):
                cfg["roots"] = [str(x) for x in payload["roots"] if str(x).strip()][:20]
            if "notify_url" in payload:
                cfg["notify_url"] = str(payload.get("notify_url") or "")[:300]
            if "webhook_token" in payload:
                cfg["webhook_token"] = str(payload.get("webhook_token") or "")[:120]
            save_config(cfg)
            audit({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "kind": "config"})
            self._send(200, {"ok": True, "config": cfg})
        else:
            self._send(404, {"error": "not found"})


class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    if os.path.exists(SOCKET_PATH):
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    server = ThreadingUnixServer(SOCKET_PATH, Handler)
    try:
        os.chmod(SOCKET_PATH, 0o660)
    except OSError:
        pass
    print(f"{APP_ID} listening on {SOCKET_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
