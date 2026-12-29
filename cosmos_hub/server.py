"""Small read-only HTTP server: search API, PWA, thumbnails and Range streaming. GET and HEAD only."""
from __future__ import annotations

import http.server
import ipaddress
import json
import os
import pathlib
import urllib.parse

from . import media
from .engine import Engine

UI_DIR = pathlib.Path(__file__).resolve().parent / "ui"
UI_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".json": "application/manifest+json; charset=utf-8", ".svg": "image/svg+xml",
}
# Only passive media types are served inline; anything that could run script downloads instead.
MEDIA_TYPES = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp",
    ".mp4": "video/mp4", ".m4v": "video/mp4", ".mov": "video/quicktime", ".webm": "video/webm",
    ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".wav": "audio/wav", ".flac": "audio/flac", ".ogg": "audio/ogg",
    ".pdf": "application/pdf", ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8",
}
CSP = "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
CHUNK = 64 * 1024


def make_handler(cfg):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "cosmoshub"
        sys_version = ""
        timeout = 30

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype, extra=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code, payload, extra=()):
            self._send(code, json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8", extra)

        def _allowed(self):
            """Client address ACL plus Host header allow-list (blocks DNS rebinding)."""
            ip = ipaddress.ip_address(self.client_address[0].split("%")[0])
            if not ip.is_loopback and not any(ip in ipaddress.ip_network(n, strict=False) for n in cfg.allowed_nets):
                return False
            host = (self.headers.get("Host") or "").strip().lower()
            if host.startswith("["):
                host = host[1:].split("]")[0]
            else:
                host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            return host in {"127.0.0.1", "localhost", "::1", cfg.host.lower(), *cfg.allowed_hosts} - {"0.0.0.0", "::"}

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            try:
                if not self._allowed():
                    return self._json(403, {"ok": False, "error": "Forbidden client or host"})
                url = urllib.parse.urlsplit(self.path)
                decoded = urllib.parse.unquote(url.path)
                if ".." in decoded or "\\" in decoded or "\x00" in decoded:
                    return self._json(403, {"ok": False, "error": "Forbidden path"})
                qs = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
                parts = [p for p in decoded.split("/") if p]
                if parts and parts[0] == "api":
                    return self._api(parts[1:], qs)
                if parts and parts[0] in ("media", "thumb"):
                    return self._media(parts[0], parts[1:], qs)
                return self._ui(parts)
            except (ConnectionError, TimeoutError):
                self.close_connection = True
            except FileNotFoundError as exc:
                self._json(404, {"ok": False, "error": str(exc) if not exc.filename else "Not found"})
            except ValueError as exc:
                self._json(400, {"ok": False, "error": str(exc)})

        def _api(self, parts, qs):
            limit = max(1, min(100, int(qs.get("limit", 30))))
            with Engine(cfg.db_path) as eng:
                if parts == ["status"]:
                    return self._json(200, {"ok": True, **eng.status()})
                if parts == ["disks"]:
                    return self._json(200, {"ok": True, "disks": eng.disks()})
                if parts == ["search"]:
                    res = eng.search_files(qs.get("q", "")[:200], limit, qs.get("year"), qs.get("disk"), qs.get("category"))
                    return self._json(200, {"ok": True, **res})
                if parts == ["folders"]:
                    res = eng.search_folders(qs.get("q", "")[:200], limit, qs.get("year"), qs.get("disk"))
                    return self._json(200, {"ok": True, **res})
                if len(parts) == 2 and parts[0] == "file" and parts[1].isdigit():
                    item = eng.file(int(parts[1]))
                    return self._json(200 if item else 404, {"ok": bool(item), "file": item})
            return self._json(404, {"ok": False, "error": "Unknown endpoint"})

        def _media(self, kind, parts, qs):
            if not parts or not parts[0].isdigit():
                return self._json(400, {"ok": False, "error": "Expected /%s/<file_id>" % kind})
            with Engine(cfg.db_path) as eng:
                item = eng.file(int(parts[0]))
            if item is None:
                return self._json(404, {"ok": False, "error": "Unknown file"})
            try:
                if item["blocked"]:
                    raise PermissionError("Blocked by credential security policy")
                # Roots come from the config only, never from the database.
                disk = cfg.disk(item["disk_id"])
                if disk is None or disk.machine != cfg.machine or not (disk.online and item["online"]):
                    return self._json(404, {"ok": False, "error": "File is on an offline or remote disk"})
                real = media.resolve(disk.root, item["path"])
            except PermissionError as exc:
                return self._json(403, {"ok": False, "error": "Forbidden: %s" % exc})
            ext = os.path.splitext(real)[1].lower()
            if kind == "thumb":
                if ext not in media.THUMB_EXT:
                    return self._json(415, {"ok": False, "error": "No thumbnail for this type"})
                try:
                    data = media.webp_thumbnail(real)
                except ImportError:
                    return self._json(501, {"ok": False, "error": "Install Pillow for thumbnails"})
                except (OSError, SyntaxError, ValueError):
                    return self._json(415, {"ok": False, "error": "Unreadable image"})
                return self._send(200, data, "image/webp", [("Cache-Control", "private, max-age=3600")])
            return self._stream(real, ext, qs.get("download") == "1")

        def _stream(self, real, ext, download):
            size = os.path.getsize(real)
            try:
                rng = media.parse_byte_range(self.headers.get("Range"), size)
            except ValueError:
                return self._json(416, {"ok": False, "error": "Range Not Satisfiable"}, [("Content-Range", "bytes */%d" % size)])
            start, end = rng if rng else (0, size - 1)
            length = max(0, end - start + 1)
            inline = not download and ext in MEDIA_TYPES
            self.send_response(206 if rng else 200)
            self.send_header("Content-Type", MEDIA_TYPES[ext] if inline else "application/octet-stream")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("X-Content-Type-Options", "nosniff")
            name = urllib.parse.quote(os.path.basename(real))
            self.send_header("Content-Disposition", "%s; filename*=UTF-8''%s" % ("inline" if inline else "attachment", name))
            if rng:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
            self.end_headers()
            if self.command == "HEAD":
                return
            with open(real, "rb") as fh:
                fh.seek(start)
                while length > 0:
                    chunk = fh.read(min(CHUNK, length))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    length -= len(chunk)

        def _ui(self, parts):
            name = parts[0] if parts else "index.html"
            path = UI_DIR / name
            if len(parts) > 1 or path.suffix not in UI_TYPES or not path.is_file():
                return self._json(404, {"ok": False, "error": "Not found"})
            return self._send(200, path.read_bytes(), UI_TYPES[path.suffix])

    return Handler


def make_server(cfg):
    cfg.check_bind()
    server = http.server.ThreadingHTTPServer((cfg.host, cfg.port), make_handler(cfg))
    server.daemon_threads = True
    return server


def serve(cfg):
    server = make_server(cfg)
    print("cosmoshub listening on http://%s:%d/" % (cfg.host, server.server_address[1]))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
