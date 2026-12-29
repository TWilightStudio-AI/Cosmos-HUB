import dataclasses
import http.client
import json
import threading
import urllib.parse

import pytest

from cosmos_hub import config, indexer
from cosmos_hub.engine import Engine
from cosmos_hub.media import parse_byte_range
from cosmos_hub.server import make_server


@pytest.mark.parametrize("header,expected", [
    (None, None), ("bytes=0-9", (0, 9)), ("bytes=90-", (90, 99)), ("bytes=-10", (90, 99)), ("bytes=50-500", (50, 99)),
])
def test_byte_ranges(header, expected):
    assert parse_byte_range(header, 100) == expected


@pytest.mark.parametrize("header", ["bytes=100-", "bytes=5-1", "items=0-1", "bytes=-0", "bytes=a-b"])
def test_bad_ranges(header):
    with pytest.raises(ValueError):
        parse_byte_range(header, 100)


@pytest.fixture(scope="module")
def server(cfg):
    srv = make_server(dataclasses.replace(cfg, port=0))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def get(server, path, headers=None, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    conn.request(method, path, headers=headers or {})
    res = conn.getresponse()
    body = res.read()
    conn.close()
    return res.status, dict(res.getheaders()), body


def file_id(cfg, disk, suffix):
    with Engine(cfg.db_path) as eng:
        rows = eng.conn.execute("SELECT id, rel_path FROM files WHERE disk_id=?", (disk,)).fetchall()
    return next(r["id"] for r in rows if r["rel_path"].endswith(suffix))


def test_search_api_and_ui(server):
    status, _, body = get(server, "/api/search?q=" + urllib.parse.quote("2022 空拍"))
    assert status == 200 and json.loads(body)["results"]
    assert get(server, "/api/status")[0] == 200
    assert get(server, "/")[0] == 200
    assert get(server, "/app.js")[0] == 200


def test_range_streaming(server, cfg):
    url = "/media/%d" % file_id(cfg, "alpha-media", "aerial_coast_001.mp4")
    status, headers, body = get(server, url, {"Range": "bytes=5-14"})
    assert status == 206 and body == ("FAKE-VIDEO-BYTES " * 2).encode()[5:15]
    assert headers["Content-Range"].startswith("bytes 5-14/")
    assert get(server, url, {"Range": "bytes=999999999-"})[0] == 416
    status, headers, body = get(server, url, method="HEAD")
    assert status == 200 and body == b"" and int(headers["Content-Length"]) == 17 * 4096


@pytest.mark.parametrize("suffix", ["secrets/demo.env", "deploy_notes.txt"])
def test_403_for_credentials(server, cfg, suffix):
    assert get(server, "/media/%d" % file_id(cfg, "alpha-work", suffix))[0] == 403


def test_offline_disk_is_searchable_but_not_streamable(server, cfg):
    assert get(server, "/media/%d" % file_id(cfg, "cold-a", "temple_parade_notes.txt"))[0] == 404


def test_traversal_and_foreign_host(server):
    assert get(server, "/media/%2e%2e/x")[0] == 403
    assert get(server, "/api/status", {"Host": "attacker.invalid"})[0] == 403


def test_thumbnail(server, cfg):
    pytest.importorskip("PIL")
    status, headers, body = get(server, "/thumb/%d" % file_id(cfg, "alpha-media", "aerial_coast_still.jpg"))
    assert status == 200 and headers["Content-Type"] == "image/webp" and body[8:12] == b"WEBP"


def test_stale_index_row_for_a_credential_store_is_blocked(tmp_path):
    """import --online, then a row left by an older index: search marks it and the media gate answers 403."""
    disk = tmp_path / "disk"
    disk.mkdir()
    (disk / "vault.dat").write_bytes(b"\x01\x00blob")
    (disk / "ok.txt").write_text("hello", encoding="utf-8")
    listing = tmp_path / "d.jsonl"
    indexer.export_jsonl(disk, listing, "d1", "d1", "here")
    conn = indexer.connect(tmp_path / "hub.db")
    indexer.import_jsonl(conn, listing, online=True)
    with conn:
        indexer.insert_file(conn, "d1", {"rel_path": "vault.dat", "size": 6, "mtime": 1}, "vault.dat")
    conn.close()
    cfg = config.Config(db_path=str(tmp_path / "hub.db"), machine="here", port=0,
                        disks=[config.Disk("d1", "d1", "here", str(disk))])
    srv = make_server(cfg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, _, body = get(srv, "/api/search?q=vault.dat")
        hit = json.loads(body)["results"][0]
        assert status == 200 and hit["blocked"] is True
        assert get(srv, "/media/%d" % hit["id"])[0] == 403
        assert get(srv, "/thumb/%d" % hit["id"])[0] == 403
    finally:
        srv.shutdown()
        srv.server_close()
