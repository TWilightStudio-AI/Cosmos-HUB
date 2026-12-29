import json
import os
import pathlib

import pytest

from cosmos_hub import backup, config, demo, indexer, media, rules
from cosmos_hub.engine import Engine


@pytest.mark.parametrize("path", [
    "/media/secrets/demo.env", "/media/x/.ssh/id_ed25519", "/media/a/.env.local", "/media/k/server.pem",
    "/media/app/oauth_token.txt", "/media/%2e%73sh/key", "/media/SECRETS./file", "C:/Users/someone/file.txt",
])
def test_sensitive_paths(path):
    assert rules.is_sensitive_path(path)


@pytest.mark.parametrize("path", ["/media/2022/aerial.mp4", "/media/docs/proposal.md"])
def test_ordinary_paths(path):
    assert not rules.is_sensitive_path(path)


def test_content_scanner():
    assert rules.contains_hard_credential("key " + demo.fake_token())
    assert not rules.contains_hard_credential("the password field is documented below")


def test_text_with_a_key_is_never_indexed(tmp_path):
    f = tmp_path / "n.txt"
    f.write_text("token " + demo.fake_token(), encoding="utf-8")
    assert indexer.extract_text(str(f), ".txt", f.stat().st_size) == ""


def test_scan_skips_credential_names(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "notes.txt").write_text("x", encoding="utf-8")
    (tmp_path / "ok.txt").write_text("y", encoding="utf-8")
    assert [r["rel_path"] for r in indexer.scan_records(tmp_path)] == ["ok.txt"]


@pytest.mark.parametrize("rel", ["../x", "a/../../x", "/abs", "a\\..\\x", "f.txt:stream", "CON", ""])
def test_resolve_rejects_bad_paths(tmp_path, rel):
    with pytest.raises(PermissionError):
        media.resolve(str(tmp_path), rel)


def test_resolve_blocks_content_with_a_key(tmp_path):
    (tmp_path / "plain.txt").write_text("key " + demo.fake_token(), encoding="utf-8")
    with pytest.raises(PermissionError):
        media.resolve(str(tmp_path), "plain.txt")


def test_home_directory_cannot_be_a_media_root():
    with pytest.raises(PermissionError):
        media.check_root(os.path.expanduser("~"))


def test_symlink_is_blocked(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    try:
        os.symlink(outside, root / "link.txt")
    except OSError:
        pytest.skip("symlinks need extra privileges on this system")
    with pytest.raises(PermissionError):
        media.resolve(str(root), "link.txt")


def test_public_bind_needs_an_allow_list():
    with pytest.raises(ValueError):
        config.Config(host="0.0.0.0").check_bind()
    config.Config(host="0.0.0.0", allowed_nets=["203.0.113.0/24"]).check_bind()


def test_environment_overrides_file(tmp_path):
    cfg = config.load(None, env={"COSMOSHUB_PORT": "9001", "COSMOSHUB_DB": str(tmp_path / "e.db")})
    assert cfg.port == 9001 and cfg.host == "127.0.0.1" and cfg.db_path.endswith("e.db")


STORES = ["vault.dat", "vault.db", "vault.sqlite", "vault.json", "my_vault.dat", "keys.kdbx", "login.keychain-db",
          "cookies.sqlite", "cookies.sqlite-wal", "Login Data", "Web Data", "logins.json", "key4.db"]


@pytest.mark.parametrize("name", STORES)
def test_credential_stores_are_blocked_everywhere(tmp_path, name):
    assert rules.is_sensitive_path("/media/x/" + name) and rules.is_excluded_path("x/" + name)
    (tmp_path / name).write_bytes(b"blob")
    assert list(indexer.scan_records(tmp_path)) == []
    with pytest.raises(PermissionError):
        media.resolve(str(tmp_path), name)


def test_ordinary_names_are_not_credential_stores():
    for name in ("vaulted ceiling.jpg", "vault tour.mp4", "cookbook.json", "keychain.py"):
        assert not rules.is_excluded_path(name), name


@pytest.mark.parametrize("online", [True, False])
def test_import_never_lists_credential_stores(tmp_path, online):
    listing = tmp_path / "x.jsonl"
    rows = [{"cosmoshub_export": 1, "disk_id": "r", "machine": "m"}]
    rows += [{"rel_path": p, "size": 4, "mtime": 1} for p in ("vault.dat", "vault.json.", "secrets/a.txt", "ok.txt")]
    listing.write_text("".join(json.dumps(x) + "\n" for x in rows), encoding="utf-8")
    conn = indexer.connect(tmp_path / "hub.db")
    assert indexer.import_jsonl(conn, listing, online) == 1
    conn.close()
    with Engine(tmp_path / "hub.db") as eng:
        assert eng.search_files("vault")["results"] == []


@pytest.mark.parametrize("root", ["~", os.path.abspath(os.sep), os.path.dirname(os.path.expanduser("~"))])
def test_scan_refuses_broad_roots(root):
    with pytest.raises(PermissionError):
        next(indexer.scan_records(os.path.expanduser(root)))


def test_scan_refuses_key_store_root(tmp_path):
    (tmp_path / ".ssh").mkdir()
    with pytest.raises(PermissionError):
        next(indexer.scan_records(tmp_path / ".ssh"))


def test_backup_leaves_credential_stores_out(tmp_path):
    vault = tmp_path / "v"
    vault.mkdir()
    for name in ("vault.json", "note.md"):
        (vault / name).write_text("{}", encoding="utf-8")
    assert backup.backup(vault, tmp_path / "out")["files"] == 1


def test_no_simplified_chinese_in_the_package():
    root = pathlib.Path(__file__).resolve().parents[1]
    # U+4E0E is the one simplified character in use here that the Traditional code page can also encode.
    extra = {chr(0x4E0E)}
    bad = []
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".md", ".js", ".html", ".css", ".json", ".toml", ".svg"}:
            for ch in set(path.read_text(encoding="utf-8")):
                if "\u3400" <= ch <= "\u9fff" and (ch in extra or not ch.encode("cp950", "ignore")):
                    bad.append((path.name, hex(ord(ch))))
    assert not bad
