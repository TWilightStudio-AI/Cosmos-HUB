import io
import json
import pathlib
import subprocess
import sys
import zipfile

import pytest

from cosmos_hub import backup, demo, notes_mcp, search_mcp

ROOT = pathlib.Path(__file__).resolve().parents[1]


def rpc(server, *calls):
    lines = [json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}) for i, (m, p) in enumerate(calls)]
    out = io.BytesIO()
    server.run(io.BytesIO(("\n".join(lines) + "\n").encode()), out)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def call(server, name, **args):
    result = rpc(server, ("tools/call", {"name": name, "arguments": args}))[0]["result"]
    text = result["content"][0]["text"]
    return result["isError"], text if result["isError"] else json.loads(text)


def test_search_mcp(cfg):
    server = search_mcp.build(cfg)
    tools = rpc(server, ("tools/list", {}))[0]["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "cosmoshub_status", "cosmoshub_list_disks", "cosmoshub_search_files", "cosmoshub_search_folders"]
    assert call(server, "cosmoshub_status")[1]["duplicate_groups"] >= 1
    assert len(call(server, "cosmoshub_list_disks")[1]["disks"]) == 4
    assert call(server, "cosmoshub_search_files", query="proposal")[1]["results"]
    assert call(server, "cosmoshub_search_folders", query="wedding")[1]["results"]
    assert call(server, "cosmoshub_search_files", query="")[0]


def test_vault_mcp(cfg):
    server = notes_mcp.build(cfg)
    assert call(server, "vault_list")[1]["total"] >= 10
    found = call(server, "vault_search", query="cold-archive")[1]["matches"]
    assert found
    read = call(server, "vault_read", path="00_home/Home.md")[1]
    assert read["text"].startswith("# Home") and len(read["sha256"]) == 64
    for bad in ("../config.json", "/etc/passwd", ".obsidian/x.md", "a\\b.md", "secrets/a.md"):
        assert call(server, "vault_read", path=bad)[0]


def test_vault_mcp_withholds_notes_with_keys(tmp_path):
    (tmp_path / "leak.md").write_text("key " + demo.fake_token(), encoding="utf-8")
    server = notes_mcp.build(type("C", (), {"vault_path": str(tmp_path)}))
    assert call(server, "vault_read", path="leak.md")[0]
    assert call(server, "vault_search", query="key")[1]["matches"] == []


def test_demo_vault_links_resolve():
    vault = ROOT / "examples" / "demo_vault"
    import re
    for note in vault.rglob("*.md"):
        for target in re.findall(r"\[\[([^\]|#]+)", note.read_text(encoding="utf-8")):
            assert (vault / (target + ".md")).is_file(), (note.name, target)


def test_backup_manifest_and_restore(cfg, tmp_path):
    vault = tmp_path / "vault"
    (vault / ".obsidian").mkdir(parents=True)
    (vault / ".obsidian" / "app.json").write_text("{}", encoding="utf-8")
    (vault / "note.md").write_text("hello", encoding="utf-8")
    report = backup.backup(vault, tmp_path / "out")
    assert report["status"] == "verified" and report["files"] == 1
    assert backup.restore(report["archive"], tmp_path / "restored")["files"] == 1
    assert (tmp_path / "restored" / "note.md").read_text(encoding="utf-8") == "hello"
    with pytest.raises(ValueError):
        backup.backup(vault, vault / "inside")


def test_backup_detects_tampering(tmp_path):
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("note.md", "changed")
        z.writestr(backup.MANIFEST, json.dumps({"hashes": {"note.md": "0" * 64}}))
    with pytest.raises(RuntimeError):
        backup.verify(bad)


def test_seed_demo_end_to_end(tmp_path):
    env_args = [sys.executable, "-X", "utf8", "-B"]
    out = tmp_path / "fresh"
    subprocess.run(env_args + [str(ROOT / "scripts" / "seed_demo.py"), str(out)], check=True, capture_output=True)
    found = subprocess.run(
        env_args + ["-m", "cosmos_hub", "--config", str(out / "config.json"), "search", "2022 aerial"],
        cwd=ROOT, check=True, capture_output=True, encoding="utf-8",
    )
    assert "aerial_coast_001.mp4" in found.stdout
    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
    for command in ("mcp", "notes-mcp"):
        reply = subprocess.run(
            env_args + ["-m", "cosmos_hub", "--config", str(out / "config.json"), command],
            cwd=ROOT, input=init, check=True, capture_output=True, encoding="utf-8",
        )
        assert json.loads(reply.stdout)["result"]["serverInfo"]["name"].startswith("cosmoshub")
