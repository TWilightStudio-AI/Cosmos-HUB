"""Build a throwaway demo: fake machines, a cold disk, duplicates, a sample vault and a ready index."""
from __future__ import annotations

import json
import os
import pathlib
import shutil

from . import config, indexer

EXAMPLE_VAULT = pathlib.Path(__file__).resolve().parent.parent / "examples" / "demo_vault"

# disk id, label, machine, online
DISKS = [
    ("alpha-work", "Workstation Alpha / projects", "workstation-alpha", True),
    ("alpha-media", "Workstation Alpha / media", "workstation-alpha", True),
    ("render-01", "Render Node 01 / output", "render-node-01", True),
    ("cold-a", "Cold Archive Bay A (shelved)", "cold-archive-bay-A", False),
]

FILES = {
    "alpha-work": {
        "2024/2024-05 harbor festival/報價單_空拍拍攝.txt": "Fictional quotation 報價單 for a harbor drone shoot.\n",
        "2024/2024-05 harbor festival/script_draft.md": "# Script\nOpening on the harbor at dawn.\n",
        "2025/2025-03 product launch/proposal.md": "# Proposal\n企劃書 for the Lantern product launch.\n",
    },
    "alpha-media": {
        "2022/2022-12 aerial coast/aerial_coast_001.mp4": "FAKE-VIDEO-BYTES " * 4096,
        "2022/2022-12 aerial coast/aerial_coast_notes.txt": "Drone footage log: beach, lighthouse.\n",
        "2018/2018-12 wedding/wedding_list.csv": "shot,description\n1,rings\n",
    },
    "render-01": {
        "renders/2025-03 product launch/launch_teaser_v3.mp4": "FAKE-RENDER " * 2048,
        "renders/2025-03 product launch/render_log.txt": "render finished, 0 errors\n",
    },
    "cold-a": {
        "archive/2022-12 aerial coast/aerial_coast_001.mp4": "FAKE-VIDEO-BYTES " * 4096,
        "archive/2018-12 wedding/wedding_list.csv": "shot,description\n1,rings\n",
        "archive/2012 temple parade/temple_parade_notes.txt": "廟會 遶境 field notes (fictional).\n",
    },
}


def fake_token():
    """Looks like an API key to the scanner; assembled at run time so no key-shaped text sits in the repo."""
    return "sk-" + "DEMOONLY" * 4


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)


def build(out_dir):
    """Create the demo inside out_dir (new or empty). Returns the path of the generated config."""
    out = pathlib.Path(out_dir).resolve()
    if out.exists() and any(out.iterdir()):
        raise ValueError("Demo folder must be new or empty: %s" % out)
    out.mkdir(parents=True, exist_ok=True)
    for disk_id, files in FILES.items():
        for rel, body in files.items():
            path = out / "disks" / disk_id / rel
            _write(path, body)
            stamp = 1700000000
            os.utime(path, (stamp, stamp))
    try:
        from PIL import Image

        photo = out / "disks" / "alpha-media" / "2022" / "2022-12 aerial coast" / "aerial_coast_still.jpg"
        Image.new("RGB", (1200, 800), (40, 110, 170)).save(photo, "JPEG")
    except ImportError:
        pass
    # Two traps that must answer HTTP 403: a credential-named file and an innocent name with a key inside.
    _write(out / "disks" / "alpha-work" / "secrets" / "demo.env", "DEMO_ONLY=1\n")
    _write(out / "disks" / "alpha-work" / "2025" / "deploy_notes.txt", "temporary key " + fake_token() + "\n")
    if EXAMPLE_VAULT.is_dir():
        shutil.copytree(EXAMPLE_VAULT, out / "vault")
    else:
        _write(out / "vault" / "00_home" / "Home.md", "# Home\n")
    conf = out / "config.json"
    _write(conf, json.dumps({
        "machine": "workstation-alpha",
        "db_path": "cosmoshub.db",
        "host": "127.0.0.1",
        "port": 8765,
        "vault_path": "vault",
        "backup_dir": "backups",
        # The demo pretends render-node-01 is mounted here so that it can be scanned and streamed.
        "disks": [
            {"id": i, "label": label, "machine": "workstation-alpha" if online else machine,
             "root": "disks/" + i, "online": online}
            for i, label, machine, online in DISKS
        ],
    }, indent=2))
    cfg = config.load(conf, env={})
    conn = indexer.connect(cfg.db_path)
    try:
        for disk_id, label, machine, online in DISKS:
            records = indexer.scan_records(out / "disks" / disk_id)
            indexer.replace_disk(conn, disk_id, label, machine, online, records)
        # Simulate a stale index that still lists a credential file, to show that serving refuses it anyway.
        with conn:
            indexer.insert_file(conn, "alpha-work", {"rel_path": "secrets/demo.env", "size": 12, "mtime": 1700000000},
                                "secrets/demo.env")
        indexer.finalize(conn)
    finally:
        conn.close()
    return conf
