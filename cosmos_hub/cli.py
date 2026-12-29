"""cosmos-hub command line."""
from __future__ import annotations

import argparse
import json
import sys

from . import backup, config, demo, indexer
from .engine import Engine


def parser():
    ap = argparse.ArgumentParser(prog="cosmos-hub", description="Search every disk you own, online or on the shelf.")
    ap.add_argument("--config", help="JSON config file (or set COSMOSHUB_CONFIG)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("demo", help="build a fake multi-machine demo")
    p.add_argument("out")
    p = sub.add_parser("scan", help="index this machine's online disks")
    p.add_argument("disk", nargs="*")
    p = sub.add_parser("export", help="on another machine: write a portable listing")
    p.add_argument("root")
    p.add_argument("out")
    p.add_argument("--disk-id", required=True)
    p.add_argument("--label")
    p.add_argument("--machine", required=True)
    p = sub.add_parser("import", help="on the hub: load a listing from another machine or a cold disk")
    p.add_argument("file")
    p.add_argument("--online", action="store_true")
    for name in ("search", "folders"):
        p = sub.add_parser(name)
        p.add_argument("query")
        p.add_argument("--year")
        p.add_argument("--disk")
        p.add_argument("--limit", type=int, default=20)
    sub.add_parser("status")
    sub.add_parser("serve", help="start the web UI and API")
    sub.add_parser("mcp", help="disk search MCP server (stdio)")
    sub.add_parser("notes-mcp", help="read-only vault MCP server (stdio)")
    sub.add_parser("backup", help="back up the vault with a SHA-256 manifest")
    p = sub.add_parser("verify-backup")
    p.add_argument("archive")
    p.add_argument("--restore-to")
    return ap


def show(payload):
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = parser().parse_args(argv)
    try:
        if args.cmd == "demo":
            conf = demo.build(args.out)
            print("Demo ready. Next:\n  cosmos-hub --config \"%s\" search \"2022 aerial\"\n  cosmos-hub --config \"%s\" serve" % (conf, conf))
            return 0
        if args.cmd == "export":
            count = indexer.export_jsonl(args.root, args.out, args.disk_id, args.label or args.disk_id, args.machine)
            show({"exported": count, "file": args.out})
            return 0
        if args.cmd == "verify-backup":
            show(backup.restore(args.archive, args.restore_to) if args.restore_to else backup.verify(args.archive))
            return 0
        cfg = config.load(args.config)
        if args.cmd == "scan":
            show({"indexed": indexer.index_config(cfg, set(args.disk) or None)})
        elif args.cmd == "import":
            conn = indexer.connect(cfg.db_path)
            try:
                show({"imported": indexer.import_jsonl(conn, args.file, args.online)})
            finally:
                conn.close()
        elif args.cmd in ("search", "folders", "status"):
            with Engine(cfg.db_path) as eng:
                if args.cmd == "status":
                    show(eng.status())
                elif args.cmd == "search":
                    show(eng.search_files(args.query, args.limit, args.year, args.disk))
                else:
                    show(eng.search_folders(args.query, args.limit, args.year, args.disk))
        elif args.cmd == "serve":
            from .server import serve

            serve(cfg)
        elif args.cmd == "mcp":
            from .search_mcp import build

            build(cfg).run()
        elif args.cmd == "notes-mcp":
            from .notes_mcp import build

            build(cfg).run()
        elif args.cmd == "backup":
            if not cfg.backup_dir:
                raise ValueError("Set backup_dir in the config or COSMOSHUB_BACKUP_DIR")
            show(backup.backup(cfg.vault_path, cfg.backup_dir))
    except (ValueError, OSError, RuntimeError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    return 0
