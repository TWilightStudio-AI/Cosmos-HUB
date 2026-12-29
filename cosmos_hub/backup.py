"""Vault backup: ZIP with an embedded SHA-256 manifest, verified after writing, with a restore check."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import re
import zipfile

from . import rules
from .indexer import is_link

MANIFEST = "BACKUP-MANIFEST.json"
SUFFIXES = {".md", ".json", ".canvas", ".png", ".jpg", ".jpeg", ".webp", ".pdf"}
MAX_FILE = 5 * 1024 * 1024
_SENSITIVE = re.compile(r"(?i)(secret|password|credential|密碼|憑證|私鑰)")


def _collect(vault):
    for cur, dirs, files in os.walk(vault, followlinks=False):
        # Never back up app state, credentials, hidden folders or linked trees.
        dirs[:] = sorted(
            d for d in dirs if not d.startswith(".") and not _SENSITIVE.search(d) and not is_link(os.path.join(cur, d))
        )
        for name in sorted(files):
            path = pathlib.Path(cur) / name
            if name.startswith(".") or _SENSITIVE.search(name) or rules._CRED_NAME.match(name) or path.suffix.lower() not in SUFFIXES or is_link(path):
                continue
            yield path


def backup(vault_path, out_dir):
    """Write <out_dir>/vault-<timestamp>.zip and verify it. An existing archive is never overwritten."""
    vault = pathlib.Path(vault_path).resolve()
    if not vault_path or not vault.is_dir():
        raise ValueError("vault_path is not a directory")
    out = pathlib.Path(out_dir).resolve()
    if out == vault or out.is_relative_to(vault):
        raise ValueError("Backup folder must be outside the vault")
    out.mkdir(parents=True, exist_ok=True)
    archive = out / ("vault-%s.zip" % datetime.datetime.now().strftime("%Y%m%dT%H%M%S_%f"))
    hashes = {}
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for path in _collect(vault):
            rel = path.relative_to(vault).as_posix()
            before = path.stat()
            if before.st_size > MAX_FILE:
                raise RuntimeError("Oversize vault file: " + rel)
            raw = path.read_bytes()
            after = path.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise RuntimeError("File changed during snapshot: " + rel)
            hashes[rel] = hashlib.sha256(raw).hexdigest()
            z.writestr(rel, raw)
        if not hashes:
            raise RuntimeError("Nothing to back up")
        z.writestr(MANIFEST, json.dumps(
            {"created": datetime.datetime.now().isoformat(timespec="seconds"), "hashes": hashes}, ensure_ascii=False, indent=2))
    report = verify(archive)
    report["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    return report


def verify(archive):
    """Check the CRCs, that members and manifest match exactly, and every SHA-256."""
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None:
            raise RuntimeError("Corrupted archive")
        hashes = json.loads(z.read(MANIFEST))["hashes"]
        if sorted(z.namelist()) != sorted([*hashes, MANIFEST]):
            raise RuntimeError("Archive members do not match the manifest")
        for name, digest in hashes.items():
            pure = pathlib.PurePosixPath(name)
            if pure.is_absolute() or ".." in pure.parts or ":" in name or "\\" in name:
                raise RuntimeError("Unsafe member name: " + name)
            if hashlib.sha256(z.read(name)).hexdigest() != digest:
                raise RuntimeError("SHA-256 mismatch: " + name)
    return {"status": "verified", "archive": str(archive), "files": len(hashes)}


def restore(archive, dest):
    """Restore into a new or empty folder after verifying; never writes over existing files."""
    report = verify(archive)
    target = pathlib.Path(dest)
    if target.exists() and any(target.iterdir()):
        raise ValueError("Restore destination must be empty")
    with zipfile.ZipFile(archive) as z:
        for name in json.loads(z.read(MANIFEST))["hashes"]:
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "xb") as fh:
                fh.write(z.read(name))
    report["restored_to"] = str(target)
    return report
