"""Build the SQLite FTS5 index: local scans, portable JSONL exports from other machines, duplicate grouping."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import sqlite3
import stat
import zipfile

from . import rules

MAX_TEXT_CHARS = 60000
MAX_READ_BYTES = 2 * 1024 * 1024
HASH_CHUNK = 1024 * 1024
FULL_HASH_LIMIT = 64 * 1024 * 1024
PLAIN_TEXT_EXT = {".txt", ".md", ".srt", ".vtt", ".ass", ".csv", ".html", ".htm", ".json", ".xml"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS disks(
  disk_id TEXT PRIMARY KEY, label TEXT, machine TEXT, online INTEGER, scanned_at TEXT);
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, disk_id TEXT, rel_path TEXT, folder TEXT, name TEXT, ext TEXT, category TEXT,
  size INTEGER, mtime REAL, year INTEGER, month INTEGER, digest TEXT, content_text TEXT, dup_group TEXT DEFAULT '',
  UNIQUE(disk_id, rel_path));
CREATE INDEX IF NOT EXISTS idx_files_year ON files(year, month);
CREATE INDEX IF NOT EXISTS idx_files_dup ON files(dup_group);
CREATE INDEX IF NOT EXISTS idx_files_folder ON files(disk_id, folder);
CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(name, path, body, facets, tokenize='unicode61');
CREATE TABLE IF NOT EXISTS folders(
  id INTEGER PRIMARY KEY, disk_id TEXT, rel_path TEXT, file_count INTEGER, year INTEGER, UNIQUE(disk_id, rel_path));
CREATE VIRTUAL TABLE IF NOT EXISTS folders_fts USING fts5(path, names, tokenize='unicode61');
"""


def connect(db_path):
    pathlib.Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def is_link(path):
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


_NEVER_IN_ROOT = {".ssh", ".aws", ".gnupg", ".azure", "secrets", ".private"}


def check_root(root):
    """A disk root may live inside a home folder, but may not be a drive, a home folder or a key store.

    Used both when scanning and when streaming.
    """
    real = pathlib.Path(os.path.realpath(root))
    home = pathlib.Path(os.path.realpath(os.path.expanduser("~")))
    if real == pathlib.Path(real.anchor) or real == home or real in home.parents:
        raise PermissionError("Disk root is too broad: %s" % real)
    if any(part.lower() in _NEVER_IN_ROOT for part in real.parts):
        raise PermissionError("Disk root is a credential location")
    return str(real)


def is_blocked_rel(rel_path):
    """True when a path below a disk root must never be listed: same rules as the 403 gate."""
    return rules.is_excluded_path(rel_path) or rules.is_sensitive_path("/media/" + rel_path)


def fingerprint(path, size):
    """SHA-256 of the whole file; very large files hash size + head + middle + tail."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        if size <= FULL_HASH_LIMIT:
            for chunk in iter(lambda: fh.read(HASH_CHUNK), b""):
                h.update(chunk)
            return "full:" + h.hexdigest()
        h.update(str(size).encode())
        for offset in (0, size // 2, size - HASH_CHUNK):
            fh.seek(offset)
            h.update(fh.read(HASH_CHUNK))
    return "sample:" + h.hexdigest()


def _office_text(path):
    out, total = [], 0
    with zipfile.ZipFile(path) as z:
        for info in z.infolist()[:512]:
            n = info.filename
            if not (n.startswith(("word/document", "xl/sharedStrings", "ppt/slides/slide")) and n.endswith(".xml")):
                continue
            total += info.file_size
            if total > 8 * MAX_READ_BYTES:
                break
            xml = z.read(info).decode("utf-8", "replace")
            out.append(rules._OOXML_TAG_RE.sub("", rules._OOXML_PARA_BREAK_RE.sub("\n", xml)))
    return "\n".join(out)


def extract_text(path, ext, size):
    """Searchable text of a file, or '' when unsupported or when it looks like it holds a credential."""
    try:
        if ext in PLAIN_TEXT_EXT:
            with open(path, "rb") as fh:
                text = fh.read(MAX_READ_BYTES).decode("utf-8", "replace")
        elif ext in OFFICE_EXT and size <= 32 * MAX_READ_BYTES:
            text = _office_text(path)
        else:
            return ""
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return ""
    if rules.contains_hard_credential(text) or rules.has_secret_text(text):
        return ""
    return text[:MAX_TEXT_CHARS]


def scan_records(root, with_text=True, with_digest=True):
    """Walk one disk root and yield portable records. Links and credential-named paths are never followed."""
    root = os.path.abspath(root)
    check_root(root)
    if not os.path.isdir(root):
        raise FileNotFoundError("Disk root is not a directory: %s" % root)
    for cur, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if not rules.is_credential_segment(d) and d.lower() not in rules.JUNK_DIRS and not is_link(os.path.join(cur, d))
        )
        for name in sorted(files):
            full = os.path.join(cur, name)
            if is_blocked_rel(os.path.relpath(full, root).replace("\\", "/")) or is_link(full):
                continue
            try:
                st = os.stat(full)
                ext = os.path.splitext(name)[1].lower()
                if rules.is_junk_record(ext, full):
                    continue
                rec = {
                    "rel_path": os.path.relpath(full, root).replace("\\", "/"),
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                    "digest": fingerprint(full, st.st_size) if with_digest and st.st_size else "",
                    "content_text": extract_text(full, ext, st.st_size) if with_text else "",
                }
            except OSError:
                continue
            yield rec


def _year_month(rel_path, mtime):
    segs = rel_path.split("/")
    name = segs[-1]
    stamp = datetime.datetime.fromtimestamp(mtime) if mtime and mtime > 0 else None
    m = rules._NAME_DATE.search(name)
    if m and rules.valid_year(int(m.group(1))):
        return int(m.group(1)), int(m.group(2))
    for seg in reversed(segs):
        hit = rules.year_month_from_segment(seg)
        if hit:
            return hit
    if stamp:
        return stamp.year, stamp.month
    return None, None


def _facet_text(rel_path):
    return " ".join(
        " ".join(spec["zh"] + spec["labels"]) for key, spec in rules.FACETS.items() if rules.FACET_PATH_RE[key].search(rel_path)
    )


def replace_disk(conn, disk_id, label, machine, online, records):
    """Atomically replace everything known about one disk. Returns the number of files indexed."""
    count = 0
    with conn:
        conn.execute("DELETE FROM files_fts WHERE rowid IN (SELECT id FROM files WHERE disk_id=?)", (disk_id,))
        conn.execute("DELETE FROM files WHERE disk_id=?", (disk_id,))
        for rec in records:
            rel = str(rec["rel_path"]).replace("\\", "/").strip("/")
            if not rel or any(s in (".", "..") for s in rel.split("/")) or is_blocked_rel(rel):
                continue
            count += insert_file(conn, disk_id, rec, rel)
        conn.execute(
            "INSERT OR REPLACE INTO disks VALUES(?,?,?,?,?)",
            (disk_id, label, machine, int(online), datetime.datetime.now().isoformat(timespec="seconds")),
        )
    return count


def insert_file(conn, disk_id, rec, rel):
    name = rel.rsplit("/", 1)[-1]
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    ext = os.path.splitext(name)[1].lower()
    year, month = _year_month(rel, rec.get("mtime") or 0)
    text = rec.get("content_text") or ""
    if text and (rules.contains_hard_credential(text) or rules.has_secret_text(text)):
        text = ""
    cur = conn.execute(
        "INSERT OR IGNORE INTO files(disk_id,rel_path,folder,name,ext,category,size,mtime,year,month,digest,content_text)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (disk_id, rel, folder, name, ext, rules.category_of(ext), int(rec.get("size") or 0),
         float(rec.get("mtime") or 0), year, month, rec.get("digest") or "", text),
    )
    if not cur.rowcount:
        return 0
    conn.execute(
        "INSERT INTO files_fts(rowid,name,path,body,facets) VALUES(?,?,?,?,?)",
        (cur.lastrowid, rules.tokenize(name), rules.tokenize(rel), rules.tokenize(text), rules.tokenize(_facet_text(rel))),
    )
    return 1


class UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def group_duplicates(conn):
    """Union files that share content digest, or (name, size, mtime second) when one side has no digest."""
    uf, by_digest, by_meta = UnionFind(), {}, {}
    for row in conn.execute("SELECT id,name,size,mtime,digest FROM files WHERE size>0 ORDER BY id"):
        if row["digest"]:
            uf.union(row["id"], by_digest.setdefault(row["digest"], row["id"]))
        by_meta.setdefault((row["name"].lower(), row["size"], int(row["mtime"])), []).append((row["id"], row["digest"]))
    for members in by_meta.values():
        digests = {d for _, d in members if d}
        if len(digests) <= 1:
            for fid, _ in members[1:]:
                uf.union(members[0][0], fid)
    groups = {}
    for fid in list(uf.parent):
        groups.setdefault(uf.find(fid), []).append(fid)
    dup = {root: ids for root, ids in groups.items() if len(ids) > 1}
    with conn:
        conn.execute("UPDATE files SET dup_group=''")
        conn.executemany("UPDATE files SET dup_group=? WHERE id=?", [("dup-%d" % r, i) for r, ids in dup.items() for i in ids])
    return len(dup)


def rebuild_folders(conn):
    folders = {}
    for row in conn.execute("SELECT disk_id,folder,name,year FROM files"):
        if not row["folder"] or is_blocked_rel(row["folder"] + "/" + row["name"]):
            continue
        item = folders.setdefault((row["disk_id"], row["folder"]), {"n": 0, "names": [], "years": {}})
        item["n"] += 1
        if len(item["names"]) < 200:
            item["names"].append(row["name"])
        if row["year"]:
            item["years"][row["year"]] = item["years"].get(row["year"], 0) + 1
    with conn:
        conn.execute("DELETE FROM folders")
        conn.execute("DELETE FROM folders_fts")
        for (disk_id, rel), item in sorted(folders.items()):
            year = max(item["years"], key=item["years"].get) if item["years"] else None
            cur = conn.execute("INSERT INTO folders(disk_id,rel_path,file_count,year) VALUES(?,?,?,?)", (disk_id, rel, item["n"], year))
            conn.execute(
                "INSERT INTO folders_fts(rowid,path,names) VALUES(?,?,?)",
                (cur.lastrowid, rules.tokenize(rel), rules.tokenize(" ".join(item["names"]))),
            )


def finalize(conn):
    groups = group_duplicates(conn)
    rebuild_folders(conn)
    return groups


def index_config(cfg, only=None):
    """Scan every online disk that lives on this machine."""
    conn = connect(cfg.db_path)
    result = {}
    try:
        for disk in cfg.disks:
            if disk.machine != cfg.machine or not disk.online or (only and disk.id not in only):
                continue
            result[disk.id] = replace_disk(conn, disk.id, disk.label, disk.machine, True, scan_records(disk.root))
        finalize(conn)
    finally:
        conn.close()
    return result


def export_jsonl(root, out_path, disk_id, label, machine):
    """Run on any machine (stdlib only): write a portable listing to carry to the hub."""
    count = 0
    with open(out_path, "x", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"cosmoshub_export": 1, "disk_id": disk_id, "label": label, "machine": machine}) + "\n")
        for rec in scan_records(root):
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            count += 1
    return count


def import_jsonl(conn, path, online=False):
    with open(path, encoding="utf-8") as fh:
        head = json.loads(fh.readline())
        if head.get("cosmoshub_export") != 1:
            raise ValueError("Not a cosmos-hub export file")
        count = replace_disk(
            conn, head["disk_id"], head.get("label") or head["disk_id"], head.get("machine") or "unknown", online,
            (json.loads(line) for line in fh if line.strip()),
        )
    finalize(conn)
    return count
