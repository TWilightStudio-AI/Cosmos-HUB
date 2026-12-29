"""Read-only search over the index: files and folders, offline disks included, duplicates collapsed."""
from __future__ import annotations

import pathlib
import sqlite3

from . import rules
from .query import normalize_year_override, parse_query

CANDIDATE_POOL = 2000


def connect_ro(db_path):
    p = pathlib.Path(db_path).resolve()
    if not p.is_file():
        raise FileNotFoundError("Index not found; run 'cosmos-hub scan' or 'cosmos-hub demo' first")
    conn = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def snippet(text, terms, width=160):
    if not text:
        return ""
    low = rules.norm(text)
    hits = [low.find(rules.norm(t)) for t in terms]
    hits = [h for h in hits if h >= 0]
    start = max(0, (min(hits) if hits else 0) - width // 4)
    return " ".join(text[start:start + width].split())


class Engine:
    def __init__(self, db_path):
        self.conn = connect_ro(db_path)

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def disks(self):
        rows = self.conn.execute(
            "SELECT d.*, COUNT(f.id) AS files, COALESCE(SUM(f.size),0) AS bytes FROM disks d "
            "LEFT JOIN files f ON f.disk_id=d.disk_id GROUP BY d.disk_id ORDER BY d.disk_id"
        )
        return [dict(r, online=bool(r["online"])) for r in rows]

    def _disk_map(self):
        """Disk metadata without the per-disk file counts, which would scan the whole table on every search."""
        return {r["disk_id"]: dict(r, online=bool(r["online"])) for r in self.conn.execute("SELECT * FROM disks")}

    def status(self):
        total, = self.conn.execute("SELECT COUNT(*) FROM files").fetchone()
        dup, = self.conn.execute("SELECT COUNT(DISTINCT dup_group) FROM files WHERE dup_group!=''").fetchone()
        return {"files": total, "duplicate_groups": dup, "disks": self.disks()}

    def _plan(self, query, year):
        parsed = parse_query(query)
        forced = normalize_year_override(year)
        if forced:
            parsed.update(years=[forced], year_ambiguous=False, rejected_reason=None)
        return parsed

    @staticmethod
    def _match(parsed):
        parts = ["(%s)" % rules.fts_phrase(k) for k in parsed["keywords"] if rules.fts_phrase(k)]
        for key in parsed["facets"]:
            spec = rules.FACETS[key]
            alts = ["(%s)" % rules.fts_phrase(t) for t in spec["zh"] + spec["labels"] if rules.fts_phrase(t)]
            parts.append("(%s)" % " OR ".join(alts))
        return " AND ".join(parts)

    def search_files(self, query, limit=20, year=None, disk=None, category=None, collapse=True):
        parsed = self._plan(query, year)
        out = {"query": parsed, "results": []}
        match = self._match(parsed)
        if parsed["rejected_reason"] and not (year or disk or category):
            return out
        if parsed["keywords"] and not any(rules.fts_phrase(k) for k in parsed["keywords"]):
            return out
        where, args = [], []
        if match:
            sql = "SELECT f.*, bm25(files_fts,10.0,4.0,1.0,2.0) AS score FROM files_fts JOIN files f ON f.id=files_fts.rowid"
            where.append("files_fts MATCH ?")
            args.append(match)
        else:
            sql = "SELECT f.*, 0.0 AS score FROM files f"
        if parsed["years"]:
            where.append("f.year IN (%s)" % ",".join("?" * len(parsed["years"])))
            args += parsed["years"]
        if parsed["month"]:
            where.append("f.month=?")
            args.append(parsed["month"])
        cat = category or parsed["category_hint"]
        if cat:
            where.append("f.category=?")
            args.append(cat)
        if disk:
            where.append("(f.disk_id=? OR f.disk_id IN (SELECT disk_id FROM disks WHERE label=?))")
            args += [disk, disk]
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY score, f.mtime DESC, f.id LIMIT %d" % CANDIDATE_POOL
        disks = self._disk_map()
        seen = set()
        for row in self.conn.execute(sql, args):
            group = row["dup_group"]
            if collapse and group:
                if group in seen:
                    continue
                seen.add(group)
            item = self._item(row, disks, parsed["keywords"])
            if group:
                item["copies"] = [
                    self._location(c, disks)
                    for c in self.conn.execute("SELECT * FROM files WHERE dup_group=? AND id!=? ORDER BY id", (group, row["id"]))
                ]
                # Prefer to show an online copy as the primary location.
                if collapse and not item["online"]:
                    better = next((c for c in item["copies"] if c["online"]), None)
                    if better:
                        primary = self.conn.execute("SELECT * FROM files WHERE id=?", (better["id"],)).fetchone()
                        copies = [self._location(row, disks)] + [c for c in item["copies"] if c["id"] != better["id"]]
                        item = dict(self._item(primary, disks, parsed["keywords"]), copies=copies)
            out["results"].append(item)
            if len(out["results"]) >= limit:
                break
        return out

    def _location(self, row, disks):
        d = disks.get(row["disk_id"], {})
        return {
            "id": row["id"], "disk_id": row["disk_id"], "disk": d.get("label", row["disk_id"]),
            "machine": d.get("machine", ""), "online": bool(d.get("online")), "path": row["rel_path"],
        }

    def _item(self, row, disks, terms):
        item = self._location(row, disks)
        text = row["content_text"] or ""
        if text and rules.contains_hard_credential(text):
            text = ""
        item.update(
            name=row["name"], size=row["size"], year=row["year"], month=row["month"], category=row["category"],
            snippet=snippet(text, terms), blocked=rules.is_sensitive_path("/media/" + row["rel_path"]), copies=[],
        )
        if item["blocked"]:
            item["snippet"] = ""
        return item

    def file(self, file_id):
        row = self.conn.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if row is None:
            return None
        return self._item(row, self._disk_map(), [])

    def search_folders(self, query, limit=20, year=None, disk=None):
        parsed = self._plan(query, year)
        out = {"query": parsed, "results": []}
        match = self._match(parsed)
        if parsed["keywords"] and not any(rules.fts_phrase(k) for k in parsed["keywords"]):
            return out
        # Year, month and category are conditions on the files inside a folder.
        cond, cond_args = [], []
        if parsed["years"]:
            cond.append("f.year IN (%s)" % ",".join("?" * len(parsed["years"])))
            cond_args += parsed["years"]
        if parsed["month"]:
            cond.append("f.month=?")
            cond_args.append(parsed["month"])
        if parsed["category_hint"]:
            cond.append("f.category=?")
            cond_args.append(parsed["category_hint"])
        # A disk filter alone, or a query with nothing usable in it, must not list every folder.
        if not match and not cond:
            return out
        where, args = [], []
        sql = "SELECT d.* FROM folders d"
        if match:
            sql = "SELECT d.* FROM folders_fts JOIN folders d ON d.id=folders_fts.rowid"
            where.append("folders_fts MATCH ?")
            args.append(match)
        if cond:
            where.append("EXISTS(SELECT 1 FROM files f WHERE f.disk_id=d.disk_id AND f.folder=d.rel_path AND %s)"
                         % " AND ".join(cond))
            args += cond_args
        if disk:
            where.append("d.disk_id=?")
            args.append(disk)
        sql += " WHERE " + " AND ".join(where) + " ORDER BY d.file_count DESC, d.id"
        disks = self._disk_map()
        for r in self.conn.execute(sql, args):
            # Second line of defence for indexes built by someone else or by an older version.
            if rules.is_sensitive_path("/media/" + r["rel_path"] + "/"):
                continue
            d = disks.get(r["disk_id"], {})
            out["results"].append({
                "disk_id": r["disk_id"], "disk": d.get("label", r["disk_id"]), "machine": d.get("machine", ""),
                "online": bool(d.get("online")), "path": r["rel_path"], "file_count": r["file_count"], "year": r["year"],
            })
            if len(out["results"]) >= limit:
                break
        return out
