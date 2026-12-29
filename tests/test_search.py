import pytest

from cosmos_hub import indexer
from cosmos_hub.engine import Engine
from cosmos_hub.query import normalize_year_override, parse_query


@pytest.mark.parametrize("text,year,month", [
    ("2022年12月 空拍", 2022, 12),
    ("民國111年12月", 2022, 12),
    ("2018.12 wedding", 2018, 12),
    ("98年", 2009, None),
])
def test_year_and_month(text, year, month):
    parsed = parse_query(text)
    assert year in parsed["years"] and parsed["month"] == month


def test_two_digit_year_is_ambiguous_between_calendars():
    parsed = parse_query("11年的照片")
    assert parsed["years"] == [2011, 2022] and parsed["year_ambiguous"]
    assert parsed["category_hint"] == "image"


def test_year_override():
    assert normalize_year_override("111") == 2022
    with pytest.raises(ValueError):
        normalize_year_override("abc")


@pytest.mark.parametrize("query", ["2022 aerial", "111年12月 空拍影片", "drone footage"])
def test_fts_finds_aerial_material(cfg, query):
    with Engine(cfg.db_path) as eng:
        names = [r["name"] for r in eng.search_files(query)["results"]]
    assert any(n.startswith("aerial_coast") for n in names)


def test_chinese_substring_and_offline_disk(cfg):
    with Engine(cfg.db_path) as eng:
        assert eng.search_files("報價單")["results"]
        hit = eng.search_files("廟會")["results"][0]
    assert hit["disk_id"] == "cold-a" and hit["online"] is False


def test_folder_search(cfg):
    with Engine(cfg.db_path) as eng:
        folders = eng.search_folders("wedding")["results"]
    assert {f["disk_id"] for f in folders} == {"alpha-media", "cold-a"}


def test_empty_and_punctuation_queries(cfg):
    with Engine(cfg.db_path) as eng:
        assert eng.search_files("")["results"] == []
        assert eng.search_files("?!...")["results"] == []


def test_duplicates_collapse_across_disks_with_online_primary(cfg):
    with Engine(cfg.db_path) as eng:
        hits = [r for r in eng.search_files("aerial_coast_001")["results"] if r["name"] == "aerial_coast_001.mp4"]
        everything = eng.search_files("aerial_coast_001", collapse=False)["results"]
    assert len(hits) == 1 and hits[0]["online"]
    assert [c["disk_id"] for c in hits[0]["copies"]] == ["cold-a"]
    assert len([r for r in everything if r["name"] == "aerial_coast_001.mp4"]) == 2


def test_union_find_is_transitive():
    uf = indexer.UnionFind()
    uf.union(1, 2)
    uf.union(3, 4)
    uf.union(2, 3)
    assert len({uf.find(i) for i in (1, 2, 3, 4)}) == 1


def test_same_name_different_content_is_not_a_duplicate(tmp_path):
    conn = indexer.connect(tmp_path / "x.db")
    for disk, digest in (("a", "full:1"), ("b", "full:2")):
        indexer.replace_disk(conn, disk, disk, "m", True, [{"rel_path": "n.txt", "size": 3, "mtime": 1, "digest": digest}])
    assert indexer.group_duplicates(conn) == 0
    conn.close()


def test_export_import_from_another_machine(tmp_path):
    source = tmp_path / "remote"
    source.mkdir()
    (source / "lighthouse.txt").write_text("night shoot", encoding="utf-8")
    listing = tmp_path / "remote.jsonl"
    assert indexer.export_jsonl(source, listing, "r1", "Remote one", "render-node-01") == 1
    conn = indexer.connect(tmp_path / "hub.db")
    assert indexer.import_jsonl(conn, listing) == 1
    conn.close()
    with Engine(tmp_path / "hub.db") as eng:
        hit = eng.search_files("lighthouse")["results"][0]
    assert hit["machine"] == "render-node-01" and not hit["online"]


@pytest.mark.parametrize("query", ["12月", "影片", "照片", "2022", "demo.env", "secrets", "?!", ""])
def test_folder_search_never_lists_sensitive_folders_or_everything(cfg, query):
    with Engine(cfg.db_path) as eng:
        total = eng.conn.execute("SELECT COUNT(*) FROM folders").fetchone()[0]
        found = eng.search_folders(query, limit=100)["results"]
    assert not any("secrets" in f["path"] for f in found)
    assert len(found) < total


def test_folder_search_applies_month_and_disk_alone_lists_nothing(cfg):
    with Engine(cfg.db_path) as eng:
        paths = [f["path"] for f in eng.search_folders("12月")["results"]]
        assert paths and all("-12 " in p for p in paths)
        assert eng.search_folders("", disk="cold-a")["results"] == []
