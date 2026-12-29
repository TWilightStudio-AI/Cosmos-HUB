"""One command demo: python scripts/seed_demo.py <new-empty-folder>"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from cosmos_hub.cli import main  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python scripts/seed_demo.py <new-empty-folder>")
    raise SystemExit(main(["demo", sys.argv[1]]))
