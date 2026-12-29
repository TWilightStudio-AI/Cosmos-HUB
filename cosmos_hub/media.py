"""The only door to real file bytes: strict path resolution, 403 shield, byte ranges, WebP thumbnails."""
from __future__ import annotations

import io
import os
import re
import threading
from collections import OrderedDict

from . import rules
from .indexer import check_root, is_link

RESERVED = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}
THUMB_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff"}
THUMB_DIM = 360
_thumbs = OrderedDict()
_thumb_lock = threading.Lock()


def resolve(root, rel_path):
    """Map (configured root, indexed relative path) to a real file, or raise PermissionError / FileNotFoundError.

    The shield is evaluated on the path relative to the configured root, so a root you chose deliberately
    (for example inside your home folder) works while anything sensitive underneath stays blocked.
    """
    if not rel_path or "\x00" in rel_path or ":" in rel_path or rel_path.startswith(("/", "\\")):
        raise PermissionError("Invalid path")
    parts = re.split(r"[\\/]+", rel_path)
    if any(p in ("", ".", "..") for p in parts):
        raise PermissionError("Path traversal blocked")
    if rules.is_sensitive_path("/media/" + "/".join(parts)):
        raise PermissionError("Blocked by credential security policy")
    if os.path.splitext(parts[-1])[0].upper() in RESERVED:
        raise PermissionError("Reserved device name blocked")
    base = check_root(root)
    cur = base
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.lexists(cur) and is_link(cur):
            raise PermissionError("Link or reparse point blocked")
    real = os.path.realpath(cur, strict=True)
    if os.path.normcase(os.path.commonpath([base, real])) != os.path.normcase(base):
        raise PermissionError("Path escapes the disk root")
    # Again on the canonical name: defeats 8.3 short names such as SECRET~1.
    if rules.is_sensitive_path("/media/" + os.path.relpath(real, base).replace("\\", "/")):
        raise PermissionError("Blocked by credential security policy")
    if not os.path.isfile(real):
        raise FileNotFoundError("Not a regular file")
    if rules.file_contains_hard_credential(real):
        raise PermissionError("Blocked: file content looks like a credential")
    return real


def parse_byte_range(header, size):
    """(start, end) inclusive, None without a Range header, ValueError for 416."""
    if not header:
        return None
    m = re.fullmatch(r"\s*bytes=\s*(\d*)\s*-\s*(\d*)\s*(?:,.*)?", header, re.I)
    if not m or size <= 0:
        raise ValueError("Unsatisfiable range")
    s, e = m.group(1), m.group(2)
    if not s:
        if not e or int(e) == 0:
            raise ValueError("Invalid suffix range")
        return max(0, size - int(e)), size - 1
    start = int(s)
    end = min(int(e), size - 1) if e else size - 1
    if start >= size or end < start:
        raise ValueError("Unsatisfiable range")
    return start, end


def webp_thumbnail(real_path):
    """EXIF-rotated WebP thumbnail (needs Pillow); cached in memory."""
    from PIL import Image, ImageOps

    st = os.stat(real_path)
    key = (os.path.normcase(real_path), st.st_mtime_ns, st.st_size)
    with _thumb_lock:
        if key in _thumbs:
            _thumbs.move_to_end(key)
            return _thumbs[key]
    with Image.open(real_path) as im:
        im = ImageOps.exif_transpose(im)
        if im.mode not in ("RGB", "RGBA"):
            im = im.convert("RGBA" if "A" in im.getbands() else "RGB")
        im.thumbnail((THUMB_DIM, THUMB_DIM))
        buf = io.BytesIO()
        im.save(buf, format="WEBP", quality=76)
    data = buf.getvalue()
    with _thumb_lock:
        _thumbs[key] = data
        while len(_thumbs) > 256:
            _thumbs.popitem(last=False)
    return data
