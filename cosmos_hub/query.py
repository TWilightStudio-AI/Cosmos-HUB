"""Natural-language query parser: colloquial years (ROC and AD), month, topic facets, category."""
from __future__ import annotations

import re

from .rules import FACETS, NOW_YEAR, norm

def normalize_year_override(year) -> int | None:
    """Validate and normalize an explicit year override (e.g. 2011 or '2011' or ROC 111 -> 2022)."""
    if year is None:
        return None
    if isinstance(year, bool):
        raise ValueError(f"Invalid year parameter: {year!r}")
    s = str(year).strip()
    if not s:
        return None
    if not re.fullmatch(r"\d{2,4}", s):
        raise ValueError(f"Invalid year parameter: {year!r}")
    y = int(s)
    if 85 <= y <= 130:
        y += 1911
    if not (1970 <= y <= 2100):
        raise ValueError(f"Year out of supported range (1970..2100): {year!r}")
    return y


# Generic category words: strip from keywords after setting category_hint
CAT_GENERIC_HINTS = {
    "image": ["照片", "相片", "圖片", "圖檔", "攝影", "photos", "photo", "images", "image", "jpg", "raw"],
    "video": ["影片", "視頻", "錄影", "素材", "videos", "video", "mp4", "mov"],
    "document": ["文章", "文檔", "文件", "pdf", "docx", "pptx", "xlsx", "doc"],
    "audio": ["音訊", "音樂", "配樂", "錄音", "音效", "audio", "mp3", "wav"],
}

# Specific document-type words: set category_hint='document' AND keep in keywords so e.g.
# "空拍 報價單" specifically finds documents containing 報價單 + 空拍!
DOC_SPECIFIC_WORDS = [
    "報價單", "報價", "企劃書", "企畫書", "合約書", "合約", "契約", "簡報", "報告",
    "稿件", "劇本", "訪綱", "表格", "腳本", "大綱", "說明書", "清單", "發票", "提案", "筆記",
]

# Colloquial filler phrases stripped before residual keyword tokenization (longest first!)
COLLOQUIAL_PHRASES = sorted([
    "請問一下", "麻煩幫我找", "幫我找一下", "幫我找找", "幫我查一下", "幫我搜尋",
    "請幫我找", "請幫我查", "可以幫我找", "我想找一下", "幫我找", "幫我查", "請幫我",
    "我想找", "我要找", "請問", "有沒有", "哪裡有", "哪邊有",
    "在哪一個資料夾", "放在哪個資料夾", "在哪個資料夾", "是什麼資料夾",
    "存放在哪裡", "存在哪裡", "放在哪裡", "在什麼地方", "在哪裡", "在哪邊", "放在哪", "存在哪", "在哪",
    "有哪些資料夾", "有哪些檔案", "有哪些",
    "有存過的", "有存過", "存過的", "拍攝過的", "拍過的", "寫過的", "做過的", "剪輯過的", "剪過的", "錄過的",
    "拍攝的", "拍的", "寫的", "做的", "剪輯的", "錄的",
    "裡面的", "裡頭的", "相關的", "有關於", "關於", "有關",
    "的資料夾", "的檔案", "資料夾", "檔案", "所有", "全部",
], key=len, reverse=True)

STOPWORDS = {
    "的", "在", "裡", "裡面", "裡頭", "中", "內", "有關", "關於", "全部", "所有",
    "找", "搜尋", "查", "幫我", "請問", "檔案", "資料夾", "哪個", "哪裡", "有哪些",
}

_HAS_MEANINGFUL_CHAR = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7afA-Za-z0-9]")
_HAS_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]")


def parse_query(raw_query: str):
    """Parse natural-language Chinese/English query into years (with colloquial dual-year expansion),
    month, topic facets (bidirectional EN/ZH synonyms), category hint, and residual keywords."""
    q = norm(raw_query or "").strip()
    years = []
    year_groups = {}
    year_ambiguous = False
    month = None

    # Early guard: empty or pure-punctuation query
    if not q or not _HAS_MEANINGFUL_CHAR.search(q):
        return {
            "raw_query": raw_query,
            "years": [],
            "year_ambiguous": False,
            "year_groups": {},
            "month": None,
            "facets": [],
            "category_hint": None,
            "keywords": [],
            "rejected_reason": "empty_or_punctuation_only",
        }

    work = q

    # 1. Year ranges like 2018-2020 or 2018~2020 (strictly 4-digit to 4-digit so 2018-12 is NOT matched here)
    def _sub_range(m):
        y1, y2 = int(m.group(1)), int(m.group(2))
        if 1998 <= y1 <= y2 <= 2030 and y2 - y1 <= 15:
            for y in range(y1, y2 + 1):
                if y not in years:
                    years.append(y)
                    year_groups[y] = f"西元 {y} 年"
            return " "
        return m.group(0)

    work = re.sub(r"(?<!\d)(199[89]|20[0-2]\d)\s*[-~～至到]\s*(199[89]|20[0-2]\d)(?!\d)", _sub_range, work)

    # 2. Explicit 4-digit year + optional month:
    #    Supports 2018年12月, 2018 年 5 月, 2018.12, 2018/12, 2018-12, 2018.12.25, 2018年, 2018
    def _sub_ad(m):
        nonlocal month
        y = int(m.group(1))
        if y not in years:
            years.append(y)
            year_groups[y] = f"西元 {y} 年"
        mo_s = m.group(2) or m.group(3)
        if mo_s:
            mo = int(mo_s)
            if 1 <= mo <= 12:
                month = mo
        return " "

    work = re.sub(
        r"(?<!\d)(199[89]|20[0-3]\d)(?:\s*年(?:\s*(0?[1-9]|1[0-2])\s*月)?|\s*[./-]\s*(0?[1-9]|1[0-2])(?:[./-](?:0?[1-9]|[12]\d|3[01]))?(?:\s*月)?(?!\d))?(?!\d)",
        _sub_ad,
        work,
    )

    # 3. Explicit 3-digit ROC year: 民國111年5月, 民國111年, 111年5月, 108年
    def _sub_roc3(m):
        nonlocal month
        roc = int(m.group(1))
        y = 1911 + roc
        if 1998 <= y <= 2030:
            if y not in years:
                years.append(y)
                year_groups[y] = f"民國 {roc} 年（西元 {y} 年）"
            if m.group(2):
                mo = int(m.group(2))
                if 1 <= mo <= 12:
                    month = mo
            return " "
        return m.group(0)

    work = re.sub(r"(?:民國\s*)?(10\d|11\d)\s*年\s*(?:(0?[1-9]|1[0-2])\s*月)?", _sub_roc3, work)

    # 4. Colloquial 2-digit year: "11年", "11年5月", "11 年 5 月", "18年", "98年"
    def _sub_short_yr(m):
        nonlocal year_ambiguous, month
        n = int(m.group(1))
        if m.group(2):
            mo = int(m.group(2))
            if 1 <= mo <= 12:
                month = mo
        if 5 <= n <= 15:
            y_ad = 2000 + n
            y_roc = 1911 + 100 + n
            year_ambiguous = True
            if y_ad not in years:
                years.append(y_ad)
                year_groups[y_ad] = f"西元 {y_ad} 年（民國 {y_ad - 1911} 年）"
            if y_roc not in years and y_roc <= NOW_YEAR:
                years.append(y_roc)
                year_groups[y_roc] = f"民國 {100 + n} 年（西元 {y_roc} 年）"
            return " "
        if 16 <= n <= NOW_YEAR - 2000:
            y = 2000 + n
            if y not in years:
                years.append(y)
                year_groups[y] = f"西元 {y} 年（民國 {y - 1911} 年）"
            return " "
        if 90 <= n <= 99:
            y = 1911 + n
            if y not in years:
                years.append(y)
                year_groups[y] = f"民國 {n} 年（西元 {y} 年）"
            return " "
        return m.group(0)

    work = re.sub(r"(?<!\d)(\d{2})\s*年\s*(?:(0?[1-9]|1[0-2])\s*月)?", _sub_short_yr, work)

    # 5. Standalone month like "12月" or "5 月"
    if month is None:
        mm = re.search(r"(?<!\d)(0?[1-9]|1[0-2])\s*月", work)
        if mm:
            month = int(mm.group(1))
            work = work[:mm.start()] + " " + work[mm.end():]

    # 6. Strip colloquial Chinese question/filler phrases
    for phrase in COLLOQUIAL_PHRASES:
        if phrase in work:
            work = work.replace(phrase, " ")

    # 7. Detect visual / topic facets (bidirectional EN/ZH synonyms)
    facets = []
    for fkey, spec in FACETS.items():
        matched = False
        for w in sorted(spec["zh"] + spec["labels"], key=len, reverse=True):
            wn = norm(w)
            if wn and wn in work:
                if re.fullmatch(r"[a-z]+", wn):
                    if re.search(rf"(?<![a-z]){re.escape(wn)}(?![a-z])", work):
                        work = re.sub(rf"(?<![a-z]){re.escape(wn)}(?![a-z])", " ", work)
                        matched = True
                else:
                    work = work.replace(wn, " ")
                    matched = True
        if matched:
            facets.append(fkey)

    # 8. Detect category hints
    # First check specific document-type words (set cat_hint='document' WITHOUT stripping from keywords!)
    cat_hint = None
    for dw in DOC_SPECIFIC_WORDS:
        if dw in work:
            cat_hint = "document"
            break
    # Next check generic category words (strip from keywords)
    for cat, words in CAT_GENERIC_HINTS.items():
        for w in sorted(words, key=len, reverse=True):
            wn = norm(w)
            if re.fullmatch(r"[a-z]+", wn):
                if re.search(rf"(?<![a-z]){re.escape(wn)}(?![a-z])", work):
                    if cat_hint is None:
                        cat_hint = cat
                    work = re.sub(rf"(?<![a-z]){re.escape(wn)}(?![a-z])", " ", work)
                    break
            elif wn in work:
                if cat_hint is None:
                    cat_hint = cat
                work = work.replace(wn, " ")
                break

    # 9. Residual keyword terms
    work = re.sub(r"[，。、！？!?,.;:()（）\[\]【】\"'「」『』/\\+*=~`@#$%^&<>|]+", " ", work)
    raw_terms = [t.strip() for t in work.split() if t.strip()]
    keywords = []
    for t in raw_terms:
        t2 = re.sub(r"^(?:的|在|找|關於|有關|是|有)+|(?:的|裡|裡面|裡頭|中|內|嗎|呢|啊)+$", "", t)
        if not t2 or t2 in STOPWORDS:
            continue
        # Guard against single bare ASCII char left over from symbol queries like "C++"
        if not _HAS_CJK.search(t2) and len(t2) == 1 and re.fullmatch(r"[a-z]", t2):
            continue
        keywords.append(t2)

    years.sort()
    rejected = None
    if not years and month is None and not facets and not cat_hint and not keywords:
        rejected = "no_effective_terms"
    return {
        "raw_query": raw_query,
        "years": years,
        "year_ambiguous": year_ambiguous,
        "year_groups": year_groups,
        "month": month,
        "facets": facets,
        "category_hint": cat_hint,
        "keywords": keywords,
        "rejected_reason": rejected,
    }
