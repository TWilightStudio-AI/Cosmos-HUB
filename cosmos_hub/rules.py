"""Shared rules: credential exclusion, 403 shield, secret scanning, CJK tokenising, years, facets.

Stdlib only. PDF files are scanned for credentials before streaming (PyMuPDF helps when installed);
PDF text is not indexed.
"""
import collections
import datetime
import functools
import html
import os
import re
import threading
import unicodedata
import urllib.parse
import zipfile
import zlib

NOW_YEAR = datetime.date.today().year

# ---------------------------------------------------------------------------
# Tier-1 credential exclusion. Applied to EVERY path segment.
# ---------------------------------------------------------------------------
EXCLUDED_DIRS = {
    "secrets", "vault", ".ssh", "loginbackup", "homes", "node_modules", ".git",
    "__pycache__", "_trashstaging", "#recycle", ".gnupg", ".aws", ".azure",
}
# junk that is not a secret but never worth indexing
JUNK_DIRS = {
    "venv", ".venv", "site-packages", "dist-packages", "$recycle.bin", "system volume information",
    ".cache", ".npm", "appdata", "@eadir", ".trashes", ".spotlight-v100", ".fseventsd",
    ".pytest_cache",
}
_CRED_SUBSTR = re.compile(
    r"cookie|token|secret|password|passwd|credential|api[_\-]?key|apikey|login[_\s\-]?data"
    r"|密碼|帳密|帳號密碼|金鑰|密鑰|私鑰|助記詞|recovery[_\- ]?code|backup[_\- ]?code",
    re.I)
_CRED_NAME = re.compile(
    r"^(\.env(\..*)?|.*\.env|auth\.json|\.netrc|\.npmrc|\.pypirc|\.git-credentials|id_(rsa|dsa|ecdsa|ed25519)(\..*)?"
    r"|login data.*|web data.*|local state|wallet\.dat|logins\.json|key[34]\.db"
    r"|(.*[_.\- ])?(vault|cookies)\.(dat|db|sqlite3?|json|enc|bin|bak|key)([._\-].*)?"
    r"|.*\.(kdb|vault|opvault)|.*\.(agile)?keychain.*"
    r"|.*\.(pem|key|p12|pfx|ppk|kdbx|keystore|jks|ovpn|rdp)|.*\.lrprev|.*密碼.*)$",
    re.I)


def is_credential_segment(seg):
    s = seg.strip().lower()
    if not s:
        return False
    if s in EXCLUDED_DIRS or s.endswith(".lrdata"):
        return True
    return bool(_CRED_NAME.match(s) or _CRED_SUBSTR.search(s))


def split_path(p):
    return [x for x in re.split(r"[\\/]+", p or "") if x]


def is_excluded_path(path):
    return any(is_credential_segment(s) for s in split_path(path))




def is_junk_record(ext, full_path):
    """Consistent integer junk flag (1 = .log/.tmp/.dat or .lrcat-data path, else 0)."""
    e = (ext or "").lower()
    if e in (".log", ".tmp", ".dat"):
        return 1
    if ".lrcat-data" in (full_path or "").lower():
        return 1
    return 0


# ---------------------------------------------------------------------------
# Serving-time hard credential & home-directory shield (is_sensitive_path)
# + Layer-2 hard credential text scanner (contains_hard_credential).
# Blocks /media/* with HTTP 403 and masks content_text / snippet in API & search results.
# Strictly limited to credentials, key stores, browser profiles, and OS user home directories.
# ---------------------------------------------------------------------------
_WIN_DEV_PREFIX_RE = re.compile(r"^/+[?.]/+(?:unc/+)?", re.I)
_NT_VOL_PREFIX_RE = re.compile(
    r"^/+(?:globalroot/+)?device/+harddiskvolume\d+(?=/|$)"
    r"|^/+volume\{[^}/]+\}(?=/|$)",
    re.I,
)

_SENSITIVE_HOME_RE = re.compile(
    r"^(?:[a-z]:/users(?:/|$)"
    r"|/(?:users|home|root)(?:/|$)"
    r"|/system/volumes/data/users(?:/|$)"
    r"|/volumes/[^/]+/users(?:/|$)"
    r"|(?:[a-z]:/|/)documents and settings(?:/|$)"
    r"|/+wsl(?:\.localhost|\$)/[^/]+/(?:home|root|users)(?:/|$)"
    r"|/?globalroot(?:/|$)"
    r"|/?volume\{)"
    r"|(?:^|/)[a-z]\$/(?:users|documents and settings)(?:/|$)"
)

_SENSITIVE_DIR_EXACT = {
    "secrets", "google-api-tokens", "ssh-keys", "oauth",
    ".ssh", ".aws", ".gnupg", ".azure",
    ".private", "cloudflare-auth",
    "user data", "appdata",
    "local state", "cookies", "login data", "secure preferences", "account web data", "web data",
    "shared_proto_db", "local storage", "session storage", "indexeddb", "leveldb", "ls_copy",
}

_SENSITIVE_SEG_PREFIX_RE = re.compile(
    r"^(?:chrome[-_]profile|headless[-_]profile|tmp_profile|profile_qa"
    r"|user data|ssh[-_]keys|local state)",
    re.I,
)

_SENSITIVE_SEG_SUBSTR = re.compile(
    r"client_secret|cookie|token|secret|password|passwd|credential"
    r"|id_rsa|id_dsa|id_ecdsa|id_ed25519",
    re.I,
)

_SENSITIVE_FILE_RE = re.compile(
    r"^(?:.*auth.*\.json"
    r"|.*oauth.*\.(?:txt|json|ya?ml|env|ini|cfg|conf|toml|key|pem)"
    r"|\.env(?:\..*)?|.*\.env"
    r"|\.?rclone\.conf|wrangler\.toml"
    r"|.*\.(?:pem|key|pfx|p12|ppk|kdbx|keystore|jks|ovpn|rdp|ldb)"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?"
    r"|(?:.*[_.\- ])?(?:vault|cookies)\.(?:dat|db|sqlite3?|json|enc|bin|bak|key)(?:[._\-].*)?"
    r"|.*\.(?:kdb|vault|opvault)|.*\.(?:agile)?keychain.*"
    r"|logins\.json|key[34]\.db|login data.*|web data.*|wallet\.dat)$",
    re.I,
)


def _normalize_security_path(path):
    """Canonicalize path string for security matching: NFKC + percent-unquote, strip \\\\?\\, \\\\.\\,
    \\\\?\\UNC\\, GLOBALROOT\\Device\\HarddiskVolumeN, Volume{GUID}, LEGACY_, fix C:Users drive-relative form,
    collapse repeated slashes, strip NTFS ADS suffixes and Win32 trailing dots/spaces per segment,
    resolve '.' and '..' segments, and return (lowercased_norm_path, lowercased_segments)."""
    if not path:
        return "", []
    s = unicodedata.normalize("NFKC", str(path)).strip()
    if "%" in s:
        try:
            s = urllib.parse.unquote(s)
        except Exception:
            pass
    s = s.strip().replace("\\", "/")
    if not s:
        return "", []
    while s:
        c0 = s[0]
        if c0 in ("l", "L") and s[:7].lower() == "legacy_":
            s = s[7:].lstrip().replace("\\", "/")
            continue
        if c0 == "/":
            m = _WIN_DEV_PREFIX_RE.match(s)
            if m:
                rest = s[m.end():]
                s = ("/" + rest) if "unc" in m.group(0).lower() else rest
                continue
            mv = _NT_VOL_PREFIX_RE.match(s)
            if mv:
                rest = s[mv.end():].lstrip("/")
                s = "/" + rest
                break
        break
    if not s:
        return "", []
    if len(s) >= 3 and s[1] == ":" and s[0].isalpha() and s[2] != "/":
        # Handle drive-relative C:Users\name\... syntax (while keeping C::$DATA ADS stripping valid)
        if s[2] != ":":
            s = s[:2] + "/" + s[2:]
    leading_slash = s.startswith("/")
    raw_parts = [p for p in s.split("/") if p]
    segs = []
    for idx, part in enumerate(raw_parts):
        p_strip = part.strip()
        if not p_strip or p_strip == ".":
            continue
        if p_strip == "..":
            if segs and not (len(segs) == 1 and len(segs[0]) == 2 and segs[0][1] == ":"):
                segs.pop()
            continue
        if (
            idx == 0
            and not leading_slash
            and len(p_strip) >= 2
            and p_strip[1] == ":"
            and p_strip[0].isalpha()
            and p_strip[2:].rstrip(". ") == ""
        ):
            segs.append(p_strip[:2].lower())
            continue
        if ":" in p_strip:
            p_strip = p_strip.split(":", 1)[0]
        clean = p_strip.rstrip(". ").strip().lower()
        if not clean or clean == ".":
            continue
        if clean == "..":
            if segs and not (len(segs) == 1 and len(segs[0]) == 2 and segs[0][1] == ":"):
                segs.pop()
            continue
        segs.append(clean)
    norm_path = ("/" if leading_slash else "") + "/".join(segs)
    return norm_path, segs


@functools.lru_cache(maxsize=16384)
def _is_sensitive_path_cached(raw_str):
    norm_path, segs = _normalize_security_path(raw_str)
    if not norm_path:
        return False
    if _SENSITIVE_HOME_RE.search(norm_path):
        return True
    for idx in range(len(segs) - 1):
        s_cur = segs[idx]
        s_nxt = segs[idx + 1]
        if s_cur == ".codex" and s_nxt == "config.toml":
            return True
        if s_cur == ".wrangler" and s_nxt in ("logs", "config"):
            return True
    for idx, s in enumerate(segs):
        if idx == 0 and len(s) == 2 and s[1] == ":":
            continue
        if s in _SENSITIVE_DIR_EXACT:
            return True
        if _SENSITIVE_SEG_PREFIX_RE.match(s):
            return True
        if _SENSITIVE_SEG_SUBSTR.search(s):
            return True
        if is_credential_segment(s):
            return True
    if segs and _SENSITIVE_FILE_RE.match(segs[-1]):
        return True
    return False


def is_sensitive_path(path):
    """Return True if path hits any credential vault, key/token/cookie file, browser profile, or user home dir."""
    if not path:
        return False
    return _is_sensitive_path_cached(str(path))



_FAST_TOKEN_CRED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}"
    r"|GOCSPX-[A-Za-z0-9_-]{20,}"
    r"|1//0[A-Za-z0-9_-]{40,}"
    r"|ya29\.[A-Za-z0-9_-]{40,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|tskey-[a-z]+-[A-Za-z0-9-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|cf(?:ut|oat)_[A-Za-z0-9_.-]{20,}"
)

_TG_BOT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])\d{8,10}:AA[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])")

_CRED_URL_SCHEMES = (
    "http://", "https://", "ftp://", "ftps://", "sftp://", "smb://", "rtsp://", "rtsps://", "ssh://", "socks5",
    "postgres", "mysql", "mariadb", "mongodb", "redis", "amqp", "mssql",
)
_URL_USERINFO_CRED_RE = re.compile(
    r"\b(?:https?|ftps?|sftp|smb|rtsps?|ssh|socks5h?"
    r"|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)"
    r"://([^/\s:@\"'`<>]{1,64}):([^/\s@\"'`<>]{4,128})@",
    re.I,
)
_DB_URL_IGNORE_PW_RE = re.compile(
    r"^(?:password|passwd|pass|pwd|secret|token|apikey|api[_-]?key|changeme|placeholder|example|sample"
    r"|dummy|fake|test|demo|none|null|guest|anonymous|admin|root"
    r"|(?:your|my|enter|replace)[_-][a-z0-9_-]*"
    r"|x{3,}|\*{3,}|-{3,}|\.{3,}|1234(?:56?)?)$",
    re.I,
)

_BEARER_CRED_RE = re.compile(r"\bBearer[ \t]+([A-Za-z0-9._~+/=-]{20,})(?=$|[\s\"'`,;)\]}])", re.I)

_CLI_LONG_PW_RE = re.compile(
    r"(?:^|[\s\"'`;|&(])--(?:password|passwd|passphrase)(?:=|[ \t]{1,12})"
    r"(?:\\?\"([\x21\x23-\x7e]{4,128})\"|\\?'([\x21-\x26\x28-\x7e]{4,128})'|([^\s\"'`;|&<>]{4,128}))",
    re.I,
)
_CURL_USER_RE = re.compile(
    r"\bcurl\b[^\r\n]{0,120}?(?<=\s)(?:-u|--user)(?:=|[ \t]{1,12})"
    r"(?:\\?\"([^\"\\:\r\n]{1,64}):([\x21\x23-\x7e]{4,128})\""
    r"|\\?'([^'\\:\r\n]{1,64}):([\x21-\x26\x28-\x7e]{4,128})'"
    r"|([^\s\"'`:;|<>]{1,64}):([^\s\"'`;|&<>]{4,128}))",
    re.I,
)
_NON_PW_SHORT_P_CMD_RE = re.compile(
    r"\b(?:mkdir|rmdir|cp|mv|rm|ln|install|chmod|chown|docker|podman|kubectl|helm"
    r"|ssh|scp|sftp|nc|netcat|nmap|lsof|curl|wget|pytest|python[0-9.]*|py|pip[0-9.]*"
    r"|node|npm|npx|pnpm|yarn|bun|deno|tsc|go|cargo|rustc|javac?|dotnet|msbuild"
    r"|git|svn|patch|diff|strip|objdump|nm|ldd|type|uname|nice|renice|kill|ps|top|htop|pgrep|pkill"
    r"|xargs|sed|awk|grep|egrep|fgrep|rg|fd|find|sort|uniq|cut|tr|tee|tar|unzip|zip|gzip|bzip2|xz|7z|exiftool"
    r"|powershell|pwsh|cmd|schtasks|sc|net|taskkill|tasklist)\b",
    re.I,
)
_CLI_SHORT_P_RE = re.compile(
    r"(?:^|[ \t;|&(])-p[ \t]{1,8}"
    r"(?:\\?\"([\x21\x23-\x7e]{6,128})\""
    r"|\\?'([\x21-\x26\x28-\x7e]{6,128})'"
    r"|([A-Za-z_.\-:]{0,127}[0-9!@#$%^&*+=~?()\[\]{}][^\s\"'`;|&<>\\/]{0,127}))"
)
_CLI_PORT_OR_NUM_RE = re.compile(r"^[\d.:-]+$")

_XML_ELEM_CRED_RE = re.compile(
    r"<([A-Za-z0-9_.:-]*(?:password|passwd|pwd|passcode|passphrase"
    r"|api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key"
    r"|access[_-]?token|refresh[_-]?token|auth[_-]?token)"
    r"|secret|token|密碼|通行碼)"
    r"(?:\s[^>]{0,120})?>[ \t\r\n]{0,16}"
    r"([\x21-\x3b\x3d\x3f-\x7e]{4,160})"
    r"[ \t\r\n]{0,16}</",
    re.I,
)
_XML_ATTR_CRED_RE = re.compile(
    r"<[A-Za-z][A-Za-z0-9_:-]{0,32}\b[^>]{0,200}?"
    r"(?:"
    r"\b(?:key|name|id|type|property)\s*=\s*[\"']([^\"']{1,64})[\"'][^>]{0,160}?\bvalue\s*=\s*[\"']([\x21\x23-\x26\x28-\x7e]{5,160})[\"']"
    r"|\bvalue\s*=\s*[\"']([\x21\x23-\x26\x28-\x7e]{5,160})[\"'][^>]{0,160}?\b(?:key|name|id|type|property)\s*=\s*[\"']([^\"']{1,64})[\"']"
    r")",
    re.I,
)

_ACCT_PW_PAIR_RE = re.compile(
    r"(帳密|帳號[ \t]{0,4}[/／與及]?[ \t]{0,4}密碼"
    r"|(?:user(?:name)?|login|account|acct|id)[ \t]{0,4}[/／][ \t]{0,4}(?:pass(?:word|wd)?|pwd|pw))"
    r"(?:\\?[\"']|\*{1,3}|_{1,2})?"
    r"(?:[ \t]{0,4}(?:（[^）\r\n]{1,20}）|\([^)\r\n]{1,20}\)|\[[^\]\r\n]{1,20}\]))?"
    r"(?:\*{1,3}|_{1,2})?"
    r"(?:[ \t]{0,12}(?:[:=：＝|｜→⇒➜]|->|=>)(?:\*{1,3}|_{1,2})?[ \t]{0,16}|[ \t]{1,16})"
    r"[`\"'*]{0,2}[A-Za-z0-9._@+-]{1,48}[`\"'*]{0,2}"
    r"[ \t]{0,8}(?:[/／|,，:][ \t]{0,8}|[ \t]{1,8})"
    r"(?:"
    r"\\?\"([\x21\x23-\x7e]{4,128})\""
    r"|\\?'([\x21-\x26\x28-\x7e]{4,128})'"
    r"|`([\x21-\x5f\x61-\x7e]{4,128})`"
    r"|\*{1,3}([\x21-\x29\x2b-\x5f\x61-\x7b\x7d-\x7e]{4,128})\*{1,3}"
    r"|([A-Za-z0-9!@#$%^&*_+\-.~?/=()\[\]{},;:]{4,128})"
    r")",
    re.I,
)

# Core credential keys (prefix validated in Python; strictly bounded quantifiers & disjoint connectors prevent ReDoS)
_ASSIGN_CRED_RE = re.compile(
    r"(密碼|帳密|通行碼|PIN[ \t]{0,2}碼"
    r"|(?:router|admin|login|wifi|wi-fi|default)[ \t]{1,4}password"
    r"|pin[ \t_-]{0,2}code"
    r"|secret[_-]?access[_-]?key"
    r"|password|passwd|pwd|passcode|passphrase"
    r"|api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?key"
    r"|access[_-]?token|refresh[_-]?token|auth[_-]?token"
    r"|secret|token)"
    r"(?:\\?[\"']|\*{1,3}|_{1,2})?"
    r"(?:[ \t]{0,4}(?:（[^）\r\n]{1,20}）|\([^)\r\n]{1,20}\)|\[[^\]\r\n]{1,20}\]))?"
    r"(?:\*{1,3}|_{1,2})?"
    r"(?:"
    r"([ \t]{0,16}(?:[:=：＝|｜→⇒➜]|->|=>)(?:\*{1,3}|_{1,2})?(?:[ \t]{0,24}|\r?\n[ \t]{0,24})?|\t+[ \t]{0,16})"
    r"|([ \t]{0,8}(?:的)?[ \t]{0,8}(?:是|為|設為|改為|(?:請?見|參見)[ \t]{0,4}[^\r\n，。！？：:=`<>\"';)\]]{0,10})[ \t]{0,12}|[ \t]{1,12}is[ \t]{1,12})"
    r"|([ \t]{1,24}|[ \t]{0,16}\r?\n[ \t]{0,16})"
    r")"
    r"(?:"
    r"\\?\"([\x21\x23-\x7e]{4,128})\""
    r"|\\?'([\x21-\x26\x28-\x7e]{4,128})'"
    r"|`([\x21-\x5f\x61-\x7e]{4,128})`"
    r"|\*{1,3}([\x21-\x29\x2b-\x5f\x61-\x7b\x7d-\x7e]{4,128})\*{1,3}"
    r"|([A-Za-z0-9!@#$%^&*_+\-.~?/=()\[\]{},;:]{4,128})"
    r")",
    re.I,
)

_NON_CRED_ZH_PREFIX_RE = re.compile(
    r"(?:遺傳|基因|流量|財富|摩斯|摩爾斯|生命|成長|成功|幸福|品味|文化|文明|宇宙|時代"
    r"|健康|長壽|達文西|音樂|藝術|色彩|美學|投資|獲利"
    r"|無|免|沒|沒有|沒讀|未讀|不讀|未設|忘記|輸入|重設|修改|驗證)$"
)
_NON_CRED_ZH_SUFFIX_RE = re.compile(
    r"^(?:欄|框|頁|庫|學|鎖|檔|器|法|規|長|強|雜"
    r"|表單|輸入|視窗|按鈕|元件|管理員|管理器)"
)
_NEG_CONNECTOR_ZH_RE = re.compile(r"無|沒有|未設|尚未|免|不用|不需|忘記|輸入|重設|修改")

_NON_SECRET_GENERIC_KEY_RE = re.compile(
    r"(?:max|min|num|total|prompt|completion|input|output|cached|reasoning|thinking)[_-]?tokens?$"
    r"|tokens?[_-]?(?:count|limit|size|len|length|type|url|uri|endpoint|path|file|name|header|field|id|budget|used|per|rate)$"
    r"|(?:next|page|continuation|sync|cancel|cancellation|resume|cursor|eos|bos|pad|unk|cls|sep|mask|special)[_-]?tokens?$"
    r"|secrets?[_-]?(?:name|id|arn|path|file|dir|ref|type|version|manager|store|engine|backend|mount|provider)$",
    re.I,
)

_IGNORE_CRED_VAL_RE = re.compile(
    r"^(?:none|null|nil|true|false|yes|no|undefined|nan|string|str|int|integer|float|number|bool|boolean"
    r"|object|array|dict|list|any|void|never|unknown|bytes|text|secretstring|optional|required"
    r"|password|passwd|pwd|passcode|passphrase|secret|token|apikey|api[_-]?key|access[_-]?token"
    r"|refresh[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|auth[_-]?token|authorization|bearer"
    r"|example|sample|placeholder|changeme|default|dummy|fake|test|testing|demo|mock|todo|tbd"
    r"|redacted|masked|hidden|encrypted|hashed|bcrypt|argon2|pbkdf2|sha256|sha512|md5"
    r"|empty|blank|unset|missing|disabled|enabled|prompt|stdin|interactive|keyring|keychain|vault"
    r"|admin|root|guest|anonymous|localhost"
    r"|(?:your|my|enter|insert|replace|put)[_-][a-z0-9_-]*"
    r"|x{3,}|\*{3,}|-{3,}|\.{3,}|_{3,}"
    r"|x-[a-z0-9-]+)$",
    re.I,
)

_CODE_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$")
_CODE_DOTTED_CAMEL_SEG_RE = re.compile(r"^[A-Z][a-z]{2,15}[A-Z][a-z]{2,15}")
_CODE_CALL_OR_SUB_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.]*(?:\([^)]*\)?|\[[^\]]*\]?)$")
_CODE_CHAIN_EXPR_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$]*"
    r"(?:\??\.[A-Za-z_$][A-Za-z0-9_$]*|\([A-Za-z0-9_$,. '\"+\-*/:?|]*\)|\[[A-Za-z0-9_$'\"+\-*/: ]*\])+$"
)
_BACKTICK_SELECTOR_RE = re.compile(
    r"^(?:"
    r"(?:a|body|button|dialog|div|form|h[1-6]|header|footer|html|iframe|img|input|label|li|main|modal|nav|p|section|select|span|table|tbody|td|textarea|th|thead|tr|ul)"
    r"(?:[.#][a-z][a-z0-9_-]*)+"
    r"|"
    r"[A-Za-z0-9_*#.-]*\[[A-Za-z0-9_:-]+(?:[~|^$*]?=[\"'][^\"']*[\"'])\](?:[.#][a-z][a-z0-9_-]*|\[[A-Za-z0-9_:-]+(?:[~|^$*]?=[\"'][^\"']*[\"'])?\])*"
    r")$"
)
_LOWER_SNAKE_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
_LOWER_SNAKE_CODE_HINT_RE = re.compile(
    r"(?:^(?:is|has|get|set|use|on|btn|chk|txt|lbl|dlg|frm|cfg|err|msg|req|res|tmp)_"
    r"|_(?:input|field|box|btn|col|column|param|header|form|hash|digest|salt|label|modal|elem|el|node|id|name|type|mode|status|flag|check|valid|err|error|msg|hint|text|str|val|value|v\d+|len|min|max|count|size|path|file|dir|url|uri|host|port|timeout|retry|cache|store|state|opt|opts|cfg|config|setting|rule|re|regex|pattern|mask|masked|redacted|placeholder|dummy|mock|test|sample|example)$)",
    re.I,
)
_BACKTICK_STATUS_KV_RE = re.compile(
    r"^(?:rc|code|status|http|err|errno|exit|pid|port|uid|gid|limit|offset|page|count|len|size|version|ver|v|mode|state|level|type|kind|format|fmt|lang|tz|ok|enabled|disabled|true|false|yes|no)="
    r"(?:-?\d+(?:\.\d+){0,3}|v\d+(?:\.\d+){1,3}|ok|fail|failed|pass|passed|error|err|ready|running|stopped|idle|active|pending|done|true|false|yes|no|on|off|ro|rw|auto|manual|fast|thinking|pro|online|offline|zh|zh-tw|en|utf8|utf-8|json|html|text)$",
    re.I,
)
_CONN_NEXT_KV_RE = re.compile(r";[A-Za-z_][A-Za-z0-9_ -]{0,24}=")
_PURE_ALPHA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z_-]*$")
_PASSPHRASE_PASCAL_RE = re.compile(r"^(?:[A-Z][a-z]{2,15}){3,6}$")
_CODE_TYPE_HINT_RE = re.compile(
    r"string|number|boolean|object|error|exception|handler|provider|manager|service|factory|builder"
    r"|validator|policy|schema|model|option|result|response|request|state|store|cache|helper|utils"
    r"|class|interface|element|widget|component|controller|context|config|wrapper|adapter|strategy"
    r"|encoder|decoder|resolver|callback|promise|future|stream|buffer|reader|writer",
    re.I,
)
_UPPER_SNAKE_ENV_RE = re.compile(r"^[A-Z][A-Z0-9]*_[A-Z0-9_]+$")
_CODENAME_STD_RE = re.compile(r"^[A-Z]{2,12}-\d{1,4}$")
_DATE_OR_VER_RE = re.compile(
    r"^(?:(?:19|20)\d{2}[-./](?:0?[1-9]|1[0-2])(?:[-./](?:0?[1-9]|[12]\d|3[01]))?"
    r"|v?\d+(?:\.\d+){1,3}(?::\d{1,5})?)$",
    re.I,
)
_FILE_OR_PATH_VAL_RE = re.compile(
    r"^(?:[A-Za-z]:[\\/]"
    r"|(?:\.\.?/|~/|/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]*)"
    r"|(?:https?|ftp|ws|wss|file|mailto):"
    r"|[\w./\\-]+\.(?:md|txt|json|jsonl|ya?ml|toml|ini|cfg|conf|py|js|mjs|ts|tsx|jsx|cs|java|go|rs"
    r"|html?|css|xml|csv|log|sql|sh|ps1|bat|cmd|exe|dll|zip|tar|gz|7z|png|jpe?g|gif|webp|svg|pdf"
    r"|docx?|docm|dot[xm]|xlsx?|xlsm|xlt[xm]|pptx?|pptm|pot[xm]|db|sqlite3?|env|pem|key|lock))$",
    re.I,
)
_FIELD_NAME_HINT_RE = re.compile(
    r"password|passwd|pwd|passcode|token|secret|key|auth|hash|field|input|label|column|param|header"
    r"|form|login|config|setting|env|user|account|client|server|type|mode|status|name|value",
    re.I,
)
_PW_FAMILY_KEYS = frozenset((
    "password", "passwd", "pwd", "passcode", "passphrase",
    "密碼", "帳密", "通行碼", "pin碼", "pin 碼", "pincode", "pin_code", "pin-code", "pin code",
))
_LOOSE_ALLOWED_KEYS = frozenset((
    "password", "passwd", "pwd", "passcode", "passphrase",
    "密碼", "帳密", "通行碼",
))

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]{0,16384}?-->")
_HTML_STYLE_RE = re.compile(r"<style\b[^>]{0,500}>[\s\S]{0,65536}?</style>", re.I)
_HTML_SAFE_INPUT_RE = re.compile(
    r"<input\b(?![^>]{0,500}\bvalue\s*=\s*[\"'][^\"']{5,})[^>]{0,800}>",
    re.I,
)
_HTML_PURE_STYLE_TAG_RE = re.compile(
    r"</?(?:b|strong|i|em|u|s|font|small|big|mark|sub|sup)\b[^>]{0,300}>",
    re.I,
)
_HTML_CELL_SEP_RE = re.compile(
    r"</(?:t[dh]|dt|div|label|span)>\s*<(?:t[dh]|dd|div|span)\b[^>]{0,400}>",
    re.I,
)
_HTML_INLINE_CODE_RE = re.compile(
    r"<(?:code|kbd|samp|tt)\b[^>]{0,300}>[ \t\r\n]{0,16}"
    r"([\x21-\x3b\x3d\x3f-\x5f\x61-\x7e]{4,128})"
    r"[ \t\r\n]{0,16}</(?:code|kbd|samp|tt)>",
    re.I,
)
_HTML_BLOCK_TAG_RE = re.compile(
    r"</?(?:tr|td|th|p|div|li|br|hr|h[1-6]|table|thead|tbody|tfoot|ul|ol|dl|dt|dd|section|article|header|footer|pre|blockquote)\b[^>]{0,500}>",
    re.I,
)
_HTML_ANY_TAG_RE = re.compile(r"<[!/]?[A-Za-z][^>]{0,800}>")
_MULTI_SPACE_RE = re.compile(r"[ ]{2,}")
_MULTI_NL_RE = re.compile(r"\n[ \t\r\n]+")
_HAS_CRED_CHARS_RE = re.compile(r"[0-9A-Z\"'`!@#$%^&*()+={}\[\]~?,;:.\\]|(?<!<)/")
_ZH_BACKTICK_FALLBACK_RE = re.compile(
    r"(密碼|帳密|通行碼)(?![欄框頁庫學鎖檔器法規長強雜])"
    r"[^\r\n。！？；;`<>]{0,28}`([\x21-\x5f\x61-\x7e]{5,128})`"
)
_ZH_BACKTICK_BEFORE_LABEL_RE = re.compile(
    r"`([\x21-\x5f\x61-\x7e]{5,128})`[ \t]{0,6}[（(\[【][^\r\n。！？）)\]】`]{0,20}"
    r"(密碼|帳密|通行碼)(?![欄框頁庫學鎖檔器法規長強雜])"
)

_IDENT_PREFIX_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_TOKEN_BOUNDARY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_ASCII_DIGIT_CHARS = frozenset("0123456789")
_ASCII_ALPHA_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_CRED_SYM_CHARS = frozenset("!@#$%^&*+=~?/()[]{}")
_VAL_END_CHARS = frozenset(" \t\r\n\"'`,;]})>，。、；！？）】|")

_FILE_SCAN_CHUNK_BYTES = 262144
_FILE_SCAN_OVERLAP_BYTES = 4096
_OOXML_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_OOXML_STREAM_CHUNK_BYTES = 1024 * 1024
_OOXML_MAX_ENTRIES = 512
_PDF_MAX_RAW_READ_BYTES = 32 * 1024 * 1024
_PDF_MAX_DECOMP_BYTES = 8 * 1024 * 1024
_PDF_MAX_STREAMS = 1024

_FILE_CRED_CACHE = collections.OrderedDict()
_FILE_CRED_CACHE_LOCK = threading.Lock()
_FILE_CRED_CACHE_MAX = 8192
# Fast path-level set of known positive credential paths (canonical normcase -> (size, mtime_ns, bool))
_FILE_CRED_BY_PATH = {}


def _normalize_html_for_cred_scan(sample):
    s = sample
    if "<!--" in s and "-->" in s:
        s = _HTML_COMMENT_RE.sub(" ", s)
    s_low = s.lower()
    if "<style" in s_low and "</style" in s_low:
        s = _HTML_STYLE_RE.sub(" ", s)
    if "<input" in s_low:
        s = _HTML_SAFE_INPUT_RE.sub(" ", s)
    if ("</code" in s_low or "</kbd" in s_low or "</samp" in s_low or "</tt" in s_low):
        s = _HTML_INLINE_CODE_RE.sub(r" `\1` ", s)
    s = _HTML_PURE_STYLE_TAG_RE.sub("", s)
    if ("</t" in s_low or "</d" in s_low or "</label" in s_low or "</span" in s_low) and (
        "<t" in s_low or "<d" in s_low or "<span" in s_low
    ):
        s = _HTML_CELL_SEP_RE.sub("\t", s)
    s = _HTML_BLOCK_TAG_RE.sub("\n", s)
    if "<" in s:
        s = _HTML_ANY_TAG_RE.sub(" ", s)
    if "&" in s:
        s = html.unescape(s)
        if "\xa0" in s:
            s = s.replace("\xa0", " ")
    s = _MULTI_SPACE_RE.sub(" ", s)
    if "\n" in s:
        s = _MULTI_NL_RE.sub("\n", s)
    return s


def _valid_key_prefix(text_view, ks, ke, k_raw):
    c0 = k_raw[0]
    if "\u4e00" <= c0 <= "\u9fff":
        if ks > 0:
            if text_view[ks - 1] == "<":
                return False
            pre_zh = text_view[max(0, ks - 4) : ks]
            if "<" in pre_zh or _NON_CRED_ZH_PREFIX_RE.search(pre_zh):
                return False
        if ke < len(text_view) and _NON_CRED_ZH_SUFFIX_RE.match(text_view[ke : ke + 4]):
            return False
        return True
    last_ch = k_raw[-1]
    # ASCII key ending on ASCII char: must end on identifier boundary
    if not ("\u4e00" <= last_ch <= "\u9fff") and ke < len(text_view) and text_view[ke] in _IDENT_PREFIX_CHARS:
        return False
    # Check preceding identifier characters
    if ks == 0 or text_view[ks - 1] not in _IDENT_PREFIX_CHARS:
        # Guard against HTML attribute value like type="password" or name='password'
        if ks >= 2 and text_view[ks - 1] in ("\"", "'") and text_view[ks - 2] == "=":
            return False
        return True
    prev_ch = text_view[ks - 1]
    # Walk back to start of full identifier
    p = ks - 1
    limit = max(0, ks - 48)
    while p > limit and text_view[p - 1] in _IDENT_PREFIX_CHARS:
        p -= 1
    full_key_low = text_view[p : ks + len(k_raw)].lower()
    if full_key_low in ("oldpwd",):
        return False
    if k_raw.lower() in ("secret", "token") and _NON_SECRET_GENERIC_KEY_RE.search(full_key_low):
        return False
    # Allow '_' / '-' / '.' prefix (e.g. DB_PASSWORD, MYSQL_ROOT_PASSWORD, APP_SECRET, AUTH_TOKEN, x-api-key)
    if prev_ch in "_-.":
        return True
    # Allow camelCase prefix (e.g. dbPassword, serviceApiKey, userPwd, appSecret, authToken)
    if c0.isupper() and (prev_ch.islower() or prev_ch.isdigit()):
        return True
    return False


def _trim_unquoted_cred_val(raw_val):
    v = raw_val.strip()
    if ";" in v:
        m_kv = _CONN_NEXT_KV_RE.search(v)
        if m_kv and m_kv.start() >= 4:
            v = v[: m_kv.start()]
    while True:
        changed = False
        while v.startswith("(") and v.count("(") > v.count(")"):
            v = v[1:]
            changed = True
        while v.endswith(")") and v.count(")") > v.count("("):
            v = v[:-1]
            changed = True
        while v.endswith("]") and v.count("]") > v.count("["):
            v = v[:-1]
            changed = True
        while v.endswith("}") and v.count("}") > v.count("{"):
            v = v[:-1]
            changed = True
        stripped = v.rstrip(",;.:")
        if stripped != v:
            v = stripped
            changed = True
        if not changed:
            break
    return v


def _is_code_call_expr(v, k_low, is_backtick=False):
    if "(" not in v and "[" not in v:
        return False
    if _CODE_CALL_OR_SUB_RE.match(v) or _CODE_CHAIN_EXPR_RE.match(v):
        if "." in v or "()" in v:
            return True
        if "[" in v:
            # On backtick-wrapped explicit password labels, do not exempt password-like 'Hunter[22]'
            if is_backtick and k_low and (k_low in _PW_FAMILY_KEYS or k_low.split()[-1] in _PW_FAMILY_KEYS):
                if v[0].isupper() or not re.match(r"^[a-z_][a-z0-9_]*\[(?:0|1|i|j|k|idx|key|['\"][^'\"]+['\"])\]$", v):
                    return False
            return True
        if not k_low or not ("\u4e00" <= k_low[0] <= "\u9fff"):
            return True
    return False


def _is_code_dotted_ident(v, is_quoted, is_backtick):
    if not _CODE_DOTTED_IDENT_RE.match(v):
        return False
    # Never treat dotted values containing digits or >=18-char segments on credential keys as code identifiers
    if any(ch in _ASCII_DIGIT_CHARS for ch in v) or len(v) > 48:
        return False
    parts = v.split(".")
    if any(len(seg) >= 18 for seg in parts):
        return False
    if is_quoted and not is_backtick:
        return len(v) <= 32 and (v.islower() or bool(_FIELD_NAME_HINT_RE.search(v)))
    if v.islower() or bool(_FIELD_NAME_HINT_RE.search(v)) or bool(_CODE_TYPE_HINT_RE.search(v)):
        return True
    if any(_CODE_DOTTED_CAMEL_SEG_RE.match(seg) for seg in parts):
        return False
    return all(len(seg) <= 15 for seg in parts)


def _is_real_cred_value(val, is_quoted, is_backtick, k_low, is_loose_sep=False, min_len=5):
    v = val.strip() if is_quoted else _trim_unquoted_cred_val(val)
    if len(v) < min_len or len(v) > 160:
        return False
    # Multi-word phrases with whitespace inside quotes are UI messages / descriptions, not credentials
    if any(ch in v for ch in (" ", "\t", "\r", "\n")):
        return False
    if v[0] in ("$", "{", "<", "%") or v.startswith(("[MASK", "[mask", "<mask", "<redact", "[REDACTED")):
        return False
    if "***" in v or "•••" in v or "…" in v or "..." in v:
        return False
    if "@" in v and re.fullmatch(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+", v):
        return False
    if (not is_quoted or is_backtick) and _is_code_call_expr(v, k_low, is_backtick=is_backtick):
        return False
    if is_backtick:
        if _BACKTICK_STATUS_KV_RE.match(v):
            return False
        if _LOWER_SNAKE_IDENT_RE.match(v):
            v_has_digit = any(ch in _ASCII_DIGIT_CHARS for ch in v)
            base_k0 = k_low.split()[-1] if " " in k_low else k_low
            is_explicit_pw_label = (not is_loose_sep) and (base_k0 in _PW_FAMILY_KEYS or k_low.startswith("pin"))
            if not (v_has_digit and is_explicit_pw_label and not _LOWER_SNAKE_CODE_HINT_RE.search(v)):
                if "_" in v or _FIELD_NAME_HINT_RE.search(v):
                    return False
        if _BACKTICK_SELECTOR_RE.match(v):
            return False
        if "\\d" in v or "\\w" in v or "\\s" in v or "\\b" in v or "[A-Za-z" in v or "[0-9" in v:
            return False
    if _IGNORE_CRED_VAL_RE.match(v):
        return False
    if _CODENAME_STD_RE.match(v):
        return False
    if _UPPER_SNAKE_ENV_RE.match(v):
        return False
    if _DATE_OR_VER_RE.match(v):
        return False
    if _FILE_OR_PATH_VAL_RE.match(v):
        return False
    if len(set(v.lower())) <= 2:
        return False

    has_digit = any(ch in _ASCII_DIGIT_CHARS for ch in v)
    has_alpha = any(ch in _ASCII_ALPHA_CHARS for ch in v)
    if not has_digit and not has_alpha:
        return False

    is_pin_key = k_low.startswith("pin")
    base_k = k_low.split()[-1] if " " in k_low else k_low
    is_pw_family = is_pin_key or (base_k in _PW_FAMILY_KEYS)
    is_generic_sec_tok = k_low in ("secret", "token")

    if is_generic_sec_tok:
        if is_loose_sep or len(v) < 12 or len(set(v)) < 6:
            return False
        if not (has_alpha and has_digit):
            has_up = any("A" <= ch <= "Z" for ch in v)
            has_lo = any("a" <= ch <= "z" for ch in v)
            if not (is_quoted and not is_backtick and len(v) >= 24 and has_up and has_lo and len(set(v)) >= 10):
                return False

    if is_loose_sep:
        has_sym = any(ch in _CRED_SYM_CHARS for ch in v)
        if not ((has_alpha and has_digit) or (has_alpha and has_sym) or (is_quoted and not is_backtick)):
            return False

    if not is_quoted:
        if _is_code_dotted_ident(v, False, False):
            return False
        if not has_digit and _PURE_ALPHA_IDENT_RE.match(v):
            if (
                not is_loose_sep
                and is_pw_family
                and len(v) >= 14
                and _PASSPHRASE_PASCAL_RE.match(v)
                and not _FIELD_NAME_HINT_RE.search(v)
                and not _CODE_TYPE_HINT_RE.search(v)
            ):
                return True
            return False
    else:
        if _is_code_dotted_ident(v, True, is_backtick):
            return False
        if not has_digit and _PURE_ALPHA_IDENT_RE.match(v):
            if _FIELD_NAME_HINT_RE.search(v) or is_backtick or len(v) < 8:
                return False

    if v.isdigit():
        if is_loose_sep:
            return False
        if is_pin_key:
            return len(v) >= 4 and len(set(v)) >= 2 and not (len(v) == 4 and v[:2] in ("19", "20"))
        return is_pw_family and len(v) >= 5 and len(set(v)) >= 2
    if not is_pw_family and not has_alpha:
        return False
    return True


_CS_FAST_PREFILTERS = (
    ("-----BEGIN", ("-----BEGIN",)),
    ("sk-", ("sk-",)),
    ("AIza", ("AIza",)),
    ("gh", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
    ("GOCSPX-", ("GOCSPX-",)),
    ("1//0", ("1//0",)),
    ("ya29.", ("ya29.",)),
    ("AKIA", ("AKIA",)),
    ("hf_", ("hf_",)),
    ("tskey-", ("tskey-",)),
    ("eyJ", ("eyJ",)),
    ("xox", ("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-")),
    ("r8_", ("r8_",)),
    ("cfut_", ("cfut_",)),
    ("cfoat_", ("cfoat_",)),
)

_ZH_PW_WORDS = ("密碼", "帳密", "通行碼")
_EN_LOOSE_PREFILTER_GROUPS = (
    ("pass", ("password", "passwd", "passcode", "passphrase")),
    ("pwd", ("pwd",)),
)
_EN_STRICT_PREFILTER_GROUPS = (
    ("api", ("api_key", "api-key", "apikey")),
    ("secret", ("secret",)),
    ("key", ("access_key", "access-key", "accesskey", "private_key", "private-key", "privatekey")),
    ("token", ("token",)),
)


def _collect_assign_windows(sample, low, n):
    spans = []
    # 1. Chinese password triggers checked directly on sample
    for kw in _ZH_PW_WORDS:
        pos = sample.find(kw)
        if pos == -1:
            continue
        steps = 0
        klen = len(kw)
        while pos != -1:
            ws = pos - 128 if pos > 128 else 0
            we = pos + 1024 if pos + 1024 < n else n
            spans.append((ws, we))
            steps += 1
            if steps >= 128:
                return [(0, n)]
            pos = sample.find(kw, pos + klen)

    # 2. PIN code triggers ('PIN 碼', 'PIN碼', 'pin code', 'pincode')
    if "pin" in low and ("碼" in sample or "code" in low):
        pos = low.find("pin")
        steps = 0
        while pos != -1:
            ws = pos - 64 if pos > 64 else 0
            we = pos + 512 if pos + 512 < n else n
            spans.append((ws, we))
            steps += 1
            if steps >= 128:
                return [(0, n)]
            pos = low.find("pin", pos + 3)

    # 3. English password / pwd triggers (allow space, newline, pipe, XML, colon, equals, arrow)
    for pre, words in _EN_LOOSE_PREFILTER_GROUPS:
        if pre not in low:
            continue
        for kw in words:
            pos = low.find(kw)
            if pos == -1:
                continue
            steps = 0
            klen = len(kw)
            while pos != -1:
                ws = pos - 128 if pos > 128 else 0
                we = pos + 1024 if pos + 1024 < n else n
                spans.append((ws, we))
                steps += 1
                if steps >= 128:
                    return [(0, n)]
                pos = low.find(kw, pos + klen)

    # 4. English API / secret / token / key assignment triggers
    if ":" in sample or "=" in sample or "：" in sample or "＝" in sample or "\t" in sample or "<" in sample or "|" in sample or " is " in low:
        for pre, words in _EN_STRICT_PREFILTER_GROUPS:
            if pre not in low:
                continue
            for kw in words:
                pos = low.find(kw)
                if pos == -1:
                    continue
                steps = 0
                klen = len(kw)
                while pos != -1:
                    ws = pos - 128 if pos > 128 else 0
                    we = pos + 1024 if pos + 1024 < n else n
                    spans.append((ws, we))
                    steps += 1
                    if steps >= 128:
                        return [(0, n)]
                    pos = low.find(kw, pos + klen)

    if not spans:
        return ()
    if len(spans) == 1:
        return spans
    spans.sort()
    merged = [spans[0]]
    for ws, we in spans[1:]:
        p_ws, p_we = merged[-1]
        if ws <= p_we:
            if we > p_we:
                merged[-1] = (p_ws, we)
        else:
            merged.append((ws, we))
    return merged


def _extract_quoted_or_unq(text_view, m, base_group):
    q_dbl = m.group(base_group)
    q_sgl = m.group(base_group + 1)
    q_bt = m.group(base_group + 2)
    q_bold = m.group(base_group + 3)
    unq = m.group(base_group + 4)
    if q_dbl is not None:
        gs = m.start(base_group)
        if gs >= 2 and text_view[gs - 2 : gs] == '\\"' and q_dbl.endswith("\\"):
            q_dbl = q_dbl[:-1]
        return q_dbl, True, False, gs, m.end(base_group)
    if q_sgl is not None:
        gs = m.start(base_group + 1)
        if gs >= 2 and text_view[gs - 2 : gs] == "\\'" and q_sgl.endswith("\\"):
            q_sgl = q_sgl[:-1]
        return q_sgl, True, False, gs, m.end(base_group + 1)
    if q_bt is not None:
        return q_bt, True, True, m.start(base_group + 2), m.end(base_group + 2)
    if q_bold is not None:
        return q_bold, False, False, m.start(base_group + 3), m.end(base_group + 3)
    return unq, False, False, m.start(base_group + 4), m.end(base_group + 4)


def _scan_xml_creds_in_view(text_view):
    if "</" in text_view:
        for m in _XML_ELEM_CRED_RE.finditer(text_view):
            tag_low = m.group(1).lower()
            val = m.group(2)
            if tag_low in ("secret", "token"):
                if _is_real_cred_value(val, False, False, tag_low, is_loose_sep=False):
                    return True
            else:
                norm_k = "password" if any(p in tag_low for p in ("pass", "pwd", "密碼", "通行碼")) else tag_low
                if _is_real_cred_value(val, False, False, norm_k, is_loose_sep=False):
                    return True
    if "=" in text_view:
        for m in _XML_ATTR_CRED_RE.finditer(text_view):
            k_attr = m.group(1) or m.group(4) or ""
            val = m.group(2) or m.group(3) or ""
            k_low = k_attr.strip().lower()
            if not k_low:
                continue
            if any(p in k_low for p in ("password", "passwd", "pwd", "passcode", "passphrase", "密碼", "通行碼")):
                if _is_real_cred_value(val, True, False, "password", is_loose_sep=False):
                    return True
            elif any(p in k_low for p in ("api_key", "api-key", "apikey", "secret_key", "client_secret", "private_key", "access_token", "refresh_token", "auth_token")):
                if _is_real_cred_value(val, True, False, "api_key", is_loose_sep=False):
                    return True
            elif ("secret" in k_low or "token" in k_low) and not _NON_SECRET_GENERIC_KEY_RE.search(k_low):
                if _is_real_cred_value(val, True, False, "secret", is_loose_sep=False):
                    return True
    return False


def _scan_assignments_in_view(text_view):
    # Fast C-level exit when window contains neither digits nor >=4-letter ASCII runs (defeats 256KB space/tag floods)
    if _HAS_CRED_CHARS_RE.search(text_view) is None:
        return False

    n = len(text_view)
    seen_rejected = set()

    # 1. Account/password pair shapes (e.g. '帳密：admin / Hunter22xx99', '帳號/密碼: admin/Hunter22xx99')
    if ("帳" in text_view or "/" in text_view or "／" in text_view):
        for m in _ACCT_PW_PAIR_RE.finditer(text_view):
            ks, ke = m.span(1)
            if not _valid_key_prefix(text_view, ks, ke, m.group(1)):
                continue
            val, is_quoted, is_bt, _, _ = _extract_quoted_or_unq(text_view, m, 2)
            if _is_real_cred_value(val, is_quoted, is_bt, "帳密", is_loose_sep=False):
                return True

    # 2. General key + connector + value shapes
    for m in _ASSIGN_CRED_RE.finditer(text_view):
        k_raw = m.group(1)
        ks, ke = m.span(1)
        if not _valid_key_prefix(text_view, ks, ke, k_raw):
            continue
        k_low = k_raw.lower()
        base_k = k_low.split()[-1] if " " in k_low else k_low
        explicit_conn, spoken_conn, loose_conn = m.group(2), m.group(3), m.group(4)
        is_loose = loose_conn is not None

        if is_loose:
            if base_k not in _LOOSE_ALLOWED_KEYS:
                continue
            # Unix 'pwd' at end of shell line should not consume next line's token
            if k_low == "pwd" and "\n" in loose_conn:
                continue
        elif k_low in ("secret", "token") and explicit_conn is None:
            continue

        val, is_quoted, is_backtick, vs, ve = _extract_quoted_or_unq(text_view, m, 5)
        memo_k = (k_low, val, is_quoted, is_loose)
        if memo_k in seen_rejected:
            continue

        conn_slice = text_view[ke : vs - (1 if is_quoted else 0)]
        if _NEG_CONNECTOR_ZH_RE.search(conn_slice):
            seen_rejected.add(memo_k)
            continue
        if is_backtick and ks > 0 and text_view[ks - 1] == "`":
            seen_rejected.add(memo_k)
            continue
        if not is_quoted and m.group(9) is not None:
            # Reject call/subscript expressions taking string args like os.environ['K1'] or toString('base64url')
            if ve < n and text_view[ve] in ("'", '"', "`") and (
                val.endswith("[")
                or val.endswith("(")
                or val.count("(") > val.count(")")
                or val.count("[") > val.count("]")
            ):
                seen_rejected.add(memo_k)
                continue
            # Reject parenthesized JS/TS/Python expressions like (value ?? "").trim()
            if val.startswith("(") and val.count("(") > val.count(")"):
                nl_pos = text_view.find("\n", vs, min(n, vs + 160))
                expr_end = nl_pos if nl_pos != -1 else min(n, vs + 160)
                expr_slice = text_view[vs:expr_end]
                if ")" in expr_slice and (
                    "??" in expr_slice
                    or "||" in expr_slice
                    or "&&" in expr_slice
                    or ")." in expr_slice
                    or " or " in expr_slice
                    or " if " in expr_slice
                    or "?" in expr_slice
                ):
                    seen_rejected.add(memo_k)
                    continue
            if ve < n and text_view[ve] not in _VAL_END_CHARS and not ("\u4e00" <= text_view[ve] <= "\u9fff"):
                seen_rejected.add(memo_k)
                continue
        # Table pipe separator uses loose alpha+digit guard to avoid prose table false positives
        is_pipe_table = (explicit_conn is not None) and ("|" in explicit_conn or "｜" in explicit_conn) and not any(
            c in explicit_conn for c in (":", "=", "：", "＝")
        )
        if _is_real_cred_value(val, is_quoted, is_backtick, k_low, is_loose_sep=(is_loose or is_pipe_table)):
            return True
        seen_rejected.add(memo_k)

    # 3. O(1) non-backtracking fallback for Chinese '密碼 ... `val`' and '`val`（...密碼）' within same clause
    if "`" in text_view and any(w in text_view for w in _ZH_PW_WORDS):
        for m in _ZH_BACKTICK_FALLBACK_RE.finditer(text_view):
            ks0, ke0 = m.span(1)
            if not _valid_key_prefix(text_view, ks0, ke0, m.group(1)):
                continue
            seg = m.group(0)
            if _NEG_CONNECTOR_ZH_RE.search(seg[: seg.find("`")]):
                continue
            if _is_real_cred_value(m.group(2), True, True, "密碼", is_loose_sep=False):
                return True
        for m in _ZH_BACKTICK_BEFORE_LABEL_RE.finditer(text_view):
            ks0, ke0 = m.span(2)
            if not _valid_key_prefix(text_view, ks0, ke0, m.group(2)):
                continue
            if _is_real_cred_value(m.group(1), True, True, "密碼", is_loose_sep=False):
                return True

    return False


def contains_hard_credential(text, max_chars=0):
    """Layer-2 fast content scan for explicit API keys, tokens, private keys, JWTs, DB URLs, or password leaks."""
    if not text:
        return False
    sample = text[:max_chars] if (max_chars and max_chars > 0 and len(text) > max_chars) else text
    if "\xa0" in sample:
        sample = sample.replace("\xa0", " ")
    if "\u3000" in sample:
        sample = sample.replace("\u3000", " ")
    n = len(sample)

    # 1. Grouped C-level prefilter + anchored match at clean left boundaries
    for pre, trigs in _CS_FAST_PREFILTERS:
        if pre not in sample:
            continue
        for trig in trigs:
            pos = sample.find(trig)
            if pos == -1:
                continue
            is_begin = trig == "-----BEGIN"
            tlen = len(trig)
            probes = 0
            while pos != -1:
                if is_begin or pos == 0 or sample[pos - 1] not in _TOKEN_BOUNDARY_CHARS:
                    end_cap = pos + 4096 if pos + 4096 < n else n
                    m = _FAST_TOKEN_CRED_RE.match(sample, pos, end_cap)
                    if m is not None:
                        tok = m.group(0)
                        if is_begin:
                            return True
                        e = m.end()
                        if (tok.startswith("AIza") or tok.startswith("AKIA")) and e < n and sample[e] in _TOKEN_BOUNDARY_CHARS:
                            pass
                        elif tok.startswith("xox") and not any(ch in _ASCII_DIGIT_CHARS for ch in tok):
                            pass
                        else:
                            return True
                probes += 1
                if probes >= 256:
                    for m in _FAST_TOKEN_CRED_RE.finditer(sample, pos):
                        s, e = m.span()
                        tok = m.group(0)
                        if tok.startswith("-----BEGIN"):
                            return True
                        if s > 0 and sample[s - 1] in _TOKEN_BOUNDARY_CHARS:
                            continue
                        if (tok.startswith("AIza") or tok.startswith("AKIA")) and e < n and sample[e] in _TOKEN_BOUNDARY_CHARS:
                            continue
                        if tok.startswith("xox") and not any(ch in _ASCII_DIGIT_CHARS for ch in tok):
                            continue
                        return True
                    break
                pos = sample.find(trig, pos + tlen)

    # 2. Telegram Bot Token via fast ':AA' C-level probe
    if ":AA" in sample and _TG_BOT_TOKEN_RE.search(sample):
        return True

    # Fast bypass before allocating sample.lower() if no URL, Bearer, CLI, XML, separator, or Chinese password word exists
    has_zh = ("密碼" in sample) or ("帳密" in sample) or ("通行碼" in sample)
    has_url_cand = ("://" in sample) and ("@" in sample)
    has_en_sep = (
        (" " in sample)
        or (":" in sample)
        or ("=" in sample)
        or ("\n" in sample)
        or ("\t" in sample)
        or ("<" in sample)
        or ("|" in sample)
        or ("：" in sample)
        or ("＝" in sample)
    )
    if not has_zh and not has_url_cand and not has_en_sep:
        return False

    low = sample.lower()

    # 3. URLs with embedded user:password@host credentials (HTTP/HTTPS/FTP/SFTP/SMB/DBs)
    if has_url_cand and any(sc in low for sc in _CRED_URL_SCHEMES):
        for m in _URL_USERINFO_CRED_RE.finditer(sample):
            pw = m.group(2)
            if (
                not pw.startswith(("$", "{", "<", "%"))
                and "***" not in pw
                and "..." not in pw
                and not _DB_URL_IGNORE_PW_RE.match(pw)
                and len(set(pw.lower())) >= 3
            ):
                return True

    # 4. Authorization: Bearer <high-entropy-token> (>= 20 chars, non-variable)
    if "bearer " in low:
        for m in _BEARER_CRED_RE.finditer(sample):
            tok = m.group(1)
            if (
                not _IGNORE_CRED_VAL_RE.match(tok)
                and not _UPPER_SNAKE_ENV_RE.match(tok)
                and not tok.isupper()
                and any(ch in _ASCII_DIGIT_CHARS for ch in tok)
                and any(ch in _ASCII_ALPHA_CHARS for ch in tok)
                and len(set(tok)) >= 6
            ):
                return True

    # 5. Command-line flags: --password / --passwd / curl -u user:pass / -p <password>
    if "--pass" in low:
        for m in _CLI_LONG_PW_RE.finditer(sample):
            q1, q2, uq = m.group(1), m.group(2), m.group(3)
            is_q = q1 is not None or q2 is not None
            v = q1 or q2 or uq
            if is_q and v.endswith("\\"):
                v = v[:-1]
            if not v.startswith("-") and _is_real_cred_value(v, is_q, False, "password", is_loose_sep=False, min_len=4):
                return True

    if "curl" in low and ("-u" in low or "--user" in low):
        for m in _CURL_USER_RE.finditer(sample):
            q1, q2, uq = m.group(2), m.group(4), m.group(6)
            is_q = q1 is not None or q2 is not None
            pw = q1 or q2 or uq
            if is_q and pw.endswith("\\"):
                pw = pw[:-1]
            if (
                not pw.startswith(("$", "{", "<", "%"))
                and not _DB_URL_IGNORE_PW_RE.match(pw)
                and _is_real_cred_value(pw, is_q, False, "password", is_loose_sep=False, min_len=4)
            ):
                return True

    if "-p " in sample or "-p\t" in sample:
        seen_p_vals = set()
        for m in _CLI_SHORT_P_RE.finditer(sample):
            q1, q2, uq = m.group(1), m.group(2), m.group(3)
            is_q = q1 is not None or q2 is not None
            v = q1 or q2 or uq
            if is_q and v.endswith("\\"):
                v = v[:-1]
            if len(v) < 6 or len(v) > 128 or v in seen_p_vals:
                continue
            win_s = m.start() - 64 if m.start() > 64 else 0
            nl = sample.rfind("\n", win_s, m.start())
            prefix_seg = sample[(nl + 1 if nl != -1 else win_s) : m.start()]
            if _NON_PW_SHORT_P_CMD_RE.search(prefix_seg):
                continue
            if v.startswith(("-", "no:")) or "/" in v or "\\" in v or _CLI_PORT_OR_NUM_RE.match(v):
                seen_p_vals.add(v)
                continue
            has_d = any(ch in _ASCII_DIGIT_CHARS for ch in v)
            has_s = any(ch in _CRED_SYM_CHARS for ch in v)
            if (has_d or has_s or is_q) and _is_real_cred_value(v, is_q, False, "password", is_loose_sep=not is_q, min_len=6):
                return True
            seen_p_vals.add(v)

    # 6 & 7. Localized window scan around credential keywords (raw + XML/HTML-normalized where tags exist)
    for ws, we in _collect_assign_windows(sample, low, n):
        win = sample[ws:we]
        has_cred_ch = _HAS_CRED_CHARS_RE.search(win) is not None
        if has_cred_ch and _scan_assignments_in_view(win):
            return True
        if "<" in win and ">" in win and (has_cred_ch or "&" in win):
            if _scan_xml_creds_in_view(win):
                return True
            html_norm = _normalize_html_for_cred_scan(win)
            if _scan_assignments_in_view(html_norm):
                return True

    return False


_SECRET_TEXT = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY"
    r"|\bsk-[A-Za-z0-9_\-]{16,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bAIza[0-9A-Za-z_\-]{30,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|\bhf_[A-Za-z0-9]{30,}"
    r"|\br8_[A-Za-z0-9]{30,}"
    r"|\bya29\.[A-Za-z0-9_\-]{20,}"
    r"|\b1//0[A-Za-z0-9_\-]{30,}"
    r"|\btskey-[A-Za-z0-9\-]{10,}"
    r"|\bcf(?:u?t|oat)_[A-Za-z0-9_.\-]{20,}"
    r"|\beyJ[A-Za-z0-9_\-]{15,}\.eyJ[A-Za-z0-9_\-]{10,}"
    r"|\b\d{8,10}:AA[A-Za-z0-9_\-]{30,}"
    r"|(password|passwd|\bpwd\b|passcode|api[_\- ]?key|access[_\- ]?token|client[_\- ]?secret|secret[_\- ]?key|authorization)"
    r"[\"']?[ \t]*[:=：][ \t]*(?![ \t])[\"']?(?:Bearer[ \t]+(?![ \t]))?(?!(?:\([A-Za-z_$][A-Za-z0-9_$]*\s|(?:self|this|req|os|env|config|secrets|uuid|request)\.|getpass\(|randomBytes\(|(?:string|number|boolean|SecretString)\b|\$\{))[^\s\"']{6,}"
    r"|(?:password|passwd|\bpwd\b|passcode)[\s\t\r\n:=：\-]{1,12}(?![\s\t\r\n:=：\-])(?!(?:\([A-Za-z_$][A-Za-z0-9_$]*\s|(?:self|this|req|os|env|config|secrets|uuid|request)\.|getpass\(|randomBytes\(|(?:string|number|boolean|SecretString)\b|\$\{))(?=[A-Za-z0-9!@#$%^&*_\-.]{4,})(?:[A-Za-z0-9!@#$%^&*_\-.]*[\d!@#$%^&*_\-][A-Za-z0-9!@#$%^&*_\-.]*|[A-Za-z0-9!@#$%^&*_\-.]{6,})"
    r"|((?:密碼)(?<!遺傳密碼)(?<!基因密碼)(?<!流量密碼)(?<!財富密碼)(?<!摩斯密碼)(?<!生命密碼)(?<!成長密碼)(?<!成功密碼)(?<!幸福密碼)(?<!品味密碼)(?<!文化密碼)(?<!文明密碼)(?<!宇宙密碼)(?<!時代密碼)(?<!健康密碼)(?<!長壽密碼)(?<!音樂密碼)(?<!藝術密碼)(?<!色彩密碼)(?<!美學密碼)(?<!投資密碼)(?<!獲利密碼)(?<!無密碼)(?<!免密碼)(?<!沒密碼)(?<!沒有密碼)(?<!未設密碼)(?<!忘記密碼)(?<!輸入密碼)(?<!重設密碼)(?<!修改密碼)(?<!驗證密碼)(?![欄框頁庫學鎖檔器])|帳密|金鑰|通行碼|門禁密碼|取鑰密碼|開門密碼|大門密碼)\s*[:=：是為]\s*[^\s，。、]{3,}"
    r"|(?:(?:密碼)(?<!遺傳密碼)(?<!基因密碼)(?<!流量密碼)(?<!財富密碼)(?<!摩斯密碼)(?<!生命密碼)(?<!成長密碼)(?<!成功密碼)(?<!幸福密碼)(?<!品味密碼)(?<!文化密碼)(?<!文明密碼)(?<!宇宙密碼)(?<!時代密碼)(?<!健康密碼)(?<!長壽密碼)(?<!音樂密碼)(?<!藝術密碼)(?<!色彩密碼)(?<!美學密碼)(?<!投資密碼)(?<!獲利密碼)(?<!無密碼)(?<!免密碼)(?<!沒密碼)(?<!沒有密碼)(?<!未設密碼)(?<!忘記密碼)(?<!輸入密碼)(?<!重設密碼)(?<!修改密碼)(?<!驗證密碼)(?![欄框頁庫學鎖檔器])|帳密|金鑰|通行碼|登入密碼|管理員密碼|wifi密碼|門禁密碼|取鑰密碼|開門密碼|大門密碼)[\s\t\r\n:=：是為\-（(]{0,12}(?=[A-Za-z0-9!@#$%^&*_\-#*]{4,})(?:[A-Za-z0-9!@#$%^&*_\-#*]*\d[A-Za-z0-9!@#$%^&*_\-#*]*|[A-Za-z0-9!@#$%^&*_\-]{6,})"
    r"|(?:用戶名稱|使用者名稱|帳號|username|user\s*name|login\s*id|admin\s*id)[ \t\"']*[:=：][ \t]*[^\s，。、；）)]{2,64}[\s\S]{0,100}?(?:(?:密碼)(?![欄框頁庫學鎖檔器])|password|passwd|\bpwd\b)[ \t\"']*[:=：][ \t]*[^\s，。、；）)]{4,}",
    re.I)


def has_secret_text(text):
    return bool(text) and bool(_SECRET_TEXT.search(text))


# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------
IMAGE_EXT = set(".jpg .jpeg .png .gif .bmp .tif .tiff .heic .heif .webp .dng .arw .cr2 .cr3 .nef .orf .rw2 .raf .psd .psb .ai .svg".split())
VIDEO_EXT = set(".mp4 .mov .avi .mkv .mts .m2ts .m4v .wmv .mpg .mpeg .flv .webm .mxf .braw .r3d .insv .360".split())
AUDIO_EXT = set(".mp3 .wav .m4a .aac .flac .aif .aiff .ogg .wma .opus".split())
DOC_EXT = set(".txt .md .doc .docx .xls .xlsx .ppt .pptx .pdf .srt .ass .vtt .html .htm .csv .rtf .odt .pages .numbers .key .json .xml".split())
PROJECT_EXT = set(".prproj .aep .drp .fcpbundle .fcpxml .veg .edl .psd .lrcat .blend .c4d".split())
ARCHIVE_EXT = set(".zip .7z .rar .tar .gz .bz2 .iso .dmg".split())

_OOXML_CRED_SCAN_EXT = frozenset((
    ".docx", ".docm", ".dotx", ".dotm",
    ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam",
    ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam",
    ".odt", ".ods", ".odp", ".ott", ".ots", ".otp",
))
_OOXML_PARA_BREAK_RE = re.compile(
    r"</(?:w:p|a:p|text:p|row)\b[^>]*>|<w:br\b[^>]*>",
    re.I,
)
_OOXML_TAB_BREAK_RE = re.compile(r"</(?:w:tc|c|si|table:table-cell)\b[^>]*>|<w:tab\b[^>]*>", re.I)
_OOXML_TAG_RE = re.compile(r"<[^>]+>")
_PDF_STREAM_START_RE = re.compile(rb"stream(?:\r\n|\n)")
_PDF_IMAGE_OR_XREF_DICT_RE = re.compile(
    rb"/Subtype\s*/Image\b|/Type\s*/XRef\b|/(?:DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode)\b"
)
_PDF_BFCHAR_BLOCK_RE = re.compile(rb"beginbfchar\b([\s\S]{1,131072}?)endbfchar\b")
_PDF_BFRANGE_BLOCK_RE = re.compile(rb"beginbfrange\b([\s\S]{1,131072}?)endbfrange\b")
_PDF_BFCHAR_PAIR_RE = re.compile(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_PDF_BFRANGE_ITEM_RE = re.compile(
    rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(?:<([0-9A-Fa-f]+)>|\[([^\]]{0,16384})\])"
)
_PDF_ANY_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f\s]{2,4096})>")
_PDF_FITZ_MAX_PAGES = 50
_PDF_FITZ_MAX_CHARS = 4 * 1024 * 1024
_FITZ_MOD = None
_FITZ_CHECKED = False
_ISOBMFF_BOXES = frozenset((b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot", b"pict"))


def _is_verified_non_text_binary(head, ext):
    """Verify leading magic bytes (first 16-32 bytes) match a genuine binary media/font/archive/executable format.
    Renamed plain-text files disguised as .jpg / .ttf / .zip fail this check and get scanned for credentials."""
    n = len(head)
    if n < 4:
        return False
    # Never auto-skip OOXML Office containers here; they have a dedicated inner-XML scanner
    if ext in _OOXML_CRED_SCAN_EXT:
        return False
    h4 = head[:4]
    # Images & camera RAW
    if head[:3] == b"\xff\xd8\xff":  # JPEG
        return True
    if n >= 8 and head[:8] == b"\x89PNG\r\n\x1a\n":  # PNG
        return True
    if n >= 6 and head[:6] in (b"GIF87a", b"GIF89a"):  # GIF
        return True
    if n >= 12 and h4 == b"RIFF" and head[8:12] == b"WEBP":  # WebP
        return True
    if n >= 14 and head[:2] == b"BM" and head[6:10] == b"\x00\x00\x00\x00":  # BMP
        return True
    if h4 in (b"II*\x00", b"MM\x00*", b"IIRO", b"IIU\x00"):  # TIFF / DNG / ARW / CR2 / NEF / ORF / RW2
        return True
    if h4 == b"8BPS":  # PSD / PSB
        return True
    if h4 in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00") and ext in (".ico", ".cur"):
        return True
    # Video / Audio / HEIC / CR3 ISO BMFF & containers
    if n >= 12 and head[4:8] in _ISOBMFF_BOXES:
        return True
    if h4 == b"\x1a\x45\xdf\xa3":  # MKV / WebM (EBML)
        return True
    if n >= 12 and h4 == b"RIFF" and head[8:12] in (b"AVI ", b"WAVE"):  # AVI / WAV
        return True
    if h4 == b"FLV\x01":  # FLV
        return True
    if n >= 8 and head[:8] == b"\x30\x26\xb2\x75\x8e\x66\xcf\x11":  # ASF / WMV / WMA
        return True
    if h4 in (b"fLaC", b"OggS"):  # FLAC / OGG / Opus
        return True
    if n >= 12 and h4 == b"FORM" and head[8:12] in (b"AIFF", b"AIFC"):
        return True
    if (
        n >= 10
        and head[:3] == b"ID3"
        and head[3] < 0x10
        and head[4] < 0x10
        and (head[5] & 0x0F) == 0
        and all(b < 0x80 for b in head[6:10])
    ):  # MP3 ID3v2
        return True
    if head[0] == 0xFF and (head[1] & 0xE0) == 0xE0 and ext in (".mp3", ".aac"):
        return True
    if ext in (".mts", ".m2ts") and n >= 5 and (head[0] == 0x47 or head[4] == 0x47) and b"\x00" in head[:16]:
        return True
    # Fonts
    if h4 in (b"\x00\x01\x00\x00", b"ttcf", b"wOFF", b"wOF2"):
        return True
    if h4 in (b"OTTO", b"true") and ext in (".otf", ".ttf") and b"\x00" in head[:16]:
        return True
    # Archives, executables, SQLite DBs (non-OOXML ZIPs only)
    if h4 in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return True
    if n >= 6 and (head[:6] == b"7z\xbc\xaf\x27\x1c" or head[:6] == b"Rar!\x1a\x07" or head[:6] == b"\xfd7zXZ\x00"):
        return True
    if head[:2] == b"\x1f\x8b" or h4 == b"\x28\xb5\x2f\xfd":  # gzip / zstd
        return True
    if head[:3] == b"BZh" and 49 <= head[3] <= 57 and b"\x00" in head[:32]:  # bzip2
        return True
    if n >= 16 and head[:16] == b"SQLite format 3\x00":
        return True
    if head[:2] == b"MZ" and ext in (".exe", ".dll", ".pyd") and b"\x00" in head[:16]:
        return True
    if h4 in (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return True
    if n >= 12 and head[:7] == b"BLENDER" and b"\x00" in head[:32]:
        return True
    return False


def _detect_text_encoding(probe):
    """Return (encoding_mode, bom_skip_bytes) where encoding_mode is one of:
    'utf-32-le', 'utf-32-be', 'utf-16-le', 'utf-16-be', 'utf-8-or-cp950', or 'binary'."""
    if probe.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le", 4
    if probe.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be", 4
    if probe.startswith(b"\xff\xfe"):
        return "utf-16-le", 2
    if probe.startswith(b"\xfe\xff"):
        return "utf-16-be", 2
    if probe.startswith(b"\xef\xbb\xbf"):
        return "utf-8-or-cp950", 3

    n = len(probe)
    if n >= 8:
        q = max(1, n // 4)
        z0 = probe[0::4].count(0)
        z1 = probe[1::4].count(0)
        z2 = probe[2::4].count(0)
        z3 = probe[3::4].count(0)
        if z2 >= int(0.75 * q) and z3 >= int(0.75 * q) and z0 <= int(0.25 * q):
            return "utf-32-le", 0
        if z0 >= int(0.75 * q) and z1 >= int(0.75 * q) and z3 <= int(0.25 * q):
            return "utf-32-be", 0
        h = max(1, n // 2)
        odd_z = z1 + z3
        even_z = z0 + z2
        if odd_z >= max(2, int(0.10 * h)) and odd_z > even_z * 4:
            return "utf-16-le", 0
        if even_z >= max(2, int(0.10 * h)) and even_z > odd_z * 4:
            return "utf-16-be", 0
        tot_z = z0 + z1 + z2 + z3
        if tot_z > int(0.15 * n):
            return "binary", 0
        if n >= 256:
            ctrl_cnt = sum(1 for b in probe if b < 32 and b not in (9, 10, 12, 13, 27))
            if ctrl_cnt > int(0.05 * n):
                return "binary", 0
    elif n >= 4:
        h = n // 2
        odd_z = probe[1::2].count(0)
        even_z = probe[0::2].count(0)
        if odd_z >= 2 and odd_z >= int(0.25 * h) and even_z == 0:
            return "utf-16-le", 0
        if even_z >= 2 and even_z >= int(0.25 * h) and odd_z == 0:
            return "utf-16-be", 0
    return "utf-8-or-cp950", 0


def _decode_utf8_or_cp950_window(raw_win, is_first, is_last):
    """Yield 1 (valid UTF-8) or 2 (CP950/Big5 + UTF-8 fallback) decoded strings for a byte window."""
    s = 0
    e = len(raw_win)
    if not is_first:
        while s < min(3, e) and 0x80 <= raw_win[s] <= 0xBF:
            s += 1
    if not is_last and e - s >= 4:
        # Trim trailing incomplete UTF-8 multi-byte sequence (it will be covered by next chunk's overlap)
        for back in (1, 2, 3):
            b = raw_win[e - back]
            if b < 0x80:
                break
            if b >= 0xC0:
                need = 2 if b < 0xE0 else (3 if b < 0xF0 else 4)
                if back < need:
                    e -= back
                break
    sub = raw_win[s:e]
    if not sub:
        return ()
    try:
        return (sub.decode("utf-8"),)
    except UnicodeDecodeError:
        t_cp950 = raw_win.decode("cp950", "replace")
        t_utf8 = raw_win.decode("utf-8", "replace")
        return (t_cp950, t_utf8) if t_cp950 != t_utf8 else (t_cp950,)


def _scan_ooxml_zip_for_cred(file_path):
    """Stream-extract XML text inside OOXML/ODF Office containers (.docx/.docm/.dotx/.xlsx/.xlsm/.pptx/.pptm/etc.).
    Streams huge XML entries in 1 MB chunks up to cumulative _OOXML_MAX_TOTAL_BYTES instead of skipping >16 MB entries."""
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            total_read = 0
            entries_checked = 0
            for info in zf.infolist():
                if entries_checked >= _OOXML_MAX_ENTRIES or total_read >= _OOXML_MAX_TOTAL_BYTES:
                    break
                name_low = (info.filename or "").lower()
                if not (name_low.endswith(".xml") or name_low.endswith(".rels")):
                    continue
                if info.file_size <= 0:
                    continue
                entries_checked += 1
                pending = b""
                prev_joined_tail = ""
                prev_spaced_tail = ""
                with zf.open(info, "r") as ef:
                    while total_read < _OOXML_MAX_TOTAL_BYTES:
                        to_read = min(_OOXML_STREAM_CHUNK_BYTES, _OOXML_MAX_TOTAL_BYTES - total_read)
                        chunk = ef.read(to_read)
                        if not chunk:
                            if pending:
                                xml_str = pending.decode("utf-8", "replace")
                                xml_str = _OOXML_PARA_BREAK_RE.sub("\n", xml_str)
                                xml_str = _OOXML_TAB_BREAK_RE.sub("\t", xml_str)
                                pj = html.unescape(_OOXML_TAG_RE.sub("", xml_str))
                                if contains_hard_credential(prev_joined_tail + pj):
                                    return True
                                spaced = html.unescape(_OOXML_TAG_RE.sub(" ", xml_str))
                                if spaced != pj and contains_hard_credential(prev_spaced_tail + spaced):
                                    return True
                            break
                        total_read += len(chunk)
                        is_last = len(chunk) < to_read or total_read >= _OOXML_MAX_TOTAL_BYTES
                        buf = pending + chunk
                        pending = b""
                        if not is_last and len(buf) > 4096:
                            scan_from = len(buf) - 4096
                            lt = buf.rfind(b"<", scan_from)
                            gt = buf.rfind(b">", scan_from)
                            if lt > gt and lt > 0:
                                pending = buf[lt:]
                                buf = buf[:lt]
                            else:
                                for back in (1, 2, 3):
                                    b_val = buf[len(buf) - back]
                                    if b_val < 0x80:
                                        break
                                    if b_val >= 0xC0:
                                        need = 2 if b_val < 0xE0 else (3 if b_val < 0xF0 else 4)
                                        if back < need:
                                            pending = buf[len(buf) - back :]
                                            buf = buf[: len(buf) - back]
                                        break
                        if not buf:
                            continue
                        xml_str = buf.decode("utf-8", "replace")
                        xml_str = _OOXML_PARA_BREAK_RE.sub("\n", xml_str)
                        xml_str = _OOXML_TAB_BREAK_RE.sub("\t", xml_str)
                        plain_joined = html.unescape(_OOXML_TAG_RE.sub("", xml_str))
                        if contains_hard_credential(prev_joined_tail + plain_joined):
                            return True
                        plain_spaced = html.unescape(_OOXML_TAG_RE.sub(" ", xml_str))
                        if plain_spaced != plain_joined and contains_hard_credential(prev_spaced_tail + plain_spaced):
                            return True
                        prev_joined_tail = plain_joined[-1024:]
                        prev_spaced_tail = plain_spaced[-1024:]
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, zlib.error):
        return False
    return False


def _decode_pdf_bytes_piece(raw_piece):
    if not raw_piece:
        return ""
    if raw_piece.startswith(b"\xfe\xff"):
        return raw_piece[2:].decode("utf-16-be", "ignore")
    if raw_piece.startswith(b"\xff\xfe"):
        return raw_piece[2:].decode("utf-16-le", "ignore")
    if len(raw_piece) >= 6 and len(raw_piece) % 2 == 0 and raw_piece[0::2].count(0) >= len(raw_piece) // 3:
        return raw_piece.decode("utf-16-be", "ignore")
    try:
        return raw_piece.decode("utf-8")
    except UnicodeDecodeError:
        return raw_piece.decode("cp950", "ignore")


def _extract_pdf_stream_text(data):
    """Extract readable text from a PDF content/object stream (parenthesized literals, TJ arrays, and hex strings)."""
    out = []
    n = len(data)
    i = 0
    in_array = False
    while i < n:
        ch = data[i]
        if ch == 0x5B:  # '['
            in_array = True
            i += 1
        elif ch == 0x5D:  # ']'
            in_array = False
            out.append(" ")
            i += 1
        elif ch == 0x28:  # '(' PDF literal string
            i += 1
            depth = 1
            buf = bytearray()
            while i < n and depth > 0:
                b = data[i]
                if b == 0x5C:  # '\\'
                    i += 1
                    if i >= n:
                        break
                    esc = data[i]
                    if esc == 0x6E:
                        buf.append(0x0A)
                        i += 1
                    elif esc == 0x72:
                        buf.append(0x0D)
                        i += 1
                    elif esc == 0x74:
                        buf.append(0x09)
                        i += 1
                    elif esc in (0x62, 0x66):
                        buf.append(0x20)
                        i += 1
                    elif esc in (0x0A, 0x0D):
                        if esc == 0x0D and i + 1 < n and data[i + 1] == 0x0A:
                            i += 2
                        else:
                            i += 1
                    elif 0x30 <= esc <= 0x37:
                        oct_s = bytes([esc])
                        i += 1
                        for _ in range(2):
                            if i < n and 0x30 <= data[i] <= 0x37:
                                oct_s += bytes([data[i]])
                                i += 1
                            else:
                                break
                        buf.append(int(oct_s, 8) & 0xFF)
                    else:
                        buf.append(esc)
                        i += 1
                elif b == 0x28:
                    depth += 1
                    buf.append(b)
                    i += 1
                elif b == 0x29:
                    depth -= 1
                    if depth > 0:
                        buf.append(b)
                    i += 1
                else:
                    buf.append(b)
                    i += 1
            piece = _decode_pdf_bytes_piece(bytes(buf))
            if piece:
                out.append(piece)
                if not in_array:
                    out.append("\n")
        elif ch == 0x3C and i + 1 < n and data[i + 1] != 0x3C:  # '<hex>' (not '<<')
            end_gt = data.find(b">", i + 1, min(n, i + 4096))
            if end_gt != -1:
                hex_body = re.sub(rb"\s+", b"", data[i + 1 : end_gt])
                if len(hex_body) >= 8 and re.fullmatch(rb"[0-9A-Fa-f]+", hex_body):
                    if len(hex_body) % 2 == 1:
                        hex_body += b"0"
                    try:
                        hb = bytes.fromhex(hex_body.decode("ascii"))
                        piece = _decode_pdf_bytes_piece(hb)
                        if piece:
                            out.append(piece)
                            if not in_array:
                                out.append("\n")
                    except ValueError:
                        pass
                i = end_gt + 1
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def _get_pdf_fitz():
    """Lazy optional PyMuPDF (fitz) loader; silently returns None on stdlib-only remote hosts."""
    global _FITZ_MOD, _FITZ_CHECKED
    if _FITZ_CHECKED:
        return _FITZ_MOD
    _FITZ_CHECKED = True
    try:
        try:
            import pymupdf as _fm  # type: ignore
        except ImportError:
            import fitz as _fm  # type: ignore
        try:
            _fm.TOOLS.mupdf_display_errors(False)
        except Exception:
            pass
        _FITZ_MOD = _fm
    except Exception:
        _FITZ_MOD = None
    return _FITZ_MOD


def _hex_to_utf16be_str(hex_bytes):
    hs = hex_bytes.decode("ascii", "ignore")
    if len(hs) % 2 == 1:
        hs = "0" + hs
    raw = bytes.fromhex(hs)
    if len(raw) % 2 == 1:
        raw = b"\x00" + raw
    return raw.decode("utf-16-be", "ignore")


def _parse_pdf_tounicode_cmap(data):
    """Parse PDF /ToUnicode CMap beginbfchar & beginbfrange mappings -> {(byte_width, glyph_id): unicode_str}."""
    cmap = {}
    for bm in _PDF_BFCHAR_BLOCK_RE.finditer(data):
        for pm in _PDF_BFCHAR_PAIR_RE.finditer(bm.group(1)):
            sh, dh = pm.group(1), pm.group(2)
            w = max(1, (len(sh) + 1) // 2)
            val = _hex_to_utf16be_str(dh)
            if val:
                cmap[(w, int(sh, 16))] = val
    for rm in _PDF_BFRANGE_BLOCK_RE.finditer(data):
        for im in _PDF_BFRANGE_ITEM_RE.finditer(rm.group(1)):
            sh, eh, dh, arr = im.group(1), im.group(2), im.group(3), im.group(4)
            w = max(1, (len(sh) + 1) // 2)
            s_id, e_id = int(sh, 16), int(eh, 16)
            if e_id < s_id:
                continue
            span = min(e_id - s_id, 4096)
            if dh is not None:
                d_val = int(dh, 16)
                d_bytes_len = max(2, ((len(dh) + 3) // 4) * 2)
                for off in range(span + 1):
                    try:
                        u_str = (d_val + off).to_bytes(d_bytes_len, "big").decode("utf-16-be", "ignore")
                    except OverflowError:
                        break
                    if u_str:
                        cmap[(w, s_id + off)] = u_str
            elif arr is not None:
                for off, am in enumerate(re.finditer(rb"<([0-9A-Fa-f]+)>", arr)):
                    if off > span:
                        break
                    u_str = _hex_to_utf16be_str(am.group(1))
                    if u_str:
                        cmap[(w, s_id + off)] = u_str
    return cmap


def _decode_pdf_stream_with_cmap(data, cmap):
    """Translate <hex> glyph runs (1-byte or 2-byte CIDs) in a PDF content stream using a parsed /ToUnicode CMap."""
    if not cmap:
        return ""
    has_w2 = any(k[0] == 2 for k in cmap)
    has_w1 = any(k[0] == 1 for k in cmap)
    out = []
    for hm in _PDF_ANY_HEX_TOKEN_RE.finditer(data):
        hb = re.sub(rb"\s+", b"", hm.group(1))
        if not hb or len(hb) % 2 != 0:
            continue
        raw = bytes.fromhex(hb.decode("ascii"))
        pieces = []
        if has_w2 and len(raw) >= 2 and len(raw) % 2 == 0:
            hits2 = 0
            tmp2 = []
            for idx in range(0, len(raw), 2):
                gid = (raw[idx] << 8) | raw[idx + 1]
                ch = cmap.get((2, gid))
                if ch is not None:
                    hits2 += 1
                    tmp2.append(ch)
            if hits2 > 0 and hits2 * 2 >= (len(raw) // 2):
                pieces = tmp2
        if not pieces and has_w1:
            hits1 = 0
            tmp1 = []
            for b_val in raw:
                ch = cmap.get((1, b_val))
                if ch is not None:
                    hits1 += 1
                    tmp1.append(ch)
            if hits1 > 0 and hits1 * 2 >= len(raw):
                pieces = tmp1
        if pieces:
            out.append("".join(pieces))
    return "".join(out)


def _decompress_pdf_flate(comp_bytes, max_len):
    if not comp_bytes or max_len <= 0:
        return b""
    trimmed = comp_bytes.strip(b"\r\n")
    for candidate in (comp_bytes, trimmed):
        if not candidate:
            continue
        for wbits in (15, -15):
            try:
                dobj = zlib.decompressobj(wbits)
                return dobj.decompress(candidate, max_len)
            except zlib.error:
                continue
    return b""


_PDF_RAWDICT_HINTS = (
    "密碼", "帳密", "通行碼", "pass", "pwd", "pin", "token", "secret",
    "key", "auth", "bearer", "://", "begin", "curl", "cfoat_", "cfut_",
    "aiza", "akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xox", "r8_", "sk-", "eyj",
)


def _extract_pdf_page_rawdict_text(page):
    """Coordinate-aware per-character PDF text extraction: inserts a space when adjacent glyph gap > 0.15 * font_size."""
    pdict = page.get_text("rawdict") or {}
    glyphs = []
    for blk in pdict.get("blocks") or ():
        for ln in blk.get("lines") or ():
            for sp in ln.get("spans") or ():
                fsize = float(sp.get("size") or 10.0)
                if fsize <= 0:
                    fsize = 10.0
                for ch_obj in sp.get("chars") or ():
                    c = ch_obj.get("c") or ""
                    if not c or c in ("\r", "\n"):
                        continue
                    bbox = ch_obj.get("bbox")
                    if not bbox or len(bbox) < 4:
                        continue
                    x0, y0, x1, y1 = float(bbox[0]), float(bbox[1]), float(bbox[2]), float(bbox[3])
                    ymid = (y0 + y1) * 0.5
                    glyphs.append((ymid, x0, x1, fsize, c))
    if not glyphs:
        return ""
    # Cluster glyphs into visual rows by vertical midpoint, then sort left-to-right within each row
    glyphs.sort(key=lambda g: g[0])
    rows = []
    cur_row = [glyphs[0]]
    cur_y = glyphs[0][0]
    cur_tol = max(3.0, glyphs[0][3] * 0.45)
    for g in glyphs[1:]:
        if abs(g[0] - cur_y) <= cur_tol:
            cur_row.append(g)
        else:
            rows.append(cur_row)
            cur_row = [g]
            cur_y = g[0]
            cur_tol = max(3.0, g[3] * 0.45)
    rows.append(cur_row)

    lines_out = []
    for row in rows:
        row.sort(key=lambda g: g[1])
        buf = []
        prev_x1 = None
        prev_fs = 10.0
        prev_cjk = False
        for _ym, x0, x1, fs, c in row:
            is_cjk = "\u4e00" <= c <= "\u9fff"
            if prev_x1 is not None:
                gap = x0 - prev_x1
                factor = 0.05 if (is_cjk != prev_cjk) else 0.15
                thresh = min(fs, prev_fs) * factor
                if gap > thresh and (not buf or buf[-1] != " ") and c != " ":
                    buf.append(" ")
            buf.append(c)
            if x1 > (prev_x1 if prev_x1 is not None else -1e9):
                prev_x1 = x1
            prev_fs = fs
            prev_cjk = is_cjk
        line_s = "".join(buf).strip()
        if line_s:
            lines_out.append(line_s)
    return "\n".join(lines_out)


def _scan_pdf_for_cred(fh, file_size, file_path=None):
    """Scan PDF via PyMuPDF (fitz) first when available (resolves embedded TrueType/CID fonts up to 50 pages / 4 MB),
    plus fallback/supplemental raw, /FlateDecode, and /ToUnicode CMap stream extraction."""
    fitz_mod = _get_pdf_fitz()
    fitz_complete_large = False
    if fitz_mod is not None and file_path and file_size <= 64 * 1024 * 1024:
        doc = None
        try:
            doc = fitz_mod.open(file_path)
            if not doc.needs_pass:
                meta = doc.metadata or {}
                meta_txt = "\n".join(str(v) for v in meta.values() if v)
                if meta_txt and contains_hard_credential(meta_txt):
                    return True
                page_cnt = len(doc)
                max_p = min(page_cnt, _PDF_FITZ_MAX_PAGES)
                chars_read = 0
                prev_tail = ""
                for pno in range(max_p):
                    page = doc[pno]
                    ptxt = page.get_text("text") or ""
                    if ptxt:
                        if contains_hard_credential(prev_tail + ptxt):
                            return True
                        prev_tail = ptxt[-256:]
                        chars_read += len(ptxt)
                        ptxt_low = ptxt.lower()
                        if any(h in ptxt_low for h in _PDF_RAWDICT_HINTS):
                            try:
                                coord_txt = _extract_pdf_page_rawdict_text(page)
                                if coord_txt and coord_txt != ptxt and contains_hard_credential(coord_txt):
                                    return True
                            except Exception:
                                pass
                    if chars_read >= _PDF_FITZ_MAX_CHARS:
                        break
                if 0 < page_cnt <= _PDF_FITZ_MAX_PAGES and chars_read < _PDF_FITZ_MAX_CHARS and file_size > 2 * 1024 * 1024:
                    fitz_complete_large = True
        except Exception:
            fitz_complete_large = False
        finally:
            if doc is not None:
                try:
                    doc.close()
                except Exception:
                    pass

    fh.seek(0)
    if fitz_complete_large:
        # Still inspect leading 256 KB raw header/XMP metadata even on large fitz-scanned PDFs
        head_raw = fh.read(_FILE_SCAN_CHUNK_BYTES)
        return bool(head_raw and contains_hard_credential(head_raw.decode("utf-8", "ignore")))

    raw_pdf = fh.read(min(file_size, _PDF_MAX_RAW_READ_BYTES))
    if not raw_pdf:
        return False

    # 1. Scan uncompressed plain/XMP/annotation text in raw PDF buffer (in 256 KB windows)
    raw_len = len(raw_pdf)
    pos_w = 0
    while pos_w < min(raw_len, 2 * 1024 * 1024):
        win_b = raw_pdf[pos_w : pos_w + _FILE_SCAN_CHUNK_BYTES]
        if contains_hard_credential(win_b.decode("utf-8", "ignore")):
            return True
        pos_w += _FILE_SCAN_CHUNK_BYTES - _FILE_SCAN_OVERLAP_BYTES

    # 2. Decompress /FlateDecode streams (skipping /Subtype /Image binary streams) + collect /ToUnicode CMaps
    total_decomp = 0
    streams_checked = 0
    search_pos = 0
    cmaps = []
    hex_streams = []
    for m in _PDF_STREAM_START_RE.finditer(raw_pdf):
        if streams_checked >= _PDF_MAX_STREAMS or total_decomp >= _PDF_MAX_DECOMP_BYTES:
            break
        s_start = m.start()
        if s_start < search_pos:
            continue
        data_start = m.end()
        end_pos = raw_pdf.find(b"endstream", data_start)
        if end_pos == -1:
            break
        search_pos = end_pos + 9
        dict_slice = raw_pdf[max(0, s_start - 512) : s_start]
        if _PDF_IMAGE_OR_XREF_DICT_RE.search(dict_slice):
            continue
        comp_slice = raw_pdf[data_start:end_pos]
        if comp_slice.endswith(b"\r\n"):
            comp_slice = comp_slice[:-2]
        elif comp_slice.endswith(b"\n") or comp_slice.endswith(b"\r"):
            comp_slice = comp_slice[:-1]
        if not comp_slice:
            continue
        is_flate = (b"FlateDecode" in dict_slice) or (b"/Fl" in dict_slice)
        rem_budget = _PDF_MAX_DECOMP_BYTES - total_decomp
        if is_flate or (len(comp_slice) >= 2 and comp_slice[0] == 0x78):
            streams_checked += 1
            decomp = _decompress_pdf_flate(comp_slice, rem_budget)
            if not decomp:
                continue
            total_decomp += len(decomp)
            if b"beginbfchar" in decomp or b"beginbfrange" in decomp:
                cm = _parse_pdf_tounicode_cmap(decomp)
                if cm and len(cmaps) < 16:
                    cmaps.append(cm)
                continue
            extracted = _extract_pdf_stream_text(decomp)
            if extracted and contains_hard_credential(extracted):
                return True
            raw_dec = decomp.decode("utf-8", "ignore")
            if raw_dec and contains_hard_credential(raw_dec):
                return True
            if b"<" in decomp and b">" in decomp and len(hex_streams) < 64:
                hex_streams.append(decomp)
        else:
            if b"beginbfchar" in comp_slice or b"beginbfrange" in comp_slice:
                cm = _parse_pdf_tounicode_cmap(comp_slice)
                if cm and len(cmaps) < 16:
                    cmaps.append(cm)
                continue
            if b"<" in comp_slice and b">" in comp_slice and len(hex_streams) < 64 and len(comp_slice) <= rem_budget:
                hex_streams.append(comp_slice)
            if s_start >= 2 * 1024 * 1024 and len(comp_slice) <= rem_budget:
                streams_checked += 1
                extracted = _extract_pdf_stream_text(comp_slice)
                if extracted and contains_hard_credential(extracted):
                    return True

    # 3. Apply collected /ToUnicode CMap(s) to hex glyph streams (pure-stdlib TrueType/CID fallback)
    if cmaps and hex_streams:
        merged_cmap = {}
        for cm in cmaps:
            merged_cmap.update(cm)
        candidates = cmaps + ([merged_cmap] if len(cmaps) > 1 else [])
        for hs in hex_streams:
            for cm in candidates:
                cmap_txt = _decode_pdf_stream_with_cmap(hs, cm)
                if cmap_txt and contains_hard_credential(cmap_txt):
                    return True
    return False


def _scan_file_hard_credential_uncached(file_path, file_size):
    ext = os.path.splitext(file_path or "")[1].lower()
    try:
        with open(file_path, "rb") as fh:
            head = fh.read(32)
            if not head:
                return False
            if ext in _OOXML_CRED_SCAN_EXT and head[:4] == b"PK\x03\x04":
                return _scan_ooxml_zip_for_cred(file_path)
            if b"%PDF-" in head[:16]:
                return _scan_pdf_for_cred(fh, file_size, file_path=file_path)
            if _is_verified_non_text_binary(head, ext):
                return False

            fh.seek(0)
            probe = fh.read(4096)
            enc_mode, bom_skip = _detect_text_encoding(probe)

            # Legacy OLE2 .doc / .xls / .ppt container: scan embedded UTF-16LE + CP950 text streams up to 16 MB
            if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                if file_size > _OOXML_MAX_TOTAL_BYTES:
                    return False
                fh.seek(0)
                ole_raw = fh.read(_OOXML_MAX_TOTAL_BYTES)
                t16 = re.sub(r"[^\x09\x0a\x0d\x20-\x7e\u3000-\u9fff\uff00-\uffef]+", " ", ole_raw.decode("utf-16-le", "ignore"))
                if contains_hard_credential(t16):
                    return True
                t950 = re.sub(r"[^\x09\x0a\x0d\x20-\x7e\u3000-\u9fff\uff00-\uffef]+", " ", ole_raw.decode("cp950", "ignore"))
                return contains_hard_credential(t950)

            if enc_mode == "binary":
                # Unknown binary file: still inspect leading 256 KB as Latin-1/UTF-8 ASCII strings before skipping huge tail
                fh.seek(0)
                b_head = fh.read(_FILE_SCAN_CHUNK_BYTES)
                return contains_hard_credential(b_head.decode("utf-8", "ignore"))

            stride = 4 if enc_mode.startswith("utf-32") else (2 if enc_mode.startswith("utf-16") else 1)
            fh.seek(bom_skip)
            tail = b""
            is_first = True
            while True:
                buf = fh.read(_FILE_SCAN_CHUNK_BYTES)
                if not buf:
                    break
                is_last = len(buf) < _FILE_SCAN_CHUNK_BYTES
                raw_win = tail + buf
                if stride > 1:
                    rem = len(raw_win) % stride
                    dec_bytes = raw_win[: len(raw_win) - rem] if rem else raw_win
                    if dec_bytes:
                        txt = dec_bytes.decode(enc_mode, "replace")
                        if is_first and txt.startswith("\ufeff"):
                            txt = txt[1:]
                        if contains_hard_credential(txt):
                            return True
                else:
                    for txt in _decode_utf8_or_cp950_window(raw_win, is_first, is_last):
                        if is_first and txt.startswith("\ufeff"):
                            txt = txt[1:]
                        if contains_hard_credential(txt):
                            return True
                if is_last:
                    break
                tail = raw_win[-_FILE_SCAN_OVERLAP_BYTES:]
                is_first = False
    except OSError:
        return False
    return False




def file_contains_hard_credential(file_path, max_bytes=0):
    """Full-file overlapping chunk scan (with magic-byte check, multi-encoding, OOXML XML scan, and thread-safe LRU cache)."""
    if not file_path:
        return False
    try:
        st = os.stat(file_path)
    except OSError:
        return False
    if st.st_size <= 0:
        return False
    norm_p = os.path.normcase(os.path.abspath(str(file_path)))
    cache_key = (norm_p, st.st_size, st.st_mtime_ns)
    with _FILE_CRED_CACHE_LOCK:
        cached = _FILE_CRED_CACHE.get(cache_key)
        if cached is not None:
            _FILE_CRED_CACHE.move_to_end(cache_key)
            return cached

    result = _scan_file_hard_credential_uncached(file_path, st.st_size)

    with _FILE_CRED_CACHE_LOCK:
        _FILE_CRED_CACHE[cache_key] = result
        _FILE_CRED_CACHE.move_to_end(cache_key)
        _FILE_CRED_BY_PATH[norm_p] = (st.st_size, st.st_mtime_ns, result)
        while len(_FILE_CRED_CACHE) > _FILE_CRED_CACHE_MAX:
            old_k, _ = _FILE_CRED_CACHE.popitem(last=False)
            cur = _FILE_CRED_BY_PATH.get(old_k[0])
            if cur is not None and cur[0] == old_k[1] and cur[1] == old_k[2]:
                _FILE_CRED_BY_PATH.pop(old_k[0], None)
    return result


def category_of(ext):
    ext = (ext or "").lower()
    if ext in PROJECT_EXT and ext != ".psd":
        return "project_file"
    if ext in IMAGE_EXT:
        return "image"
    if ext in VIDEO_EXT:
        return "video"
    if ext in AUDIO_EXT:
        return "audio"
    if ext in DOC_EXT:
        return "document"
    if ext in ARCHIVE_EXT:
        return "archive"
    return "other"


# ---------------------------------------------------------------------------
# CJK-aware tokenising for FTS5 (unicode61): CJK runs become overlapping bigrams + last single char,
# so phrase queries behave like substring search for any length (1-char via prefix).
# ---------------------------------------------------------------------------
_CJK = r"\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af"
_RUN = re.compile(r"([%s]+)|([0-9]+)|([^\W\d_%s]+)" % (_CJK, _CJK))


def norm(text):
    return unicodedata.normalize("NFKC", text or "").replace("臺", "台").lower()


def tokenize(text):
    out = []
    for cjk, num, word in _RUN.findall(norm(text)):
        if cjk:
            out.extend(cjk[i:i + 2] for i in range(len(cjk) - 1))
            out.append(cjk[-1])
        else:
            out.append(num or word)
    return " ".join(out)


def fts_phrase(term):
    """FTS5 expression that behaves like substring match for one user term."""
    parts = []
    for cjk, num, word in _RUN.findall(norm(term)):
        if cjk:
            if len(cjk) == 1:
                parts.append('"%s"*' % cjk)
            else:
                parts.append('"%s"' % " ".join(cjk[i:i + 2] for i in range(len(cjk) - 1)))
        elif num:
            parts.append('"%s"' % num)
        else:
            # Avoid 1-char ASCII prefix wildcard (e.g. "c"* matching hundreds of thousands of drive paths)
            parts.append('"%s"' % word if len(word) == 1 else '"%s"*' % word)
    return " AND ".join(parts)


# ---------------------------------------------------------------------------
# Years
# ---------------------------------------------------------------------------
_RANGE = re.compile(r"(19|20)\d{2}\s*[-~–]\s*((19|20)\d{2}|\d{4}(?!\d))")
_AD_SEG = re.compile(r"(?<!\d)(199[89]|20[0-3]\d)(?=$|[^\d]|(0[1-9]|1[0-2])([0-3]\d)?(?!\d))")
_ROC_SEG = re.compile(r"^(?:民國)?(9\d|10\d|11\d)(?:年|(?=(0[1-9]|1[0-2])[0-3]\d(?!\d))|(?=[._](0[1-9]|1[0-2])(?!\d)))")
_MONTH_AFTER = re.compile(r"(?:年|[._\-]|)\s*(0[1-9]|1[0-2]|[1-9](?=月))")
_NAME_DATE = re.compile(r"(?<!\d)(20[0-3]\d)[._\-]?(0[1-9]|1[0-2])[._\-]?(0[1-9]|[12]\d|3[01])(?!\d)")


def valid_year(y):
    return 1998 <= y <= NOW_YEAR


def year_month_from_segment(seg):
    """(year, month|None) named by one folder segment; ranges like 2005-2026 are ignored."""
    if _RANGE.search(seg):
        return None
    m = _ROC_SEG.match(seg)
    if m:
        y = 1911 + int(m.group(1))
    else:
        m = _AD_SEG.search(seg)
        if not m:
            return None
        y = int(m.group(1))
    if not valid_year(y):
        return None
    mm = _MONTH_AFTER.match(seg[m.end():])
    return y, (int(mm.group(1)) if mm else None)


# ---------------------------------------------------------------------------
# Topic facets: (facet, query words, path keywords, extra search synonyms)
# ---------------------------------------------------------------------------
FACETS = {
    "aerial": {
        "zh": ["空拍", "航拍", "無人機", "drone", "aerial"],
        "path": r"空拍|航拍|無人機|(?<![a-z])(drone|aerial|mavic|phantom|inspire)|(?<![a-z])dji(?![a-z])",
        "labels": ["aerial drone view"],
    },
    "beach": {"zh": ["海邊", "海灘", "沙灘", "海景", "beach", "ocean"], "path": r"海邊|海灘|沙灘|海景|beach", "labels": ["beach or ocean"]},
    "harbor": {"zh": ["港口", "渡輪", "船", "harbor"], "path": r"港口|漁港|渡輪|(?<![a-z])harbou?r", "labels": ["boat ferry or harbor"]},
    "temple": {"zh": ["廟會", "陣頭", "遶境", "繞境", "寺廟", "temple"], "path": r"廟會|陣頭|遶境|繞境|進香|temple", "labels": ["temple festival parade", "temple or shrine", "traditional procession", "religious ceremony"]},
    "wedding": {"zh": ["婚禮", "喜宴", "婚紗", "wedding"], "path": r"婚禮|喜宴|婚紗|迎娶|wedding", "labels": ["wedding or funeral ceremony"]},
    "fireworks": {"zh": ["煙火", "fireworks"], "path": r"煙火|firework", "labels": ["fireworks or bright lights"]},
    "concert": {"zh": ["演唱會", "音樂會", "concert"], "path": r"演唱會|音樂會|concert", "labels": ["concert or live show", "stage performance"]},
    "portrait": {"zh": ["人像", "肖像", "portrait"], "path": r"人像|肖像|portrait", "labels": ["portrait"]},
    "night": {"zh": ["夜景", "夜拍", "night"], "path": r"夜景|夜拍|(?<![a-z])night(?![a-z])", "labels": ["night scene", "night city view"]},
    "group": {"zh": ["合照", "團體照", "大合照", "group photo"], "path": r"合照|團體照", "labels": ["group photo"]},
    "speech": {"zh": ["演講", "講座", "舞台", "記者會", "speech"], "path": r"演講|講座|記者會|speech", "labels": ["speech or presentation", "stage performance", "conference or seminar", "indoor meeting"]},
    "food": {"zh": ["美食", "料理", "食物", "food"], "path": r"美食|料理|food", "labels": ["food or dining"]},
    "mountain": {"zh": ["山林", "山景", "風景", "mountain"], "path": r"山林|山景|mountain", "labels": ["mountain forest or landscape"]},
    "building": {"zh": ["建築", "建物", "街景", "architecture"], "path": r"建築|建物|architecture", "labels": ["building architecture", "city street"]},
    "cat": {"zh": ["貓", "貓咪", "cat"], "path": r"貓|(?<![a-z])cats?(?![a-z])", "labels": ["cat"]},
    "dog": {"zh": ["狗", "狗狗", "dog"], "path": r"狗|(?<![a-z])dogs?(?![a-z])", "labels": ["dog"]},
}
FACET_PATH_RE = {k: re.compile(v["path"], re.I) for k, v in FACETS.items()}
