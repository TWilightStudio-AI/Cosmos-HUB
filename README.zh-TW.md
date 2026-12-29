[English](README.md) | 繁體中文

# Cosmos-HUB

## Why & Highlights ／ 推廣重點

**Cosmos-HUB：天地萬物秒搜中樞。**
**Cosmos-HUB: one instant search hub for everything you have stored.**

**「那個檔案在哪顆硬碟？」就算硬碟收在櫃子裡，也能從本機索引秒查。**
**"Which drive was that on?" Answered from one local index, even when the drive is sitting on a shelf.**

| 繁體中文 | English |
|---|---|
| 一個 SQLite FTS5 索引收齊所有硬碟與主機，拔下來的冷儲存硬碟也查得到 | One SQLite FTS5 index for every disk and machine, including unplugged cold storage |
| 聽得懂口語年份：「2022 aerial」、「111年12月 空拍」都通 | Understands both AD and ROC calendar years |
| 跨碟重複副本自動收摺成一筆（Union-Find） | Copies across disks fold into one result |
| 手機可安裝的網頁介面、WebP 縮圖、影片可拖曳播放（HTTP 206） | Installable web UI, WebP thumbnails, seekable video |
| 兩個唯讀 MCP Server，讓 AI 助理查硬碟、讀 Obsidian 筆記 | Two read-only MCP servers for your AI agent |
| 憑證類檔案一律 403，預設只綁 127.0.0.1 | Credential files answer 403; loopback only by default |

不上雲、不回傳任何資料、沒有必裝相依套件（要縮圖才需要 Pillow）。

## 30 秒上手 Demo

需要 Python 3.10 以上，且 SQLite 含 FTS5（python.org 官方版本已內建）。

```sh
git clone https://github.com/TWilightStudio-AI/Cosmos-HUB.git
cd Cosmos-HUB
pip install -e ".[thumbs]"
python scripts/seed_demo.py ./cosmoshub-demo
cosmos-hub --config ./cosmoshub-demo/config.json search "111年12月 空拍"
cosmos-hub --config ./cosmoshub-demo/config.json serve      # http://127.0.0.1:8765/
```

Demo 會建立三台虛構主機與一顆離線冷碟的假檔案、一套範例 Obsidian 筆記庫，以及做好的索引。
搜尋 `aerial_coast_001` 可看到兩份副本收成一筆；搜尋 `demo.env` 可看到被保護的項目。
Demo 裡的 `render-node-01` 當作已掛載在中樞主機上，才能直接掃描。

## 用在自己的硬碟

```sh
cp config.example.json config.json        # 改 disks、vault_path、backup_dir
cosmos-hub --config config.json scan

# 在另一台機器，或準備收起來的硬碟上：
cosmos-hub export /path/to/disk shelf.jsonl --disk-id cold-a --label "cold-archive-bay-A" --machine cold-archive-bay-A
cosmos-hub --config config.json import shelf.jsonl       # 若該碟保持掛載，加上 --online
```

`scan` 與 `import` 會整批取代該硬碟原本的索引內容。
環境變數優先於設定檔：`COSMOSHUB_CONFIG`、`COSMOSHUB_DB`、`COSMOSHUB_HOST`、`COSMOSHUB_PORT`、`COSMOSHUB_MACHINE`、
`COSMOSHUB_ALLOWED_HOSTS`、`COSMOSHUB_ALLOWED_NETS`、`COSMOSHUB_VAULT`、`COSMOSHUB_BACKUP_DIR`。

## MCP Server 設定

```json
{
  "mcpServers": {
    "cosmoshub-search": { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "mcp"] },
    "cosmoshub-vault":  { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "notes-mcp"] }
  }
}
```

| Server | 工具 |
|---|---|
| `cosmoshub-search` | `cosmoshub_status`、`cosmoshub_list_disks`、`cosmoshub_search_files`、`cosmoshub_search_folders` |
| `cosmoshub-vault` | `vault_list`、`vault_search`、`vault_read` |

## 筆記庫結構與備份

`examples/demo_vault/` 是一套可直接照抄的雙向連結知識庫：`00_home`、`10_projects`、`20_machines`、`30_disks`、
`40_assets`，以及 `60_roles`（給 AI Agent 的兩層職掌記憶樹：先讀索引，再讀需要的那一則職掌）。

```sh
cosmos-hub --config config.json backup                                  # ZIP 加 SHA-256 清單，寫完即驗證
cosmos-hub verify-backup backups/vault-XXXX.zip --restore-to ./restored  # 還原到空資料夾
```

## 架構

```
硬碟／匯出清單 --> 索引器 --> SQLite FTS5 --> 搜尋引擎 --> CLI、HTTP + PWA、搜尋 MCP
                                                 media.py 是讀取檔案內容的唯一入口
Obsidian 筆記庫 --> 唯讀筆記 MCP、可驗證備份
```

## 403 安全邊界

- 檔名或資料夾屬於憑證類（`.ssh`、`secrets`、`.env`、`*.pem`、`vault.dat`、`*.kdbx`、鑰匙圈、瀏覽器設定檔等）一律不建索引。
  資料夾名稱剛好叫 `vault` 也會被當成密鑰庫略過。
- 內容看起來像金鑰或密碼的文字不會寫進索引，該檔案讀取時回 403。
- 可讀的根目錄只認設定檔，不認資料庫內容。路徑穿越、捷徑連結、reparse point、替代資料流一律拒絕；
  整顆磁碟機或整個使用者家目錄不能當串流根目錄。敏感路徑規則套用在你指定根目錄「以下」的路徑。
- 伺服器只收 GET 與 HEAD、檢查 `Host` 標頭；沒設定 `allowed_nets` 就拒絕綁定到本機以外。
- **本工具沒有登入機制。** `allowed_nets` 範圍內的任何人都能搜尋並讀取已索引的檔案，請勿暴露到網際網路。
- 可搜內文的格式：`.txt .md .srt .vtt .ass .csv .html .htm .json .xml .docx .xlsx .pptx`；其他檔案（PDF、影音、圖片）
  以檔名、路徑、年份與主題搜尋。
- 中文的密碼欄位標籤只辨識正體中文寫法（英文標籤照常辨識）。
- 以樣式偵測密鑰只是保險，不是保證；真正的密鑰請勿放在被索引的資料夾。

## 測試

```sh
pip install -e ".[test]"
python -m pytest
```

## 授權

MIT。Copyright (c) 2026 TWilight Studio。
