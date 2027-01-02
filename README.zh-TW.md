[English](README.md) | 繁體中文

# Obsidian-Cosmos-HUB

> **用 Obsidian 知識庫記住專案、電腦和硬碟，再加上全硬碟秒搜，連收在櫃子裡的硬碟也查得到。**

**TWilight Studio 的雙旗艦中樞（Cosmos Dual-Flagship Hubs）：**

| 中樞 | 定位 |
|---|---|
| **Obsidian-Cosmos-HUB**（本倉） | 留在本機的大腦：用 Obsidian 知識庫記住專案、電腦、硬碟和 AI 代理的職掌，每個檔案毫秒查到 |
| [**Google-Cosmos-HUB**](https://github.com/TWilightStudio-AI/Google-Cosmos-HUB) | 向外延伸的手腳：讓代理調度 Google 網頁 AI、Google Colab 算力與 macOS Gemini 應用程式 |

## Obsidian 知識庫

把 [`examples/demo_vault`](examples/demo_vault) 複製一份，在 [Obsidian](https://obsidian.md) 選「開啟資料夾為儲存庫」（Open folder as vault）打開，再把範例筆記換成你自己的。下圖的線就是筆記之間的連結：

```mermaid
flowchart LR
    home["00_home<br/>首頁"]
    projects["10_projects<br/>一個專案一則"]
    machines["20_machines<br/>一台電腦一則"]
    disks["30_disks<br/>一顆硬碟一則"]
    assets["40_assets<br/>素材的每份副本在哪"]
    roles["60_roles<br/>每個 AI 代理負責什麼"]
    home --- roles
    home --- projects
    home --- machines
    home --- disks
    home --- assets
    projects --- machines
    projects --- assets
    machines --- assets
    disks --- assets
```

| 資料夾 | 放什麼 |
|---|---|
| `00_home` | 首頁，連到每一區 |
| `10_projects` | 一個專案一則：放在哪台電腦、用了哪些素材 |
| `20_machines` | 一台電腦一則，以及上面有哪些專案 |
| `30_disks` | 一顆硬碟一則。名稱和硬碟外殼貼的標籤寫成一樣，就知道該插哪一顆 |
| `40_assets` | 每份素材副本分別放在哪裡 |
| `60_roles` | 給 AI 代理的職掌記憶樹：先讀一份索引，再讀自己需要的那一則 |

筆記都是一般的 Markdown 文字檔，所以沒裝 Obsidian 的電腦也能搜尋、備份，也能讓 AI 讀取。

## 三大模組

| 模組 | 做什麼 | 指令 |
|---|---|---|
| Obsidian 知識庫 | 上面那套互相連結的範本、讓 AI 代理列出、搜尋、讀取筆記的唯讀 MCP 伺服器，以及用 SHA-256 驗證的 ZIP 備份 | `notes-mcp`、`backup`、`verify-backup` |
| 全硬碟秒搜 | 一份 SQLite FTS5 索引收齊所有硬碟與電腦，拔下來的冷儲存硬碟也查得到 | `scan`、`export`、`import`、`search`、`folders` |
| 網頁介面與搜尋 MCP | 用瀏覽器或手機搜尋，另一個唯讀 MCP 伺服器讓 AI 代理查你的硬碟 | `serve`、`mcp` |

## 架構圖

```text
你和你的 AI 代理
 |
 +-- Obsidian 知識庫（互相連結的 Markdown 筆記）
 |     +-- Obsidian    你來寫、你來看
 |     +-- notes-mcp   AI 只能讀，不能改
 |     +-- backup      ZIP 加 SHA-256 清單
 |
 +-- 全硬碟秒搜（一份本機 SQLite FTS5 索引）
       +-- scan / import   在線硬碟、其他電腦、收起來的硬碟
       +-- serve           瀏覽器與手機用的網頁介面
       +-- mcp             AI 只能查，不能改
```

## 快速開始

需要 Python 3.10 以上，且 SQLite 含 FTS5（python.org 官方版本已內建）。

```sh
git clone https://github.com/TWilightStudio-AI/Obsidian-Cosmos-HUB.git
cd Obsidian-Cosmos-HUB
pip install -e ".[thumbs]"
python scripts/seed_demo.py ./cosmoshub-demo
cosmos-hub --config ./cosmoshub-demo/config.json search "111年12月 空拍"
cosmos-hub --config ./cosmoshub-demo/config.json serve      # http://127.0.0.1:8765/
```

Demo 會建立三台虛構主機與一顆離線冷碟的假檔案、做好的索引，以及一套可以用 Obsidian 打開的範例筆記庫
（在 `cosmoshub-demo/vault`）。
搜尋 `aerial_coast_001` 可看到兩份副本收成一筆；搜尋 `demo.env` 可看到被保護的項目。
Demo 裡的 `render-node-01` 當作已掛載在中樞主機上，才能直接掃描。

指令與 Python 套件使用短名 `cosmos-hub`。

## 用在自己的筆記庫和硬碟

```sh
cp config.example.json config.json        # 改 vault_path、backup_dir、disks
cosmos-hub --config config.json scan

# 在另一台機器，或準備收起來的硬碟上：
cosmos-hub export /path/to/disk shelf.jsonl --disk-id cold-a --label "cold-archive-bay-A" --machine cold-archive-bay-A
cosmos-hub --config config.json import shelf.jsonl       # 若該碟保持掛載，加上 --online
```

`scan` 與 `import` 會整批取代該硬碟原本的索引內容。
環境變數優先於設定檔：`COSMOSHUB_CONFIG`、`COSMOSHUB_DB`、`COSMOSHUB_HOST`、`COSMOSHUB_PORT`、`COSMOSHUB_MACHINE`、
`COSMOSHUB_ALLOWED_HOSTS`、`COSMOSHUB_ALLOWED_NETS`、`COSMOSHUB_VAULT`、`COSMOSHUB_BACKUP_DIR`。

### 搜尋聽得懂什麼

- 口語年份：「2022 aerial」、「111年12月 空拍」都通，西元與民國雙解。
- 跨碟重複副本自動收摺成一筆（Union-Find）。
- 網頁介面可安裝到手機，有 WebP 縮圖，影片可拖曳播放（HTTP 206）。
- 不上雲、不回傳任何資料、沒有必裝相依套件（要縮圖才需要 Pillow）。

## 接上你的 AI 代理（MCP）

```json
{
  "mcpServers": {
    "cosmoshub-vault":  { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "notes-mcp"] },
    "cosmoshub-search": { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "mcp"] }
  }
}
```

| 伺服器 | 工具 |
|---|---|
| `cosmoshub-vault` | `vault_list`、`vault_search`、`vault_read` |
| `cosmoshub-search` | `cosmoshub_status`、`cosmoshub_list_disks`、`cosmoshub_search_files`、`cosmoshub_search_folders` |

## 備份筆記庫

```sh
cosmos-hub --config config.json backup                                  # ZIP 加 SHA-256 清單，寫完即驗證
cosmos-hub verify-backup backups/vault-XXXX.zip --restore-to ./restored  # 還原到空資料夾
```

## 403 安全邊界

- 檔名或資料夾屬於憑證類（`.ssh`、`secrets`、`.env`、`*.pem`、`vault.dat`、`*.kdbx`、鑰匙圈、瀏覽器設定檔等）一律不建索引。
  資料夾名稱剛好叫 `vault` 時，硬碟搜尋也會把它當成密鑰庫略過。
- 內容看起來像金鑰或密碼的文字不會寫進索引，該檔案讀取時回 403。
- 可讀的根目錄只認設定檔，不認資料庫內容。路徑穿越、捷徑連結、reparse point、替代資料流一律拒絕；
  整顆磁碟機或整個使用者家目錄不能當串流根目錄。敏感路徑規則套用在你指定根目錄「以下」的路徑。
- 伺服器預設只綁 127.0.0.1、只收 GET 與 HEAD、檢查 `Host` 標頭；沒設定 `allowed_nets` 就拒絕綁定到本機以外。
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

## 使用須知

- 本專案為獨立開源專案，**與 Obsidian 無隸屬、背書或贊助關係**。Obsidian 為 Dynalist Inc. 之商標。本專案不含 Obsidian 軟體，請到 [obsidian.md](https://obsidian.md) 取得。
- 本倉在 2027 年 1 月前名為 `Cosmos-HUB`，詳見 [CHANGELOG.md](CHANGELOG.md)。

## 授權

MIT，詳見 [LICENSE](LICENSE)。
