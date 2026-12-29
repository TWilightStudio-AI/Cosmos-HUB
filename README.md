English | [繁體中文](README.zh-TW.md)

# Cosmos-HUB

## Why & Highlights ／ 推廣重點

**Cosmos-HUB: one instant search hub for everything you have stored.**
**Cosmos-HUB：天地萬物秒搜中樞。**

**"Which drive was that on?" Answered from one local index, even when the drive is sitting on a shelf.**
**「那個檔案在哪顆硬碟？」就算硬碟收在櫃子裡，也能從本機索引秒查。**

| English | 繁體中文 |
|---|---|
| One SQLite FTS5 index for every disk and machine, including unplugged cold storage | 一個 SQLite FTS5 索引收齊所有硬碟與主機，拔下來的冷儲存硬碟也查得到 |
| Understands "2022 aerial" and "111年12月 空拍": both AD and ROC calendar years | 聽得懂口語年份：西元與民國雙解 |
| Copies across disks fold into one result (Union-Find) | 跨碟重複副本自動收摺成一筆 |
| Web UI you can install on a phone, WebP thumbnails, seekable video (HTTP 206) | 手機可安裝的網頁介面、WebP 縮圖、影片可拖曳播放 |
| Two read-only MCP servers: your AI agent can search disks and Obsidian notes | 兩個唯讀 MCP Server，讓 AI 助理查硬碟、讀筆記 |
| Credential files answer HTTP 403, and it binds to 127.0.0.1 unless you say otherwise | 憑證類檔案一律 403，預設只綁 127.0.0.1 |

No cloud, no telemetry, no required dependencies (Pillow is optional, for thumbnails).

## 30-second demo

Needs Python 3.10+ with SQLite FTS5 (included in the python.org builds).

```sh
git clone https://github.com/TWilightStudio-AI/Cosmos-HUB.git
cd Cosmos-HUB
pip install -e ".[thumbs]"
python scripts/seed_demo.py ./cosmoshub-demo
cosmos-hub --config ./cosmoshub-demo/config.json search "2022 aerial"
cosmos-hub --config ./cosmoshub-demo/config.json serve      # http://127.0.0.1:8765/
```

The demo creates fake files for three machines and one offline cold disk, a sample Obsidian vault and a ready index.
Search `aerial_coast_001` to see two copies folded into one result, and search `demo.env` to see a protected entry.
In the demo, `render-node-01` is treated as mounted on the hub so that it can be scanned.

## Use it on your own disks

```sh
cp config.example.json config.json        # edit disks, vault_path, backup_dir
cosmos-hub --config config.json scan

# Another machine, or a disk you are about to shelve:
cosmos-hub export /path/to/disk shelf.jsonl --disk-id cold-a --label "cold-archive-bay-A" --machine cold-archive-bay-A
cosmos-hub --config config.json import shelf.jsonl       # add --online if it stays mounted
```

`scan` and `import` replace everything previously known about that disk.
Environment variables override the file: `COSMOSHUB_CONFIG`, `COSMOSHUB_DB`, `COSMOSHUB_HOST`, `COSMOSHUB_PORT`,
`COSMOSHUB_MACHINE`, `COSMOSHUB_ALLOWED_HOSTS`, `COSMOSHUB_ALLOWED_NETS`, `COSMOSHUB_VAULT`, `COSMOSHUB_BACKUP_DIR`.

## MCP servers

```json
{
  "mcpServers": {
    "cosmoshub-search": { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "mcp"] },
    "cosmoshub-vault":  { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "notes-mcp"] }
  }
}
```

| Server | Tools |
|---|---|
| `cosmoshub-search` | `cosmoshub_status`, `cosmoshub_list_disks`, `cosmoshub_search_files`, `cosmoshub_search_folders` |
| `cosmoshub-vault` | `vault_list`, `vault_search`, `vault_read` |

## Vault layout and backup

`examples/demo_vault/` is a small linked knowledge base you can copy: `00_home`, `10_projects`, `20_machines`,
`30_disks`, `40_assets`, and `60_roles`, a two-level memory tree for AI agents (an index, then one note per role).

```sh
cosmos-hub --config config.json backup                                  # ZIP + SHA-256 manifest, verified
cosmos-hub verify-backup backups/vault-XXXX.zip --restore-to ./restored  # restores into an empty folder
```

## Architecture

```
disks / exports --> indexer --> SQLite FTS5 --> engine --> CLI, HTTP + PWA, search MCP
                                                  media.py = the only path to file bytes
Obsidian vault  --> read-only vault MCP, verified backup
```

## 403 security boundary

- Credential-named files and folders (`.ssh`, `secrets`, `.env`, `*.pem`, `vault.dat`, `*.kdbx`, keychains, browser profiles and so on) are not indexed.
  A folder literally named `vault` is treated as a secret store and skipped as well.
- Text that looks like a key or password is never stored in the index, and such a file answers 403.
- File roots come from your config, never from the database. Traversal, links, reparse points and alternate data
  streams are refused. A drive root or your whole home folder cannot be a streaming root. The sensitive-path rules
  are applied to the path below the root you chose.
- The server accepts GET and HEAD only, checks the `Host` header, and refuses to bind beyond loopback without
  `allowed_nets`.
- **There is no login.** Anyone inside `allowed_nets` can search and read indexed files. Do not expose it to the internet.
- Text inside `.txt .md .srt .vtt .ass .csv .html .htm .json .xml .docx .xlsx .pptx` is searchable; other files (PDF,
  media, images) are found by name, path, year and topic.
- Chinese credential labels are recognised in Traditional Chinese script only, alongside English ones.
- Pattern-based secret detection is a safety net, not a guarantee. Keep real secrets out of indexed folders.

## Tests

```sh
pip install -e ".[test]"
python -m pytest
```

## License

MIT. Copyright (c) 2026 TWilight Studio.
