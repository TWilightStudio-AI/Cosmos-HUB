English | [繁體中文](README.zh-TW.md)

# Obsidian-Cosmos-HUB

> **An Obsidian knowledge base for your projects, machines and drives, plus instant search across every disk, even the ones on the shelf.**

**TWilight Studio runs two flagships, the Cosmos Dual-Flagship Hubs:**

| Hub | What it is |
|---|---|
| **Obsidian-Cosmos-HUB** (this repo) | The memory at home: an Obsidian knowledge base for projects, machines, drives and AI agent roles, plus millisecond search over every file |
| [**Google-Cosmos-HUB**](https://github.com/TWilightStudio-AI/Google-Cosmos-HUB) | The reach outward: Google web AI, Google Colab compute and the macOS Gemini app, driven by your agents |

## The Obsidian knowledge base

Copy [`examples/demo_vault`](examples/demo_vault), open the copy in [Obsidian](https://obsidian.md) with **Open folder as vault**, and replace the sample notes with your own. The lines below are links between notes:

```mermaid
flowchart LR
    home["00_home<br/>start page"]
    projects["10_projects<br/>one note per project"]
    machines["20_machines<br/>one note per computer"]
    disks["30_disks<br/>one note per drive"]
    assets["40_assets<br/>where each copy is kept"]
    roles["60_roles<br/>what each AI agent does"]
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

| Folder | What goes in it |
|---|---|
| `00_home` | The start page, with a link to every area |
| `10_projects` | One note per project: which machine it lives on and which assets it uses |
| `20_machines` | One note per computer and the projects on it |
| `30_disks` | One note per drive. Give it the same name as the label on the physical drive, so you know which one to plug in |
| `40_assets` | Where each copy of an asset is kept |
| `60_roles` | A memory tree for AI agents: one index, then one note per role, so an agent reads only the role it needs |

Notes are plain Markdown files, so search, backup and the AI server below also work on a computer without Obsidian.

## Three modules

| Module | What it does | Commands |
|---|---|---|
| Obsidian vault | The linked template above, a read-only MCP server that lets your AI agent list, search and read notes, and ZIP backups verified with SHA-256 | `notes-mcp`, `backup`, `verify-backup` |
| Disk search | One SQLite FTS5 index for every disk and machine, including unplugged cold storage | `scan`, `export`, `import`, `search`, `folders` |
| Web UI and search MCP | Search from a browser or phone, and a second read-only MCP server that lets your AI agent search your disks | `serve`, `mcp` |

## Architecture

```text
You and your AI agents
 |
 +-- Obsidian vault (linked Markdown notes)
 |     +-- Obsidian    you write and browse
 |     +-- notes-mcp   agents read, never write
 |     +-- backup      ZIP + SHA-256 manifest
 |
 +-- Disk search (one local SQLite FTS5 index)
       +-- scan / import   online disks, other machines, shelved drives
       +-- serve           web UI for browser and phone
       +-- mcp             agents search, never write
```

## Quick start

Needs Python 3.10+ with SQLite FTS5 (included in the python.org builds).

```sh
git clone https://github.com/TWilightStudio-AI/Obsidian-Cosmos-HUB.git
cd Obsidian-Cosmos-HUB
pip install -e ".[thumbs]"
python scripts/seed_demo.py ./cosmoshub-demo
cosmos-hub --config ./cosmoshub-demo/config.json search "2022 aerial"
cosmos-hub --config ./cosmoshub-demo/config.json serve      # http://127.0.0.1:8765/
```

The demo creates fake files for three machines and one offline cold disk, a ready index, and a sample vault in
`cosmoshub-demo/vault` that you can open in Obsidian.
Search `aerial_coast_001` to see two copies folded into one result, and search `demo.env` to see a protected entry.
In the demo, `render-node-01` is treated as mounted on the hub so that it can be scanned.

The command and the Python package use the short name `cosmos-hub`.

## Use it with your own vault and disks

```sh
cp config.example.json config.json        # edit vault_path, backup_dir, disks
cosmos-hub --config config.json scan

# Another machine, or a disk you are about to shelve:
cosmos-hub export /path/to/disk shelf.jsonl --disk-id cold-a --label "cold-archive-bay-A" --machine cold-archive-bay-A
cosmos-hub --config config.json import shelf.jsonl       # add --online if it stays mounted
```

`scan` and `import` replace everything previously known about that disk.
Environment variables override the file: `COSMOSHUB_CONFIG`, `COSMOSHUB_DB`, `COSMOSHUB_HOST`, `COSMOSHUB_PORT`,
`COSMOSHUB_MACHINE`, `COSMOSHUB_ALLOWED_HOSTS`, `COSMOSHUB_ALLOWED_NETS`, `COSMOSHUB_VAULT`, `COSMOSHUB_BACKUP_DIR`.

### What the search understands

- "2022 aerial" and "111年12月 空拍": both AD and ROC calendar years.
- Copies across disks fold into one result (Union-Find).
- The web UI can be installed on a phone and has WebP thumbnails and seekable video (HTTP 206).
- No cloud, no telemetry, no required dependencies (Pillow is optional, for thumbnails).

## Connect your AI agent (MCP)

```json
{
  "mcpServers": {
    "cosmoshub-vault":  { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "notes-mcp"] },
    "cosmoshub-search": { "command": "cosmos-hub", "args": ["--config", "/path/to/config.json", "mcp"] }
  }
}
```

| Server | Tools |
|---|---|
| `cosmoshub-vault` | `vault_list`, `vault_search`, `vault_read` |
| `cosmoshub-search` | `cosmoshub_status`, `cosmoshub_list_disks`, `cosmoshub_search_files`, `cosmoshub_search_folders` |

## Back up the vault

```sh
cosmos-hub --config config.json backup                                  # ZIP + SHA-256 manifest, verified
cosmos-hub verify-backup backups/vault-XXXX.zip --restore-to ./restored  # restores into an empty folder
```

## 403 security boundary

- Credential-named files and folders (`.ssh`, `secrets`, `.env`, `*.pem`, `vault.dat`, `*.kdbx`, keychains, browser profiles and so on) are not indexed.
  A folder literally named `vault` is treated as a secret store and skipped by disk search as well.
- Text that looks like a key or password is never stored in the index, and such a file answers 403.
- File roots come from your config, never from the database. Traversal, links, reparse points and alternate data
  streams are refused. A drive root or your whole home folder cannot be a streaming root. The sensitive-path rules
  are applied to the path below the root you chose.
- The server binds to 127.0.0.1 by default, accepts GET and HEAD only, checks the `Host` header, and refuses to bind
  beyond loopback without `allowed_nets`.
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

## Good to know

- This is an independent open-source project. It is **not affiliated with, endorsed by or sponsored by Obsidian**. Obsidian is a trademark of Dynalist Inc. The Obsidian app is not included; get it from [obsidian.md](https://obsidian.md).
- This repo was called `Cosmos-HUB` until January 2027. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
