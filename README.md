<!-- mcp-name: io.github.hoverwr-bit/dingslim -->

# DingSlim
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-hoverwr-bit-dingslim-4c662db2/badge.svg)](https://www.tensorblock.co/mcp/servers/github-hoverwr-bit-dingslim-4c662db2)


**Your AI coding agents are silently hoarding 10+ GB on your SSD and bloating `CLAUDE.md` / `AGENTS.md` past 1,500 tokens. Run one read-only command to see both in 1 second:**

```bash
uvx dingslim audit-agents
```

<p align="center">
  <img src="docs/health-card.png" alt="DingSlim terminal AI Agent Health Card showing bloated AGENTS.md tokens, boot SSD usage, hidden Docker/Ollama/agent scratch footprint, and reclaimable space" width="760">
</p>

> Want to post your card without exposing personal Desktop folder names? Add `--redact`: `uvx dingslim audit-agents --redact`

**100% MIT Open Source** · **Zero feature locks** · **Pure Python 3.9+ stdlib (zero dependencies)** · **Zero Electron** · **Zero telemetry**.  
Part of the [DingKit](https://dingkit.dev) local-first toolkit alongside [DingCode](https://github.com/hoverwr-bit/DingCode) and [DingWatch](https://github.com/hoverwr-bit/DingWatch).

<p align="center">
  <a href="https://dingkit.dev/demo-dingslim.mp4">
    <img src="https://dingkit.dev/demo-dingslim.gif" alt="DingSlim 22-second demo — AI disk guardrail, 6-client policy sync, and SHA-256 Safe Mover" width="760">
  </a>
</p>

---

## Why DingSlim?

AI coding workflows quietly break local storage and agent reliability in 4 ways:
1. **Silent AI Disk Exhaustion**: Ollama / HuggingFace / LM Studio weights, Docker/Colima/OrbStack VMs, agent scratch/browser sandboxes, stale `.venv` / `node_modules`, and `.bak-*` sprawl quietly eat 256–512 GB SSDs overnight.
2. **Rule File Overload (`>1,500` tokens)**: Bloated `CLAUDE.md` / `AGENTS.md` files cause instruction overload and silent rule drift across Claude Code, Codex, Cursor, Windsurf, Gemini CLI, and Antigravity.
3. **Cloud-Sync Corruption Traps**: `.git/`, SQLite `-wal/-shm`, `node_modules/`, or `.gguf` weights inside Google Drive / iCloud / OneDrive trigger `SQLITE_CORRUPT`, Git ref corruption, and `fileproviderd` CPU spin-loops.
4. **Prompt-Only Rules Get Ignored**: Paper guidelines need a deterministic, strictly **read-only MCP guardrail** (`uvx dingslim mcp`, <800 tokens total schema) for pre-flight checks.

---

## Quick Start

### 1. Add `dingslim mcp` (Read-Only Runtime Guardrail, ~712 tokens total schema)

```json
{
  "mcpServers": {
    "dingslim": {
      "command": "uvx",
      "args": ["dingslim", "mcp"]
    }
  }
}
```

Exposes exactly **4 strictly read-only tools** (`readOnlyHint: true`, never deletes or moves files):
- `dingslim_disk_budget(path, planned_write_mb)` — checks 80/90/95% watermarks + 15 GiB boot-drive floor and suggests a fallback volume.
- `dingslim_check_path(path, action)` — classifies protected/credential/cloud-sync/git/workspace paths and validates actions.
- `dingslim_storage_advice(category, size_mb)` — returns deterministic placement (Local SSD vs Cloud Sync vs External SSD vs NAS).
- `dingslim_plan_cleanup(scope, root_path, max_items)` — read-only Dry-Run audit for AI bloat and cloud-sync misplacements.

### 2. Unified 4-in-1 Policy Compiler & Multi-Client Sync

```bash
# Create ~/.dingslim/policy.json (default language=en, global detected clients enabled, project repos untouched)
python3 -m dingslim policy init

# Preview compiled compact rule block (~579 tokens EN / ~526 tokens ZH)
python3 -m dingslim policy show

# Inspect drift and unified diff across AI clients
python3 -m dingslim policy diff

# Dry-run sync (default) and apply with SQLite Undo snapshot
python3 -m dingslim policy sync
python3 -m dingslim policy sync --apply

# 1-click rollback to exact pre-sync file contents
python3 -m dingslim policy rollback <batch_id>
```

### 3. AI Bloat, Cloud-Sync Audit, Disk Delta & Local Web UI

```bash
# Dry-Run audit for .git / SQLite WAL / node_modules inside Google Drive, iCloud, OneDrive, Dropbox
# Automatically skips dataless cloud placeholders (macOS SF_DATALESS & Windows RECALL_ON_DATA_ACCESS)
python3 -m dingslim audit-cloud

# Dry-Run audit for sparse VM images (actual physical blocks), Ollama/HF/LM Studio/uv/npm/Playwright/stale .venv
python3 -m dingslim audit-ai

# "Who ate my disk?" — compare physical folder growth against previous SQLite snapshot
python3 -m dingslim delta ~/Projects

# Check external-SSD migrated symlinks/junctions for broken targets & generate native offload env vars
python3 -m dingslim audit-links
python3 -m dingslim offload-env /Volumes/FastSSD/AI

# Read-only OS ghost/purgeable space audit (APFS snapshots, Simulators, iOS backups, WSL2 ext4.vhdx)
python3 -m dingslim audit-purgeable

# Fast (<0.5s) watermark + broken-link watch, or render launchd / schtasks / cron schedule templates
python3 -m dingslim watch --notify
python3 -m dingslim watch --print-schedule

# Start the strictly local 127.0.0.1 Web UI (Simple/Expert + EN/中文)
python3 -m dingslim serve --port 8765 --open
```

### 4. Classic Disk Doctor, Two-Stage SHA-256 Duplicates & Safe Mover

```bash
python3 -m dingslim scan /path/to/folder
python3 -m dingslim duplicates /path/to/folder
python3 -m dingslim plan-move /path/to/source /Volumes/ExternalSSD/Moved
python3 -m dingslim move /path/to/source /Volumes/ExternalSSD/Moved --yes
python3 -m dingslim undo <batch_id>
```

---

## Storage Tiering Playbook

| Tier | Recommended (YES) | Forbidden (NO — Audited & Blocked) |
| :--- | :--- | :--- |
| **1. Local SSD** | Active Git repos, active SQLite DBs, IDE workspaces | 20 GB+ LLM weights, 90d+ installers, duplicate downloads |
| **2. Cloud Sync** (Google Drive / iCloud / OneDrive / Dropbox) | Final Office/PDF deliverables, contracts, cross-device notes | `.git/`, `node_modules/`, `.venv/`, SQLite `-wal/-shm`, VM/Docker images, `.gguf`/`.safetensors` |
| **3. External SSD / D:** | Ollama/HF models, cold project archives, raw media, verified backups | Unverified cut/paste without SHA-256 |
| **4. NAS / Remote Compute** | Shared model hub, team source of truth, encrypted cold backups | Unauthorized writes (read-only by default) |

---

## Safety Iron Laws

1. **Dry-Run First, Human-in-the-Loop**: MCP tools are 100% read-only; mutations require explicit human confirmation in WebUI or CLI.
2. **Zero `rm -rf`**: Deletions go to OS Trash / Recycle Bin (`SHFileOperationW` on Windows, Trash on macOS, FreeDesktop Trash on Linux).
3. **Anti-Hydration Guard**: Never opens/reads cloud-only placeholders (`SF_DATALESS` / `st_blocks == 0` on macOS, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `FILE_ATTRIBUTE_OFFLINE` on Windows).
4. **Verify-Before-Remove Migration + 1-Click Undo**: `Copy -> Per-File SHA-256 Verify -> Atomic Rename -> Junction/Symlink -> SQLite Undo Ledger`.
5. **Non-Destructive Marker Sync**: Only updates content inside `<!-- DINGSLIM:POLICY:BEGIN ... --> ... <!-- DINGSLIM:POLICY:END -->`; refuses to write on corrupted markers or client char-limit overflow (e.g. Windsurf 6,000-char global cap).
6. **Hard-Blocked Paths**: System dirs, `.ssh`, `.gnupg`, `.aws`, `.kube`, Keychains, `.env*`, `secrets.json`, `*.pem`, `*.key`, active `.git` roots, and DB lock files.

---

## Verification & Quality Gates

```bash
python3 -m unittest discover -s tests -v
python3 scripts/privacy_audit.py
node --check web/app.js
```

## License

**MIT License** — 100% open source, zero feature locks. See [LICENSE](LICENSE).
