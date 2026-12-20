# Security Policy

## Supported Versions

Security fixes are shipped on the latest `0.3.x` release on `main` and PyPI (`dingslim`).

| Version | Supported |
| :--- | :---: |
| `0.3.x` (latest) | ✅ |
| `< 0.3.0` | ❌ |

## Security Architecture Highlights

- **Strictly Read-Only MCP (`uvx dingslim mcp`)**: All 4 MCP tools carry `readOnlyHint: true` and `destructiveHint: false`; the server never deletes, overwrites, or moves files.
- **Localhost Only**: Web UI binds strictly to `127.0.0.1` with CSRF token enforcement, strict CSP, and zero telemetry.
- **Hard-Blocked Paths**: Refuses access to `.ssh`, `.gnupg`, `.aws`, `.kube`, Keychains, `.env*`, `secrets.json`, `*.pem`, `*.key`, active `.git` roots, and OS system directories.
- **Anti-Hydration & Verified Moves**: Uses `os.lstat` to skip cloud-only placeholders (`SF_DATALESS` / `RECALL_ON_DATA_ACCESS`), never calls `rm -rf` (OS Trash only), and verifies cross-volume migrations per-file with SHA-256 + SQLite Undo Ledger.

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues.

Email **`support@dingkit.dev`** with reproduction steps and affected files (`dingslim/safety.py`, `dingslim/migrator.py`, `dingslim/server.py`, `dingslim/mcp_server.py`, or `dingslim/rule_sync.py`). We acknowledge reports within **48 hours** and target a fix within **7 days** for confirmed issues.
