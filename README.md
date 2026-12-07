# DingSlim

**Cross-Platform Disk Doctor, Two-Stage SHA-256 Duplicate Finder, Traffic-Light Cleanup Advisor, and Safe C-to-D / External Volume Mover with 1-Click Undo Ledger.**

Part of the [DingKit](https://dingkit.dev) local-first toolkit — **100% pure Python 3.9+ standard library**, zero third-party dependencies, zero Electron, zero telemetry.

---

## Safety Iron Laws

1. **Dry-Run Preview Always**: Every cleanup or migration prints/displays exact source, destination, byte size, and SHA-256 hash before modifying disk.
2. **Zero `rm -rf`**: Deletions move items to the OS Trash / Recycle Bin (`SHFileOperationW` on Windows, Trash on macOS, FreeDesktop Trash on Linux).
3. **Verify-Before-Remove Migration**: Safe Mover always executes:
   `Copy to Staging -> Per-File SHA-256 Verify -> Atomic Rename -> Optional NTFS Junction / POSIX Symlink -> SQLite Undo Ledger`.
   If verification fails (or copy is interrupted/corrupted), the source stays **100% untouched** and staging is cleaned up.
4. **1-Click Verified Undo Ledger**: Every completed batch is persisted in a local SQLite ledger (`migration_batches` + `migration_files`). Rolling back verifies every file's SHA-256 and refuses to overwrite any occupied original path.
5. **Protected Path Denylist & Symlink Guards**: Hard-blocks `C:\Windows`, `Program Files`, `/System`, `/usr`, `/Library`, `.ssh`, `.gnupg`, `.aws`, `.env`, Keychains, active `.git` roots, DB locks, and symlink targets.

---

## Quick Start

Requires **Python 3.9+** only (no `pip install` needed):

```bash
# 1. Start the strictly local 127.0.0.1 Web UI (Simple/Expert + EN/中文)
python3 -m dingslim serve --port 8765 --open

# 2. Scan a folder for largest folders/files and Traffic-Light suggestions
python3 -m dingslim scan /path/to/folder

# 3. Run Two-Stage SHA-256 exact duplicate finder
python3 -m dingslim duplicates /path/to/folder

# 4. Read-only Dry-Run migration plan
python3 -m dingslim plan-move /path/to/source /Volumes/ExternalSSD/Moved

# 5. Execute SHA-256 verified migration (creates symlink/junction + Undo Ledger entry)
python3 -m dingslim move /path/to/source /Volumes/ExternalSSD/Moved --yes

# 6. 1-Click SHA-256 verified rollback
python3 -m dingslim undo <batch_id>
```

---

## Local Web UI Security

- Binds strictly to `127.0.0.1` loopback (refuses non-loopback hosts).
- Enforces per-session CSRF token (`X-DingSlim-Token`) and `Origin` header validation on all API endpoints.
- Strict Content Security Policy: `default-src 'self'; script-src 'self'; style-src 'self'` with **zero inline `style=` attributes** or inline scripts.
- Apple-native minimalist light interface (`#F5F5F7` canvas, `#FFFFFF` cards, `#0071E3` accent) with `Simple` / `Expert` and `EN` / `中文` toggles.

---

## Verification & Quality Gates

```bash
python3 -m unittest discover -s tests -v
python3 scripts/privacy_audit.py
node --check web/app.js
```

---

## Editions & Offline Ed25519 Licensing

DingSlim uses 100% offline Ed25519 signature verification (`DS2.*` single-product keys & `DK2.*` DingKit Bundle keys) with zero telemetry or license phone-home:

| Edition | Key Format | Included Capabilities |
|---|---|---|
| **Simple** (Community) | Free / MIT | Disk Scan & Volume Headroom, Two-Stage SHA-256 Duplicate Finder, Traffic-Light Cleanup Advisor, Dry-Run Migration Plan, Safe Single-Item OS Trash |
| **Pro** | `DS2` / `DK2` | Everything in Simple + Verified Safe Mover Execution, 1-Click SQLite Undo Ledger, Batch Duplicate Trash, Native macOS Menu-Bar App, Scheduled Disk Watch |
| **Team** | `DS2 ed=team` / `DK2` | Everything in Pro + Team Cleanup Policy Templates, Team Audit Report (`/api/team/audit-report`), Multi-Host Migration Presets |

---

## Dual-Platform Packaging (macOS + Windows)

- **macOS Native Menu-Bar App** (AppKit, zero Electron, Universal `arm64 + x86_64`):
  ```bash
  ./macos/build_app.sh --universal --replace
  ```
- **Windows 10/11 Portable Packaging & WinGet Manifest**:
  ```powershell
  .\windows\build_win.ps1 -Version 0.1.0
  ```
  WinGet template: `windows/dingslim.winget.yaml`.

---

## License

MIT License — see [LICENSE](LICENSE).
