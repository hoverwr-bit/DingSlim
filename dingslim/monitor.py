"""DingSlim v0.3 Advanced Disk Management Monitors (pure Python 3.9+ stdlib).

Provides:
1. Disk Delta Snapshots ("who ate my disk since the last scan?") via SQLite UndoLedger.
2. Offload Env Hints & Broken-Link Doctor for external-SSD model/cache migrations.
3. Cross-platform Purgeable / Ghost Space read-only audit with safe native OS command hints.
4. Low-overhead Watermark Watch + read-only launchd / schtasks / cron schedule generator.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .migrator import UndoLedger
from .policy import default_data_dir, evaluate_disk_budget, load_policy
from .safety import is_reparse_or_symlink, list_volumes
from .scanner import (
    _safe_dir_usage_no_hydrate,
    detect_apfs_local_snapshots,
    scan_directory,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mb(num_bytes: int) -> float:
    return round(num_bytes / (1024 * 1024), 2)


# ---------------------------------------------------------------------------
# 1. Disk Delta Snapshots ("Who Ate My Disk?")
# ---------------------------------------------------------------------------


def record_disk_snapshot(
    root_path: str | os.PathLike[str],
    scan_result: dict[str, Any] | None = None,
    *,
    ledger: UndoLedger | None = None,
    max_depth: int = 5,
    max_entries: int = 30000,
) -> dict[str, Any]:
    """Capture and persist a Top-100 folder physical-size snapshot into local SQLite."""
    active_ledger = ledger if ledger is not None else UndoLedger()
    scan = (
        scan_result
        if scan_result is not None
        else scan_directory(root_path, max_depth=max_depth, max_entries=max_entries, top_n=100)
    )
    snap_id = f"snap-{uuid.uuid4().hex[:12]}"
    return active_ledger.record_disk_snapshot(
        snapshot_id=snap_id,
        root_path=scan["root"],
        total_bytes=int(scan.get("total_bytes", 0)),
        logical_bytes=int(scan.get("logical_bytes", scan.get("total_bytes", 0))),
        scanned_files=int(scan.get("scanned_files", 0)),
        scanned_dirs=int(scan.get("scanned_dirs", 0)),
        folders=list(scan.get("largest_folders", [])),
    )


def compute_disk_delta(
    root_path: str | os.PathLike[str],
    *,
    ledger: UndoLedger | None = None,
    current_scan: dict[str, Any] | None = None,
    record_current: bool = True,
    max_depth: int = 5,
    max_entries: int = 30000,
    limit: int = 20,
) -> dict[str, Any]:
    """Compare a directory's current physical footprint against its previous SQLite snapshot."""
    t0 = time.monotonic()
    norm_root = os.path.abspath(os.path.expanduser(os.fspath(root_path)))
    active_ledger = ledger if ledger is not None else UndoLedger()

    history = active_ledger.list_disk_snapshots(norm_root, limit=5)
    prev_snap = active_ledger.get_disk_snapshot(history[0]["snapshot_id"]) if history else None

    scan = (
        current_scan
        if current_scan is not None
        else scan_directory(norm_root, max_depth=max_depth, max_entries=max_entries, top_n=100)
    )

    new_snap_meta = (
        record_disk_snapshot(norm_root, scan, ledger=active_ledger)
        if record_current
        else None
    )

    cur_total = int(scan.get("total_bytes", 0))
    cur_map = {str(f["rel_path"]): f for f in scan.get("largest_folders", [])}

    if prev_snap is None:
        return {
            "root": norm_root,
            "has_baseline": False,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "baseline_snapshot": None,
            "current_snapshot": new_snap_meta,
            "total_delta_bytes": 0,
            "total_delta_mb": 0.0,
            "current_total_bytes": cur_total,
            "current_total_mb": _mb(cur_total),
            "grown": [],
            "shrunk": [],
            "message": "Baseline snapshot captured. Run again later to attribute disk growth.",
        }

    prev_total = int(prev_snap.get("total_bytes", 0))
    prev_map = {str(e["rel_path"]): e for e in prev_snap.get("entries", [])}
    all_keys = set(cur_map.keys()) | set(prev_map.keys())

    grown: list[dict[str, Any]] = []
    shrunk: list[dict[str, Any]] = []

    for rel in all_keys:
        cur_row = cur_map.get(rel)
        prev_row = prev_map.get(rel)
        cur_b = int(cur_row["size_bytes"]) if cur_row else 0
        prev_b = int(prev_row["size_bytes"]) if prev_row else 0
        delta_b = cur_b - prev_b
        if delta_b == 0:
            continue
        abs_path = str(cur_row["path"]) if cur_row else str(prev_row["abs_path"])
        entry = {
            "rel_path": rel,
            "path": abs_path,
            "previous_bytes": prev_b,
            "current_bytes": cur_b,
            "delta_bytes": delta_b,
            "delta_mb": _mb(delta_b),
            "current_mb": _mb(cur_b),
            "status": "new" if prev_row is None else ("removed" if cur_row is None else ("grown" if delta_b > 0 else "shrunk")),
        }
        if delta_b > 0:
            grown.append(entry)
        else:
            shrunk.append(entry)

    grown.sort(key=lambda x: (-x["delta_bytes"], x["rel_path"]))
    shrunk.sort(key=lambda x: (x["delta_bytes"], x["rel_path"]))

    total_delta = cur_total - prev_total
    return {
        "root": norm_root,
        "has_baseline": True,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "baseline_snapshot": {
            "snapshot_id": prev_snap["snapshot_id"],
            "created_at": prev_snap["created_at"],
            "total_bytes": prev_total,
            "total_mb": _mb(prev_total),
        },
        "current_snapshot": new_snap_meta,
        "total_delta_bytes": total_delta,
        "total_delta_mb": _mb(total_delta),
        "current_total_bytes": cur_total,
        "current_total_mb": _mb(cur_total),
        "grown": grown[:limit],
        "shrunk": shrunk[:limit],
        "message": (
            f"Disk changed by {('+' if total_delta >= 0 else '')}{_mb(total_delta)} MB since {prev_snap['created_at']}."
        ),
    }


# ---------------------------------------------------------------------------
# 2. Broken-Link Doctor & Native Env Offload Hints
# ---------------------------------------------------------------------------


def _inspect_single_link(path: Path, *, expected_target: str = "", source: str = "well_known", batch_id: str = "") -> dict[str, Any] | None:
    is_link = is_reparse_or_symlink(path)
    if not is_link:
        if source == "ledger":
            exists = path.exists()
            return {
                "path": os.fspath(path),
                "source": source,
                "batch_id": batch_id,
                "target": expected_target,
                "status": "missing_link" if not exists else "non_link_present",
                "tier": "amber",
                "hint": (
                    f"Expected migrated link at '{path}' -> '{expected_target}' is missing or replaced."
                ),
            }
        return None

    raw_target = ""
    try:
        raw_target = os.readlink(path)
    except OSError:
        raw_target = expected_target

    clean_target = raw_target
    for prefix in ("\\\\?\\", "\\??\\"):
        if clean_target.startswith(prefix):
            clean_target = clean_target[len(prefix) :]

    target_path = Path(clean_target) if clean_target else (Path(expected_target) if expected_target else None)
    if target_path is not None and not target_path.is_absolute():
        target_path = (path.parent / target_path)

    target_exists = False
    try:
        target_exists = path.exists() and (target_path.exists() if target_path is not None else True)
    except OSError:
        target_exists = False

    if target_exists:
        return {
            "path": os.fspath(path),
            "source": source,
            "batch_id": batch_id,
            "target": os.fspath(target_path) if target_path else clean_target,
            "status": "healthy",
            "tier": "green",
            "hint": "External link target is mounted and accessible.",
        }

    # Determine likely external volume mount hint
    target_str = os.fspath(target_path) if target_path else clean_target
    mount_hint = ""
    norm = target_str.replace("\\", "/")
    if norm.startswith("/Volumes/"):
        parts = [p for p in norm.split("/") if p]
        if len(parts) >= 2:
            mount_hint = f"/Volumes/{parts[1]}"
    elif len(target_str) >= 2 and target_str[1] == ":":
        mount_hint = target_str[:2] + "\\"

    hint = (
        f"Broken external link: target '{target_str}' is unreachable. "
        + (f"Reconnect external drive '{mount_hint}' or run DingSlim Undo." if mount_hint else "Verify target path or restore via Undo Ledger.")
    )
    return {
        "path": os.fspath(path),
        "source": source,
        "batch_id": batch_id,
        "target": target_str,
        "status": "broken_link",
        "tier": "red",
        "hint": hint,
    }


def audit_migration_links(
    *,
    ledger: UndoLedger | None = None,
    home: str | os.PathLike[str] | None = None,
    extra_paths: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Read-only check for dangling symlinks/NTFS junctions from Safe Mover or manual AI model offloads."""
    t0 = time.monotonic()
    base_home = Path(home).expanduser() if home is not None else Path.home()
    checked: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    # 1. Inspect completed Safe Mover batches that created a link
    if ledger is not None:
        for batch in ledger.list_batches(limit=200):
            if batch.get("status") == "completed" and batch.get("link_created"):
                sp = Path(str(batch["source_path"]))
                key = os.path.abspath(os.fspath(sp))
                seen_paths.add(key)
                rec = _inspect_single_link(
                    sp,
                    expected_target=str(batch.get("dest_path", "")),
                    source="ledger",
                    batch_id=str(batch.get("batch_id", "")),
                )
                if rec is not None:
                    checked.append(rec)

    # 2. Inspect well-known AI offload locations (only reported if they are links)
    well_known = [
        base_home / ".ollama" / "models",
        base_home / ".cache" / "huggingface",
        base_home / ".lmstudio" / "models",
        base_home / ".cache" / "uv",
        base_home / ".pnpm-store",
        base_home / "Library" / "Developer" / "Xcode" / "Archives",
    ]
    for raw in extra_paths or ():
        well_known.append(Path(os.path.expanduser(str(raw))))

    for cand in well_known:
        key = os.path.abspath(os.fspath(cand))
        if key in seen_paths:
            continue
        seen_paths.add(key)
        rec = _inspect_single_link(cand, source="well_known")
        if rec is not None:
            checked.append(rec)

    broken = [x for x in checked if x["status"] != "healthy"]
    healthy = [x for x in checked if x["status"] == "healthy"]

    return {
        "dry_run": True,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "summary": {
            "total_links": len(checked),
            "healthy_count": len(healthy),
            "broken_count": len(broken),
        },
        "links": checked,
    }


def generate_offload_env_hints(
    dest_root: str | os.PathLike[str],
    *,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Generate native environment variable configs to route AI models & caches to an external drive."""
    plat = (platform_name or sys.platform).lower()
    raw_root = os.fspath(dest_root).strip().rstrip("/\\")
    if not raw_root:
        raise ValueError("dest_root must be a non-empty path (e.g. /Volumes/FastSSD/AI or D:\\AI).")

    sep = "\\" if plat.startswith("win") else "/"
    vars_map = {
        "OLLAMA_MODELS": f"{raw_root}{sep}ollama-models",
        "HF_HOME": f"{raw_root}{sep}huggingface",
        "UV_CACHE_DIR": f"{raw_root}{sep}uv-cache",
        "PIP_CACHE_DIR": f"{raw_root}{sep}pip-cache",
        "PNPM_STORE_DIR": f"{raw_root}{sep}pnpm-store",
        "PLAYWRIGHT_BROWSERS_PATH": f"{raw_root}{sep}ms-playwright",
    }

    posix_lines = [
        "# DingSlim AI Offload Environment Variables (add to ~/.zshrc or ~/.bashrc)",
        *[f'export {k}="{v}"' for k, v in vars_map.items()],
    ]
    ps_lines = [
        "# DingSlim AI Offload Environment Variables (PowerShell User Scope)",
        *[f'[Environment]::SetEnvironmentVariable("{k}", "{v}", "User")' for k, v in vars_map.items()],
    ]

    return {
        "dest_root": raw_root,
        "variables": vars_map,
        "posix_shell": "\n".join(posix_lines),
        "powershell": "\n".join(ps_lines),
        "note": "Prefer native env vars for new downloads; use DingSlim Safe Mover (SHA-256 + Symlink/Junction) to migrate existing folders.",
    }


# ---------------------------------------------------------------------------
# 3. Cross-Platform Purgeable / Ghost Space Audit (Read-Only + Safe Commands)
# ---------------------------------------------------------------------------


def audit_purgeable_space(
    *,
    home: str | os.PathLike[str] | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Read-only inspection of OS-managed 'ghost/purgeable' space with safe official cleanup commands."""
    t0 = time.monotonic()
    plat = (platform_name or sys.platform).lower()
    base_home = Path(home).expanduser() if home is not None else Path.home()
    items: list[dict[str, Any]] = []

    if plat == "darwin":
        # 1. APFS Local Time Machine Snapshots
        snaps = detect_apfs_local_snapshots() if home is None else []
        if snaps:
            items.append(
                {
                    "id": "apfs_local_snapshots",
                    "category": "purgeable_apfs_snapshots",
                    "tier": "amber",
                    "count": len(snaps),
                    "size_bytes": 0,
                    "size_mb": 0.0,
                    "path": "/",
                    "reason": f"{len(snaps)} APFS local Time Machine snapshot(s) present; macOS may hold deleted blocks until thinned.",
                    "safe_command": "tmutil thinlocalsnapshots / 10000000000 4",
                }
            )

        mac_targets = [
            (
                "ios_device_backups",
                "Library/Application Support/MobileSync/Backup",
                "amber",
                "Local iPhone/iPad backups stored on boot SSD.",
                "Review in Finder -> iPhone -> Manage Backups (or migrate via DingSlim Safe Mover).",
            ),
            (
                "xcode_core_simulators",
                "Library/Developer/CoreSimulator/Devices",
                "amber",
                "Xcode iOS/watchOS Simulator device data.",
                "xcrun simctl delete unavailable",
            ),
            (
                "apple_mail_downloads",
                "Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
                "green",
                "Cached Apple Mail downloaded attachments.",
                "Review & move stale attachments to OS Trash via DingSlim WebUI.",
            ),
        ]
        for item_id, rel, tier, reason, cmd in mac_targets:
            cand = base_home / rel
            if not cand.exists() or is_reparse_or_symlink(cand):
                continue
            alloc_b, logical_b, _ = _safe_dir_usage_no_hydrate(cand, in_cloud=False)
            if alloc_b < 1024 * 1024:
                continue
            items.append(
                {
                    "id": item_id,
                    "category": "purgeable_os_storage",
                    "tier": tier,
                    "size_bytes": alloc_b,
                    "size_mb": _mb(alloc_b),
                    "logical_mb": _mb(logical_b),
                    "path": os.fspath(cand),
                    "reason": reason,
                    "safe_command": cmd,
                }
            )

    elif plat.startswith("win"):
        # Windows WSL2 virtual disks & hibernation file (strictly read-only)
        pkg_root = base_home / "AppData" / "Local" / "Packages"
        if pkg_root.is_dir():
            try:
                for pkg in sorted(pkg_root.iterdir()):
                    vhdx = pkg / "LocalState" / "ext4.vhdx"
                    if vhdx.is_file():
                        st = os.lstat(vhdx)
                        if st.st_size >= 10 * 1024 * 1024:
                            items.append(
                                {
                                    "id": f"wsl_vhdx_{pkg.name}",
                                    "category": "purgeable_wsl_vhdx",
                                    "tier": "amber",
                                    "size_bytes": int(st.st_size),
                                    "size_mb": _mb(int(st.st_size)),
                                    "path": os.fspath(vhdx),
                                    "reason": f"WSL2 virtual disk ({pkg.name}) does not auto-shrink after deleting Linux files.",
                                    "safe_command": "wsl --shutdown && wsl --manage <DistroName> --set-sparse true",
                                }
                            )
            except OSError:
                pass

        hiber = Path("C:\\hiberfil.sys")
        if home is None and hiber.exists():
            try:
                sz = os.lstat(hiber).st_size
                items.append(
                    {
                        "id": "windows_hiberfil",
                        "category": "purgeable_os_storage",
                        "tier": "amber",
                        "size_bytes": int(sz),
                        "size_mb": _mb(int(sz)),
                        "path": os.fspath(hiber),
                        "reason": "Windows hibernation file reserves a large portion of RAM on C:.",
                        "safe_command": "powercfg /h /type reduced  # (Run in elevated terminal only if desired)",
                    }
                )
            except OSError:
                pass

        win_temp = base_home / "AppData" / "Local" / "Temp"
        if win_temp.is_dir():
            alloc_b, _, _ = _safe_dir_usage_no_hydrate(win_temp, in_cloud=False)
            if alloc_b >= 10 * 1024 * 1024:
                items.append(
                    {
                        "id": "windows_user_temp",
                        "category": "purgeable_temp",
                        "tier": "green",
                        "size_bytes": alloc_b,
                        "size_mb": _mb(alloc_b),
                        "path": os.fspath(win_temp),
                        "reason": "Accumulated Windows user temporary files.",
                        "safe_command": "Run Windows Storage Sense or clean stale items via DingSlim WebUI.",
                    }
                )
    else:
        # Linux journal / user cache
        cache_dir = base_home / ".cache"
        if cache_dir.is_dir():
            alloc_b, _, _ = _safe_dir_usage_no_hydrate(cache_dir, in_cloud=False, max_files=15000)
            if alloc_b >= 50 * 1024 * 1024:
                items.append(
                    {
                        "id": "linux_user_cache",
                        "category": "purgeable_temp",
                        "tier": "amber",
                        "size_bytes": alloc_b,
                        "size_mb": _mb(alloc_b),
                        "path": os.fspath(cache_dir),
                        "reason": "Accumulated Linux ~/.cache directories.",
                        "safe_command": "Inspect with `dingslim scan ~/.cache` before trashing.",
                    }
                )

    items.sort(key=lambda x: (-int(x.get("size_bytes", 0)), x["id"]))
    total_b = sum(int(x.get("size_bytes", 0)) for x in items)

    return {
        "dry_run": True,
        "platform": plat,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "summary": {
            "item_count": len(items),
            "total_bytes": total_b,
            "total_mb": _mb(total_b),
        },
        "items": items,
    }


# ---------------------------------------------------------------------------
# 4. Low-Overhead Watermark Watch & Schedule Generator
# ---------------------------------------------------------------------------


def _send_os_notification(title: str, body: str) -> bool:
    """Best-effort native desktop notification with zero third-party deps."""
    try:
        if sys.platform == "darwin":
            safe_t = title.replace('"', '\\"')
            safe_b = body.replace('"', '\\"')
            proc = subprocess.run(
                ["osascript", "-e", f'display notification "{safe_b}" with title "{safe_t}"'],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            return proc.returncode == 0
        if sys.platform.startswith("linux") and shutil.which("notify-send"):
            proc = subprocess.run(
                ["notify-send", title, body],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        pass
    return False


def watch_state_path(data_dir: str | os.PathLike[str] | None = None) -> Path:
    return default_data_dir(data_dir) / "watch_state.json"


def load_watch_state(data_dir: str | os.PathLike[str] | None = None) -> dict[str, Any] | None:
    p = watch_state_path(data_dir)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def run_watch_check(
    *,
    policy: dict[str, Any] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
    ledger: UndoLedger | None = None,
    volumes: list[dict[str, Any]] | None = None,
    notify: bool = False,
    persist: bool = True,
) -> dict[str, Any]:
    """Fast (<0.5s) watermark + broken-link watch check; persists compact watch_state.json."""
    cfg = policy if policy is not None else load_policy(data_dir=data_dir)
    vols = list_volumes() if volumes is None else list(volumes)

    alerts: list[dict[str, Any]] = []
    volume_checks: list[dict[str, Any]] = []
    worst = "OK"
    rank = {"OK": 0, "WARN": 1, "LIMIT": 2, "STOP": 3}

    for v in vols:
        mount = str(v.get("mount", ""))
        if not mount:
            continue
        res = evaluate_disk_budget(mount, 0.0, policy=cfg, volumes=vols)
        st = res["status"]
        if rank.get(st, 0) > rank.get(worst, 0):
            worst = st
        row = {
            "mount": mount,
            "label": str(v.get("label", mount)),
            "status": st,
            "used_pct": res["used_pct"],
            "free_mb": res["free_mb"],
            "recommendation": res["recommendation"],
        }
        volume_checks.append(row)
        if st in ("WARN", "LIMIT", "STOP"):
            alerts.append(row)

    link_audit = audit_migration_links(ledger=ledger)
    broken_count = int(link_audit["summary"]["broken_count"])

    state = {
        "checked_at": _utc_now(),
        "platform": platform.system(),
        "overall_status": worst,
        "alert_count": len(alerts),
        "broken_links_count": broken_count,
        "volumes": volume_checks,
        "alerts": alerts,
        "notified": False,
    }

    if notify and (alerts or broken_count > 0):
        msg_parts: list[str] = []
        if alerts:
            top = alerts[0]
            msg_parts.append(f"{top['mount']} at {top['used_pct']}% ({top['status']})")
        if broken_count > 0:
            msg_parts.append(f"{broken_count} broken external link(s)")
        state["notified"] = _send_os_notification("DingSlim Disk Watch", " · ".join(msg_parts))

    if persist:
        p = watch_state_path(data_dir)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass

    return state


def render_schedule_config(
    *,
    interval_hours: int = 6,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Render read-only native OS schedule templates (launchd / schtasks / cron). Never installs automatically."""
    hrs = max(1, min(int(interval_hours), 168))
    secs = hrs * 3600
    plat = (platform_name or sys.platform).lower()

    launchd_plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.dingkit.dingslim.watch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/env</string>
    <string>uvx</string>
    <string>dingslim</string>
    <string>watch</string>
    <string>--notify</string>
  </array>
  <key>StartInterval</key><integer>{secs}</integer>
  <key>RunAtLoad</key><true/>
</dict>
</plist>"""

    win_cmd = (
        f'schtasks /Create /SC HOURLY /MO {hrs} /TN "DingSlimDiskWatch" '
        '/TR "uvx dingslim watch --notify" /F'
    )
    cron_line = f"0 */{hrs} * * * uvx dingslim watch --notify"

    return {
        "interval_hours": hrs,
        "platform": plat,
        "macos_launchd_path": "~/Library/LaunchAgents/dev.dingkit.dingslim.watch.plist",
        "macos_launchd_plist": launchd_plist,
        "windows_schtasks_cmd": win_cmd,
        "linux_cron_line": cron_line,
        "note": "Read-only template only. Review and install manually if you want periodic low-water alerts.",
    }
