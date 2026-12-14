"""DingSlim v2 Unified AI Disk & Governance Policy engine (pure Python stdlib).

Manages ~/.dingslim/policy.json validation, deterministic disk watermark budgeting
(80/90/95% + boot-drive free floor), path compliance checks, and storage-tier advice.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .safety import (
    classify_storage_tier,
    detect_cloud_roots,
    is_cloud_placeholder,
    is_in_cloud_sync_path,
    is_protected_path,
    list_volumes,
)

POLICY_SCHEMA_VERSION = "2.0.0"

_VALID_LANGUAGES = frozenset({"en", "zh", "bilingual"})
_VALID_STRICTNESS = frozenset({"advisory", "standard", "strict"})
_VALID_CLIENTS = frozenset(
    {"agents_md", "claude_code", "codex", "cursor", "windsurf", "gemini_cli", "antigravity"}
)
_VALID_SCOPES = frozenset({"global", "project"})
_VALID_FORMATS = frozenset({"markdown_block", "cursor_mdc", "windsurf_md"})
_VALID_ACTIONS = frozenset(
    {"read", "write", "create_repo", "install_deps", "create_db", "backup_copy", "delete", "move"}
)
_VALID_CATEGORIES = frozenset(
    {
        "active_git_repo",
        "dependency_tree",
        "active_sqlite_db",
        "llm_weights_bulk",
        "vm_or_container_image",
        "office_deliverable",
        "pdf_report",
        "media_raw_footage",
        "cold_project_archive",
        "scratch_temp",
        "backup_snapshot",
    }
)

_BAK_SPRAWL_RE = re.compile(r"(?:\.bak(?:[-_.][\w-]+)?|_copy(?:[-_.]\d+)?|\s+copy(?:\s+\d+)?)(?:\.[^./\\]+)?$", re.I)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_data_dir(data_dir: str | os.PathLike[str] | None = None) -> Path:
    if data_dir:
        return Path(os.fspath(data_dir)).expanduser()
    env_dir = os.environ.get("DINGSLIM_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".dingslim"


def default_policy_path(data_dir: str | os.PathLike[str] | None = None) -> Path:
    return default_data_dir(data_dir) / "policy.json"


def _detect_client_presence(home: Path) -> dict[str, bool]:
    """Detect which global AI coding clients exist on this machine."""
    return {
        "claude_code": (home / ".claude").exists(),
        "codex": (home / ".codex").exists(),
        "gemini_cli": (home / ".gemini").exists(),
        "windsurf": (home / ".codeium" / "windsurf").exists(),
    }


def build_default_policy(
    *,
    detect_existing_clients: bool = True,
    home: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Build a valid DingSlim v2 default policy.json structure."""
    base_home = Path(home).expanduser() if home is not None else Path.home()
    present = _detect_client_presence(base_home) if detect_existing_clients else {}

    def _global_enabled(client: str, fallback: bool) -> bool:
        if not detect_existing_clients:
            return fallback
        if any(present.values()):
            return bool(present.get(client, False))
        return fallback

    return {
        "schema_version": POLICY_SCHEMA_VERSION,
        "updated_at": _utc_now(),
        "profile": {
            "name": "default-dev",
            "language": "en",
            "strictness": "standard",
            "max_compiled_chars": 2400,
        },
        "watermarks": {
            "warn_pct": 80,
            "limit_pct": 90,
            "stop_pct": 95,
            "large_write_warn_mb": 1024,
            "min_free_gb_floor": 15,
        },
        "storage_tiers": {
            "local_ssd": {
                "paths": ["~/Projects", "~/work", "~/Code", "C:\\Projects"],
                "recommended_categories": [
                    "active_git_repo",
                    "active_sqlite_db",
                    "ide_workspace",
                    "hot_build_cache",
                    "installed_app",
                ],
                "forbidden_categories": [
                    "llm_weights_bulk",
                    "cold_video_archive",
                    "old_installer_90d",
                    "duplicate_downloads",
                ],
            },
            "cloud_sync": {
                "paths": [
                    "~/Google Drive",
                    "~/Library/CloudStorage/GoogleDrive-*",
                    "~/Library/Mobile Documents/com~apple~CloudDocs",
                    "~/Library/CloudStorage/OneDrive-*",
                    "~/Library/CloudStorage/Dropbox",
                    "~/OneDrive",
                    "~/Dropbox",
                    "G:\\My Drive",
                ],
                "auto_detect_providers": ["google_drive", "icloud_drive", "onedrive", "dropbox"],
                "recommended_categories": [
                    "office_deliverable",
                    "pdf_report",
                    "contract_finance_doc",
                    "cross_device_notes",
                    "lightweight_template",
                ],
                "forbidden_categories": [
                    "active_git_repo",
                    "dependency_tree",
                    "active_sqlite_db",
                    "llm_weights_bulk",
                    "vm_or_container_image",
                    "build_output",
                ],
                "forbidden_patterns": [
                    ".git",
                    "node_modules",
                    ".venv",
                    "venv",
                    ".conda",
                    "__pycache__",
                    ".next",
                    "target",
                    "DerivedData",
                    "*-wal",
                    "*-shm",
                    "*.sqlite-wal",
                    "*.sqlite-shm",
                    "*.gguf",
                    "*.safetensors",
                    "*.vmdk",
                    "*.vhdx",
                    "*.qcow2",
                    "*.raw",
                    "Docker.raw",
                ],
                "prevent_hydration": True,
            },
            "external_bulk": {
                "paths": ["/Volumes/*", "D:\\", "E:\\"],
                "recommended_categories": [
                    "llm_weights_bulk",
                    "cold_project_archive",
                    "xcode_archives",
                    "media_raw_footage",
                    "verified_snapshot_backup",
                ],
                "forbidden_categories": ["unverified_cut_paste"],
                "preferred_link_mode": "auto",
                "require_sha256_verify": True,
            },
            "remote_compute": {
                "paths": ["/Volumes/SMB-*", "\\\\NAS\\"],
                "recommended_categories": [
                    "shared_llm_hub",
                    "team_source_of_truth",
                    "encrypted_cold_backup",
                ],
                "forbidden_categories": ["unauthorized_write", "direct_prod_mutation"],
                "default_access": "read_only",
                "hosts": [],
            },
        },
        "modules": {
            "disk_policy": {
                "enabled": True,
                "require_preflight_mcp": True,
                "route_models_off_boot_drive": True,
                "forbid_dev_artifacts_in_cloud": True,
                "stale_cache_days": 60,
            },
            "workspace_hygiene": {
                "enabled": True,
                "forbid_bak_sprawl_in_git": True,
                "scratch_dir_name": "scratch",
                "deliverable_naming": "semantic_date",
                "forbid_silent_overwrite": True,
                "max_non_git_backups": 1,
            },
            "mutation_safety": {
                "enabled": True,
                "dry_run_list_only": True,
                "forbid_rm_rf": True,
                "require_os_trash": True,
                "require_sha256_for_dedup": True,
                "require_undo_ledger": True,
            },
            "security_boundary": {
                "enabled": True,
                "prod_and_remote_read_only": True,
                "require_human_approval_for": [
                    "delete",
                    "overwrite",
                    "external_send",
                    "permission_change",
                    "paid_action",
                    "service_restart",
                    "prod_db_write",
                ],
                "local_first_processing": True,
            },
            "scope_anti_slop": {
                "enabled": False,
                "max_file_lines": 500,
                "parking_lot_file": "PARKING_LOT.md",
            },
        },
        "protected_paths": {
            "use_builtin_denylist": True,
            "custom_globs": [],
            "credential_patterns": [
                ".ssh",
                ".gnupg",
                ".aws",
                ".kube",
                "Keychains",
                ".env",
                ".env.*",
                "secrets.json",
                "*.pem",
                "*.key",
                "*.p12",
                "id_rsa",
                "id_ed25519",
            ],
        },
        "sync": {
            "marker_prefix": "DINGSLIM:POLICY",
            "create_backup_before_sync": True,
            "project_roots": [],
            "targets": [
                {
                    "client": "claude_code",
                    "scope": "global",
                    "enabled": _global_enabled("claude_code", True),
                    "path": "~/.claude/CLAUDE.md",
                    "format": "markdown_block",
                    "max_chars": 8000,
                },
                {
                    "client": "codex",
                    "scope": "global",
                    "enabled": _global_enabled("codex", True),
                    "path": "~/.codex/AGENTS.md",
                    "format": "markdown_block",
                    "max_chars": 16000,
                },
                {
                    "client": "gemini_cli",
                    "scope": "global",
                    "enabled": _global_enabled("gemini_cli", True),
                    "path": "~/.gemini/GEMINI.md",
                    "format": "markdown_block",
                    "max_chars": 12000,
                },
                {
                    "client": "windsurf",
                    "scope": "global",
                    "enabled": _global_enabled("windsurf", False),
                    "path": "~/.codeium/windsurf/memories/global_rules.md",
                    "format": "markdown_block",
                    "max_chars": 5500,
                },
                {
                    "client": "agents_md",
                    "scope": "project",
                    "enabled": False,
                    "path": "AGENTS.md",
                    "format": "markdown_block",
                    "max_chars": 16000,
                },
                {
                    "client": "cursor",
                    "scope": "project",
                    "enabled": False,
                    "path": ".cursor/rules/dingslim-guard.mdc",
                    "format": "cursor_mdc",
                    "max_chars": 8000,
                },
                {
                    "client": "windsurf",
                    "scope": "project",
                    "enabled": False,
                    "path": ".windsurf/rules/dingslim-guard.md",
                    "format": "windsurf_md",
                    "max_chars": 11500,
                },
                {
                    "client": "antigravity",
                    "scope": "project",
                    "enabled": False,
                    "path": ".agents/rules/dingslim-guard.md",
                    "format": "markdown_block",
                    "max_chars": 20000,
                },
            ],
        },
        "mcp": {
            "read_only_enforced": True,
            "audit_log_enabled": True,
            "audit_log_retention_days": 30,
            "max_cleanup_scan_items": 100,
        },
    }


def validate_policy(data: Any) -> tuple[bool, list[str]]:
    """Validate policy.json against DingSlim v2 schema and non-downgrade safety invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return False, ["Policy root must be a JSON object."]

    if data.get("schema_version") != POLICY_SCHEMA_VERSION:
        errors.append(f"schema_version must be '{POLICY_SCHEMA_VERSION}'.")

    for req in ("profile", "watermarks", "storage_tiers", "modules", "protected_paths", "sync"):
        if not isinstance(data.get(req), dict):
            errors.append(f"Missing or invalid object section: '{req}'.")

    if errors:
        return False, errors

    profile = data["profile"]
    if profile.get("language") not in _VALID_LANGUAGES:
        errors.append(f"profile.language must be one of {sorted(_VALID_LANGUAGES)}.")
    if profile.get("strictness") not in _VALID_STRICTNESS:
        errors.append(f"profile.strictness must be one of {sorted(_VALID_STRICTNESS)}.")
    max_chars = profile.get("max_compiled_chars", 2400)
    if not isinstance(max_chars, int) or max_chars < 800 or max_chars > 5500:
        errors.append("profile.max_compiled_chars must be an integer between 800 and 5500.")

    wm = data["watermarks"]
    try:
        w = int(wm["warn_pct"])
        l = int(wm["limit_pct"])
        s = int(wm["stop_pct"])
        if not (50 <= w < l < s <= 99):
            errors.append("watermarks must satisfy 50 <= warn_pct < limit_pct < stop_pct <= 99.")
        if int(wm["large_write_warn_mb"]) < 64:
            errors.append("watermarks.large_write_warn_mb must be >= 64.")
    except (KeyError, TypeError, ValueError):
        errors.append("watermarks requires integer warn_pct, limit_pct, stop_pct, and large_write_warn_mb.")

    tiers = data["storage_tiers"]
    for tname in ("local_ssd", "cloud_sync", "external_bulk", "remote_compute"):
        if not isinstance(tiers.get(tname), dict):
            errors.append(f"storage_tiers.{tname} must be an object.")
    if tiers.get("external_bulk", {}).get("require_sha256_verify") is not True:
        errors.append("Invariant violated: storage_tiers.external_bulk.require_sha256_verify must be true.")
    if tiers.get("remote_compute", {}).get("default_access") != "read_only":
        errors.append("Invariant violated: storage_tiers.remote_compute.default_access must be 'read_only'.")

    mods = data["modules"]
    mut = mods.get("mutation_safety", {})
    for inv in ("dry_run_list_only", "forbid_rm_rf", "require_os_trash", "require_sha256_for_dedup", "require_undo_ledger"):
        if mut.get(inv) is not True:
            errors.append(f"Invariant violated: modules.mutation_safety.{inv} must be true.")

    scope_mod = mods.get("scope_anti_slop")
    if scope_mod is not None:
        if not isinstance(scope_mod, dict):
            errors.append("modules.scope_anti_slop must be an object.")
        else:
            mfl = scope_mod.get("max_file_lines", 500)
            if isinstance(mfl, bool) or not isinstance(mfl, int) or not (100 <= mfl <= 2000):
                errors.append("modules.scope_anti_slop.max_file_lines must be an integer between 100 and 2000.")
            plf = scope_mod.get("parking_lot_file", "PARKING_LOT.md")
            if (
                not isinstance(plf, str)
                or not plf.strip()
                or "/" in plf
                or "\\" in plf
                or ".." in plf
            ):
                errors.append("modules.scope_anti_slop.parking_lot_file must be a safe single filename.")

    prot = data["protected_paths"]
    if prot.get("use_builtin_denylist") is not True:
        errors.append("Invariant violated: protected_paths.use_builtin_denylist must be true.")

    sync = data["sync"]
    if sync.get("marker_prefix") != "DINGSLIM:POLICY":
        errors.append("sync.marker_prefix must be 'DINGSLIM:POLICY'.")
    targets = sync.get("targets")
    if not isinstance(targets, list) or not targets:
        errors.append("sync.targets must be a non-empty list.")
    else:
        for idx, tgt in enumerate(targets):
            if not isinstance(tgt, dict):
                errors.append(f"sync.targets[{idx}] must be an object.")
                continue
            if tgt.get("client") not in _VALID_CLIENTS:
                errors.append(f"sync.targets[{idx}].client invalid: {tgt.get('client')!r}.")
            if tgt.get("scope") not in _VALID_SCOPES:
                errors.append(f"sync.targets[{idx}].scope invalid: {tgt.get('scope')!r}.")
            if not isinstance(tgt.get("path"), str) or not tgt["path"].strip():
                errors.append(f"sync.targets[{idx}].path must be a non-empty string.")
            fmt = tgt.get("format", "markdown_block")
            if fmt not in _VALID_FORMATS:
                errors.append(f"sync.targets[{idx}].format invalid: {fmt!r}.")

    mcp_cfg = data.get("mcp", {})
    if isinstance(mcp_cfg, dict) and mcp_cfg.get("read_only_enforced", True) is not True:
        errors.append("Invariant violated: mcp.read_only_enforced must be true.")

    return len(errors) == 0, errors


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_policy(
    policy_path: str | os.PathLike[str] | None = None,
    *,
    data_dir: str | os.PathLike[str] | None = None,
    auto_create: bool = False,
) -> dict[str, Any]:
    """Load and validate policy.json; falls back to defaults if absent (optionally creating it)."""
    path = Path(os.fspath(policy_path)).expanduser() if policy_path else default_policy_path(data_dir)
    if not path.is_file():
        cfg = build_default_policy()
        if auto_create:
            save_policy(cfg, policy_path=path)
        return cfg

    raw = json.loads(path.read_text(encoding="utf-8"))
    defaults = build_default_policy(detect_existing_clients=False)
    merged = _deep_merge(defaults, raw)
    # Preserve explicit user targets list rather than extending
    if isinstance(raw.get("sync"), dict) and isinstance(raw["sync"].get("targets"), list):
        merged["sync"]["targets"] = copy.deepcopy(raw["sync"]["targets"])
    ok, errs = validate_policy(merged)
    if not ok:
        raise ValueError("Invalid DingSlim policy.json: " + "; ".join(errs))
    return merged


def save_policy(
    data: dict[str, Any],
    policy_path: str | os.PathLike[str] | None = None,
    *,
    data_dir: str | os.PathLike[str] | None = None,
) -> Path:
    """Validate and atomically save policy.json."""
    to_save = copy.deepcopy(data)
    to_save["updated_at"] = _utc_now()
    ok, errs = validate_policy(to_save)
    if not ok:
        raise ValueError("Refused to save invalid policy.json: " + "; ".join(errs))

    path = Path(os.fspath(policy_path)).expanduser() if policy_path else default_policy_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(to_save, ensure_ascii=False, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".policy.", suffix=".tmp", dir=os.fspath(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


# ---------------------------------------------------------------------------
# Deterministic Runtime Guardrail Evaluators (shared by CLI, WebUI & MCP)
# ---------------------------------------------------------------------------


def _nearest_existing_ancestor(path: Path) -> Path:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            break
        cur = cur.parent
    return cur


def _find_git_ancestor(path: Path) -> Path | None:
    cur = path if path.is_dir() else path.parent
    for _ in range(32):
        try:
            if (cur / ".git").exists():
                return cur
        except OSError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _match_volume_for_path(target_path: str, volumes: list[dict[str, Any]]) -> dict[str, Any] | None:
    raw_norm = os.path.expanduser(target_path).replace("\\", "/")
    has_posix_mount = any(str(v.get("mount", "")).startswith("/") for v in volumes)
    if raw_norm.startswith("/") and has_posix_mount:
        norm_t = raw_norm.lower()
    else:
        norm_t = os.path.abspath(os.path.expanduser(target_path)).replace("\\", "/").lower()
    best: dict[str, Any] | None = None
    best_len = -1
    for v in volumes:
        m = str(v.get("mount", "")).replace("\\", "/").lower()
        if not m:
            continue
        m_cmp = m.rstrip("/") or "/"
        matched = (m_cmp == "/" and norm_t.startswith("/")) or norm_t == m_cmp or norm_t.startswith(m_cmp + "/")
        if matched and len(m_cmp) > best_len:
            best = v
            best_len = len(m_cmp)
    return best


def evaluate_disk_budget(
    path: str | os.PathLike[str],
    planned_write_mb: float = 0.0,
    *,
    policy: dict[str, Any] | None = None,
    volumes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate volume headroom against 80/90/95% watermarks and boot-drive free floor."""
    cfg = policy if policy is not None else load_policy()
    wm = cfg["watermarks"]
    warn_pct = int(wm["warn_pct"])
    limit_pct = int(wm["limit_pct"])
    stop_pct = int(wm["stop_pct"])
    large_warn_mb = float(wm["large_write_warn_mb"])
    min_free_gb_floor = float(wm.get("min_free_gb_floor", 15))
    planned = max(0.0, float(planned_write_mb))

    raw = os.fspath(path).strip()
    if not raw:
        raise ValueError("path must be a non-empty string.")
    expanded = os.path.expanduser(raw)
    vols = list_volumes() if volumes is None else list(volumes)

    matched_vol = _match_volume_for_path(expanded, vols)
    if matched_vol is not None:
        total_b = int(matched_vol.get("total_bytes", 0))
        used_b = int(matched_vol.get("used_bytes", 0))
        free_b = int(matched_vol.get("free_bytes", 0))
        mount = str(matched_vol.get("mount", "/"))
        is_system = bool(matched_vol.get("is_system", False))
    else:
        anc = _nearest_existing_ancestor(Path(os.path.abspath(expanded)))
        usage = shutil.disk_usage(anc)
        total_b, used_b, free_b = usage.total, usage.used, usage.free
        mount = os.fspath(anc)
        is_system = mount in ("/", "C:\\")

    total_mb = round(total_b / (1024 * 1024), 1)
    free_mb = round(free_b / (1024 * 1024), 1)
    used_pct = round((used_b / total_b) * 100.0, 1) if total_b > 0 else 100.0

    projected_free_mb = free_mb - planned
    projected_used_pct = (
        round(((total_mb - max(0.0, projected_free_mb)) / total_mb) * 100.0, 1) if total_mb > 0 else 100.0
    )

    cloud_cfg = cfg["storage_tiers"].get("cloud_sync", {})
    tier = classify_storage_tier(
        expanded,
        cloud_roots=cloud_cfg.get("paths"),
        external_roots=cfg["storage_tiers"].get("external_bulk", {}).get("paths"),
        remote_roots=cfg["storage_tiers"].get("remote_compute", {}).get("paths"),
    )

    floor_mb = min_free_gb_floor * 1024.0
    strictness = cfg["profile"].get("strictness", "standard")

    if projected_used_pct >= stop_pct or projected_free_mb <= 0 or (is_system and projected_free_mb < floor_mb):
        status = "STOP"
        verdict = "deny" if strictness != "advisory" else "allow_with_warning"
    elif projected_used_pct >= limit_pct or (used_pct >= limit_pct and planned >= 100.0):
        status = "LIMIT"
        verdict = "deny" if strictness == "strict" else "redirect_recommended"
    elif projected_used_pct >= warn_pct or planned >= large_warn_mb:
        status = "WARN"
        verdict = "allow_with_warning"
    else:
        status = "OK"
        verdict = "allow"

    # Find best fallback volume with ample headroom
    fallback: dict[str, Any] | None = None
    best_free = -1.0
    for v in vols:
        vmount = str(v.get("mount", ""))
        if vmount == mount:
            continue
        v_free_mb = float(v.get("free_bytes", 0)) / (1024 * 1024)
        v_used_pct = float(v.get("used_pct", 100.0))
        if v_used_pct < warn_pct and v_free_mb > max(planned + 1024.0, 2048.0) and v_free_mb > best_free:
            best_free = v_free_mb
            vtier = classify_storage_tier(vmount)
            fallback = {"mount": vmount, "tier": vtier, "free_mb": round(v_free_mb, 1)}

    if status == "STOP":
        rec = (
            f"BLOCKED ({status}): {mount} would reach {projected_used_pct}% used "
            f"({round(projected_free_mb, 1)} MiB free, floor {int(min_free_gb_floor)} GiB). "
            + (
                f"Redirect write to {fallback['mount']} ({fallback['free_mb']} MiB free)."
                if fallback
                else "Free space via DingSlim cleanup or attach an external SSD before writing."
            )
        )
    elif status == "LIMIT":
        rec = (
            f"LIMIT ({projected_used_pct}% >= {limit_pct}%): Avoid non-essential large writes on {mount}. "
            + (
                f"Recommended target: {fallback['mount']} ({fallback['free_mb']} MiB free)."
                if fallback
                else "Prefer external SSD / remote compute node or reclaim Green caches first."
            )
        )
    elif status == "WARN":
        rec = (
            f"WARN: {mount} at {used_pct}% (projected {projected_used_pct}%, planned {round(planned, 1)} MiB). "
            + (
                f"Consider routing bulk artifacts (>= {int(large_warn_mb)} MiB) to {fallback['mount']}."
                if fallback
                else "Verify volume headroom before proceeding with large artifacts."
            )
        )
    else:
        rec = f"OK: {mount} has {free_mb} MiB free ({used_pct}% used; projected {projected_used_pct}%)."

    return {
        "status": status,
        "verdict": verdict,
        "volume": {
            "mount": mount,
            "tier": tier,
            "total_mb": total_mb,
            "free_mb": free_mb,
        },
        "used_pct": used_pct,
        "projected_used_pct": projected_used_pct,
        "free_mb": free_mb,
        "watermarks": {
            "warn_pct": warn_pct,
            "limit_pct": limit_pct,
            "stop_pct": stop_pct,
        },
        "recommended_fallback": fallback,
        "recommendation": rec,
    }


def evaluate_path_action(
    path: str | os.PathLike[str],
    action: str,
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a path and validate a planned filesystem action against policy.json."""
    act = str(action).strip().lower()
    if act not in _VALID_ACTIONS:
        raise ValueError(f"Unsupported action '{action}'. Must be one of {sorted(_VALID_ACTIONS)}.")

    cfg = policy if policy is not None else load_policy()
    raw = os.fspath(path).strip()
    if not raw:
        raise ValueError("path must be a non-empty string.")
    expanded = os.path.expanduser(raw)
    abs_path = Path(os.path.abspath(expanded))
    norm_posix = expanded.replace("\\", "/")
    parts = [p for p in norm_posix.split("/") if p]
    leaf = parts[-1] if parts else ""
    leaf_low = leaf.lower()

    cloud_cfg = cfg["storage_tiers"].get("cloud_sync", {})
    ext_cfg = cfg["storage_tiers"].get("external_bulk", {})
    rem_cfg = cfg["storage_tiers"].get("remote_compute", {})
    detected_clouds = detect_cloud_roots(cloud_cfg.get("paths"))
    combined_cloud_roots = list(cloud_cfg.get("paths", [])) + [c["path"] for c in detected_clouds]

    tier = classify_storage_tier(
        expanded,
        cloud_roots=combined_cloud_roots,
        external_roots=ext_cfg.get("paths"),
        remote_roots=rem_cfg.get("paths"),
    )
    in_cloud, cloud_provider = is_in_cloud_sync_path(expanded, cloud_roots=combined_cloud_roots)
    placeholder = is_cloud_placeholder(expanded, in_cloud_root=in_cloud)

    reasons: list[str] = []
    matched_rules: list[str] = []
    safe_alt: str | None = None

    # 1. Credential / Builtin denylist / Custom protected globs
    prot, prot_reason = is_protected_path(raw, check_git_root=(act in ("delete", "move")))
    cred_patterns = cfg.get("protected_paths", {}).get("credential_patterns", [])
    is_cred = any(
        fnmatch.fnmatch(seg.lower(), pat.lower())
        for seg in parts
        for pat in cred_patterns
    )
    custom_globs = cfg.get("protected_paths", {}).get("custom_globs", [])
    custom_hit = any(
        fnmatch.fnmatch(norm_posix.lower(), os.path.expanduser(g).replace("\\", "/").lower())
        or norm_posix.lower().startswith(os.path.expanduser(g).replace("\\", "/").rstrip("/").lower() + "/")
        for g in custom_globs
        if str(g).strip()
    )

    git_ancestor = _find_git_ancestor(abs_path)

    # Determine classification
    if is_cred:
        classification = "credential"
    elif prot or custom_hit:
        classification = "protected"
    elif tier == "cloud_sync":
        classification = "cloud_sync"
    elif tier == "remote_compute":
        classification = "remote_compute"
    elif tier == "external_bulk":
        classification = "external_bulk"
    elif "/tmp/" in ("/" + norm_posix.lower().lstrip("/") + "/") or "/scratch/" in ("/" + norm_posix.lower().lstrip("/") + "/"):
        classification = "system_temp"
    elif git_ancestor is not None:
        classification = "git_repo"
    else:
        classification = "safe_workspace"

    # Evaluate decision
    decision = "allow"
    allowed = True

    if is_cred or custom_hit or prot:
        matched_rules.append("security_boundary.protected_paths")
        reasons.append(prot_reason or f"Matched protected/credential path policy ({leaf or raw}).")
        if is_cred or act != "read":
            decision = "deny"
            allowed = False
        else:
            decision = "require_human_approval"
            allowed = False
        return {
            "allowed": allowed,
            "decision": decision,
            "classification": classification,
            "storage_tier": tier,
            "is_cloud_placeholder": placeholder,
            "matched_rules": matched_rules,
            "reasons": reasons,
            "safe_alternative": None,
        }

    # 2. Cloud placeholder hydration guard
    if placeholder and act in ("read", "move", "delete"):
        matched_rules.append("cloud_sync.prevent_hydration")
        reasons.append("Target is an unhydrated cloud placeholder (dataless); reading it triggers cloud download.")
        decision = "warn" if act == "read" else "deny"
        allowed = act == "read"

    # 3. Cloud sync forbidden dev artifacts
    if in_cloud and cfg["modules"].get("disk_policy", {}).get("forbid_dev_artifacts_in_cloud", True):
        forbidden_pats = cloud_cfg.get("forbidden_patterns", [])
        pat_hit = next(
            (pat for pat in forbidden_pats if any(fnmatch.fnmatch(seg.lower(), pat.lower()) for seg in parts)),
            None,
        )
        if act in ("create_repo", "install_deps", "create_db") or (act in ("write", "move") and pat_hit):
            matched_rules.append("disk_policy.forbid_dev_artifacts_in_cloud")
            reasons.append(
                f"Forbidden inside cloud-synced storage ({cloud_provider}): "
                f"action '{act}'" + (f" matched '{pat_hit}'." if pat_hit else " risks sync corruption / CPU loops.")
            )
            decision = "deny"
            allowed = False
            local_roots = cfg["storage_tiers"]["local_ssd"].get("paths", ["~/Projects"])
            safe_alt = os.path.expanduser(local_roots[0]) if local_roots else os.path.expanduser("~/Projects")

    # 4. Remote / NAS default read-only
    if tier == "remote_compute" and act != "read":
        matched_rules.append("security_boundary.prod_and_remote_read_only")
        reasons.append("Remote/NAS/compute storage is read-only by default; explicit human approval required.")
        decision = "require_human_approval"
        allowed = False

    # 5. Deletion / move human approval gate
    if act == "delete":
        matched_rules.append("mutation_safety.dry_run_list_only")
        reasons.append("Agents must not self-execute deletions; list candidates and use DingSlim OS Trash after human approval.")
        if decision != "deny":
            decision = "require_human_approval"
            allowed = False
    elif act == "move" and decision == "allow":
        matched_rules.append("mutation_safety.require_undo_ledger")
        reasons.append("Moves should use DingSlim Safe Mover (Copy -> SHA-256 Verify -> Link -> Undo Ledger) with human confirmation.")
        decision = "require_human_approval"
        allowed = False

    # 6. Workspace hygiene: .bak sprawl inside Git repos
    hygiene = cfg["modules"].get("workspace_hygiene", {})
    if (
        hygiene.get("enabled", True)
        and hygiene.get("forbid_bak_sprawl_in_git", True)
        and git_ancestor is not None
        and act in ("write", "backup_copy")
        and (act == "backup_copy" or bool(_BAK_SPRAWL_RE.search(leaf_low)))
    ):
        matched_rules.append("workspace_hygiene.forbid_bak_sprawl_in_git")
        reasons.append(f"Avoid creating .bak/*_copy backup sprawl ('{leaf}') inside Git repo '{git_ancestor.name}'; rely on Git.")
        if decision == "allow":
            decision = "deny" if cfg["profile"].get("strictness") == "strict" else "warn"
            allowed = decision != "deny"
            safe_alt = f"Use git commit/stash or put temporary outputs in {git_ancestor / hygiene.get('scratch_dir_name', 'scratch')}"

    if not reasons:
        reasons.append(f"Action '{act}' on {classification} ({tier}) complies with DingSlim policy.")

    return {
        "allowed": allowed,
        "decision": decision,
        "classification": classification,
        "storage_tier": tier,
        "is_cloud_placeholder": placeholder,
        "matched_rules": matched_rules,
        "reasons": reasons,
        "safe_alternative": safe_alt,
    }


_CATEGORY_ADVISORY_MAP: dict[str, dict[str, Any]] = {
    "active_git_repo": {
        "tier": "local_ssd",
        "forbidden": ["cloud_sync", "remote_compute"],
        "rationale": "Active Git repos perform frequent loose-object/lock writes that corrupt inside cloud-sync folders.",
        "migration_hint": "Sync code via Git remote (GitHub/GitLab), never Google Drive/iCloud/OneDrive.",
    },
    "dependency_tree": {
        "tier": "local_ssd",
        "forbidden": ["cloud_sync"],
        "rationale": "node_modules/.venv contain tens of thousands of tiny files that stall cloud sync daemons.",
        "migration_hint": "Keep inside local project root; recreate cleanly via lockfile instead of syncing.",
    },
    "active_sqlite_db": {
        "tier": "local_ssd",
        "forbidden": ["cloud_sync", "remote_compute"],
        "rationale": "SQLite WAL (-wal/-shm) requires atomic OS file locking and shared memory unavailable in cloud/SMB mounts.",
        "migration_hint": "Keep active DB on Local SSD; export verified cold snapshots to External SSD or NAS.",
    },
    "llm_weights_bulk": {
        "tier": "external_bulk",
        "forbidden": ["cloud_sync"],
        "rationale": "Multi-GB model weights (Ollama/HF/GGUF) rapidly exhaust 256-512 GB boot SSDs and cloud quotas.",
        "migration_hint": "Migrate ~/.ollama/models or ~/.cache/huggingface via DingSlim Safe Mover (SHA-256 + Symlink/Junction).",
    },
    "vm_or_container_image": {
        "tier": "external_bulk",
        "forbidden": ["cloud_sync"],
        "rationale": "Multi-GB sparse disk images (.raw/.vmdk/.vhdx) thrash cloud sync and bloat boot SSDs.",
        "migration_hint": "Keep active VM images off cloud sync; relocate cold images to external SSD.",
    },
    "office_deliverable": {
        "tier": "cloud_sync",
        "forbidden": [],
        "rationale": "Final Office/Word/Excel/Slide deliverables benefit from version history and cross-device cloud sync.",
        "migration_hint": "Store final named deliverables in Google Drive / iCloud / OneDrive; keep draft scratch files locally.",
    },
    "pdf_report": {
        "tier": "cloud_sync",
        "forbidden": [],
        "rationale": "Immutable exported PDFs are ideal for cloud sync and cross-device reading without lock conflicts.",
        "migration_hint": None,
    },
    "media_raw_footage": {
        "tier": "external_bulk",
        "forbidden": ["local_ssd"],
        "rationale": "Raw video/photo libraries consume tens to hundreds of GB quickly and belong on fast external SSDs.",
        "migration_hint": "Move via DingSlim Safe Mover with SHA-256 verification and SQLite Undo Ledger.",
    },
    "cold_project_archive": {
        "tier": "external_bulk",
        "forbidden": ["local_ssd"],
        "rationale": "Archived projects no longer edited daily should not occupy hot Local SSD capacity.",
        "migration_hint": "Archive to external SSD or NAS after verifying SHA-256 checksum.",
    },
    "scratch_temp": {
        "tier": "local_ssd",
        "forbidden": ["cloud_sync", "remote_compute"],
        "rationale": "Transient scripts and debug artifacts should stay in local scratch/ or OS temp and be cleaned periodically.",
        "migration_hint": "Never commit scratch/ or sync temporary outputs to cloud drives.",
    },
    "backup_snapshot": {
        "tier": "external_bulk",
        "forbidden": ["local_ssd"],
        "rationale": "Backups on the same boot SSD do not protect against drive failure; use external SSD or read-only NAS vault.",
        "migration_hint": "Verify every snapshot with SHA-256 before removing source copies.",
    },
}


def advise_storage_tier(
    category: str,
    size_mb: float = 0.0,
    *,
    policy: dict[str, Any] | None = None,
    volumes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return deterministic storage tier placement advice for an artifact category and size."""
    cat = str(category).strip().lower()
    if cat not in _VALID_CATEGORIES:
        raise ValueError(f"Unsupported category '{category}'. Must be one of {sorted(_VALID_CATEGORIES)}.")

    cfg = policy if policy is not None else load_policy()
    info = dict(_CATEGORY_ADVISORY_MAP[cat])
    rec_tier = str(info["tier"])
    size_val = max(0.0, float(size_mb))
    large_warn_mb = float(cfg["watermarks"].get("large_write_warn_mb", 1024))

    # Promote oversized bulk items (>= 4 GiB) off Local SSD unless strictly required locally (git/sqlite/deps)
    if rec_tier == "local_ssd" and size_val >= max(4096.0, large_warn_mb * 4) and cat == "scratch_temp":
        rec_tier = "external_bulk"
        info["rationale"] += f" Size ({round(size_val, 1)} MiB) exceeds local scratch comfort threshold."

    vols = list_volumes() if volumes is None else list(volumes)
    roots: list[str] = []

    if rec_tier == "cloud_sync":
        detected = detect_cloud_roots(cfg["storage_tiers"]["cloud_sync"].get("paths"))
        roots = [c["path"] for c in detected]
        if not roots:
            roots = [os.path.expanduser(p) for p in cfg["storage_tiers"]["cloud_sync"].get("paths", [])[:2]]
    elif rec_tier == "external_bulk":
        ext_vols = [
            v["mount"]
            for v in sorted(vols, key=lambda x: -int(x.get("free_bytes", 0)))
            if not v.get("is_system", False) and int(v.get("free_bytes", 0)) > 0
        ]
        roots = ext_vols or [p for p in cfg["storage_tiers"]["external_bulk"].get("paths", [])]
    elif rec_tier == "remote_compute":
        hosts = cfg["storage_tiers"]["remote_compute"].get("hosts", [])
        roots = [f"{h.get('protocol', 'ssh')}://{h['alias']}" for h in hosts if h.get("alias")] or cfg["storage_tiers"]["remote_compute"].get("paths", [])
    else:
        for p in cfg["storage_tiers"]["local_ssd"].get("paths", ["~/Projects"]):
            exp = os.path.expanduser(p)
            if Path(exp).exists():
                roots.append(exp)
        if not roots:
            roots = [os.path.expanduser("~/Projects")]

    return {
        "recommended_tier": rec_tier,
        "recommended_roots": roots[:5],
        "forbidden_tiers": list(info["forbidden"]),
        "rationale": info["rationale"],
        "migration_hint": info["migration_hint"],
    }
