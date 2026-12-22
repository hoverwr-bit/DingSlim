"""DingSlim v2 Multi-Client AI Rule Compiler, Non-Destructive Marker Sync & Rollback (pure stdlib).

Compiles ~/.dingslim/policy.json into ultra-compact EN/ZH rule blocks (<600 tokens),
merges safely inside <!-- DINGSLIM:POLICY:BEGIN ... --> ... <!-- DINGSLIM:POLICY:END -->
without touching user-written rules, enforces per-client char/byte budgets, detects drift,
and records pre-images in SQLite UndoLedger for 1-click rollback.
"""

from __future__ import annotations

import difflib
import hashlib
import math
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any

from .migrator import UndoLedger
from .policy import load_policy


class RuleSyncError(RuntimeError):
    """Base error for policy compilation, sync, and rollback."""


class CorruptedMarkerError(RuleSyncError):
    """Raised when a target rule file contains malformed or duplicated DingSlim markers."""


_BEGIN_RE = re.compile(r"<!--\s*DINGSLIM:POLICY:BEGIN(?P<meta>(?s:.*?))-->")
_END_RE = re.compile(r"<!--\s*DINGSLIM:POLICY:END\s*-->")

RULE_BLOAT_WARN_TOKENS = 1500

_CLIENT_DEFAULT_MAX_CHARS: dict[str, int] = {
    "windsurf": 5500,
    "claude_code": 8000,
    "cursor": 8000,
    "gemini_cli": 12000,
    "codex": 16000,
    "agents_md": 16000,
    "antigravity": 20000,
}

_CURSOR_FRONTMATTER = (
    "---\n"
    "description: DingSlim unified disk watermarks, storage tiering, and agent safety guardrails\n"
    "alwaysApply: true\n"
    "---\n\n"
)

_WINDSURF_FRONTMATTER = (
    "---\n"
    "trigger: always_on\n"
    "description: DingSlim unified disk watermarks, storage tiering, and agent safety guardrails\n"
    "---\n\n"
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _estimate_tokens(text: str) -> int:
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    non_ascii_chars = len(text) - ascii_chars
    return math.ceil(ascii_chars / 4.0 + non_ascii_chars / 1.5)


def _render_en_body(policy: dict[str, Any]) -> str:
    wm = policy["watermarks"]
    mods = policy["modules"]
    scratch_name = mods.get("workspace_hygiene", {}).get("scratch_dir_name", "scratch")
    max_non_git_bak = mods.get("workspace_hygiene", {}).get("max_non_git_backups", 1)
    large_gb = round(float(wm["large_write_warn_mb"]) / 1024.0, 2)
    large_label = f"{int(large_gb)} GiB" if large_gb.is_integer() else f"{large_gb} GiB"
    floor_gb = int(wm.get("min_free_gb_floor", 15))

    sections: list[str] = [
        "## DingSlim AI Disk & Workspace Guardrails (Managed — edit ~/.dingslim/policy.json)"
    ]

    if mods.get("disk_policy", {}).get("enabled", True):
        hosts = policy.get("storage_tiers", {}).get("remote_compute", {}).get("hosts") or []
        host_parts: list[str] = []
        for h in hosts[:6]:
            if isinstance(h, dict) and h.get("name"):
                role = str(h.get("role", "")).strip()
                host_parts.append(f"{h['name']}({role})" if role else str(h["name"]))
            elif isinstance(h, str) and h.strip():
                host_parts.append(h.strip())
        disk_lines = [
            "### 1. Disk & Storage Tiering",
            f"- Watermarks: WARN >={wm['warn_pct']}%, LIMIT >={wm['limit_pct']}% (no non-essential large writes), STOP >={wm['stop_pct']}% (or <{floor_gb} GiB free on boot drive).",
            f"- Before any planned write >={large_label} (models, archives, datasets, builds), call `dingslim_disk_budget` and route bulk data to external SSD/NAS.",
            "- Storage tiers:",
            "  - **Local SSD**: active Git repos, active SQLite DBs, IDE workspaces.",
            "  - **Cloud Sync (Google Drive/iCloud/OneDrive/Dropbox)**: final Office/PDF deliverables & notes ONLY. NEVER place `.git`, `node_modules`, `.venv`, SQLite `-wal/-shm`, VM/Docker images, or LLM weights inside cloud-synced folders.",
            "  - **External SSD / NAS**: LLM weights, cold archives, verified backups (remote/NAS is read-only unless explicitly authorized).",
        ]
        if host_parts:
            disk_lines.append(f"- Configured nodes: {', '.join(host_parts)}.")
        sections.append("\n".join(disk_lines))

    if mods.get("workspace_hygiene", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 2. Workspace & Writing Hygiene",
                    f"- Inside Git repos, rely on Git; NEVER create `.bak`, `.bak-*`, or `*_copy` sprawl (keep at most {max_non_git_bak} backup for non-Git critical configs).",
                    f"- Put one-off scripts, debug outputs, and temp data in `{scratch_name}/` or OS temp — never clutter project root or Desktop.",
                    "- Write final deliverables to clear visible paths with semantic dated/versioned names; never silently overwrite existing files.",
                ]
            )
        )

    if mods.get("mutation_safety", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 3. Mutation, Cleanup & Dedup Safety",
                    "- Default to read-only audit/candidate lists; NEVER self-execute deletions or `rm -rf`.",
                    "- All approved deletions must go to OS Trash/Recycle Bin; cross-volume moves must follow `Copy -> SHA-256 Verify -> Junction/Symlink -> Undo Ledger`.",
                    "- NEVER classify files as duplicates by name, size, or count alone; require two-stage SHA-256 verification.",
                ]
            )
        )

    if mods.get("security_boundary", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 4. Security & Privacy Boundary",
                    "- Hard-blocked paths (never read/modify/delete): `.ssh`, `.gnupg`, `.aws`, `.kube`, Keychains, `.env*`, `secrets.json`, `*.pem`, `*.key`, production DBs, backup vaults.",
                    "- Production services, shared/remote storage, external sending, permission changes, and paid actions are read-only/blocked without explicit human approval.",
                    "- Prefer local-first processing; never upload internal sensitive data to third-party cloud APIs.",
                    "- Use `dingslim mcp` (`dingslim_disk_budget`, `dingslim_check_path`, `dingslim_storage_advice`, `dingslim_plan_cleanup`) for pre-flight checks.",
                ]
            )
        )

    scope_cfg = mods.get("scope_anti_slop", {})
    if isinstance(scope_cfg, dict) and scope_cfg.get("enabled", False):
        max_lines = int(scope_cfg.get("max_file_lines", 500))
        parking = str(scope_cfg.get("parking_lot_file", "PARKING_LOT.md")).strip() or "PARKING_LOT.md"
        sections.append(
            "\n".join(
                [
                    "### 5. Scope & Anti-Slop Guard",
                    f"- Off-goal idea? STOP — ask: log to `{parking}`, swap Exit Gate, or 20m spike.",
                    f"- Config/std-lib before hand-rolling; 1-page spec before big code; files <={max_lines}L, no patches, fresh-session review.",
                    "- Live UI reads API/DB/files (never hardcode MD/data); keep repos in one workspace, never agent-named folders.",
                ]
            )
        )

    return "\n\n".join(sections)


def _render_zh_body(policy: dict[str, Any]) -> str:
    wm = policy["watermarks"]
    mods = policy["modules"]
    scratch_name = mods.get("workspace_hygiene", {}).get("scratch_dir_name", "scratch")
    max_non_git_bak = mods.get("workspace_hygiene", {}).get("max_non_git_backups", 1)
    large_gb = round(float(wm["large_write_warn_mb"]) / 1024.0, 2)
    large_label = f"{int(large_gb)} GiB" if large_gb.is_integer() else f"{large_gb} GiB"
    floor_gb = int(wm.get("min_free_gb_floor", 15))

    sections: list[str] = [
        "## DingSlim AI 硬盘与工作区护栏（由 ~/.dingslim/policy.json 编译生成，勿手改此块）"
    ]

    if mods.get("disk_policy", {}).get("enabled", True):
        hosts = policy.get("storage_tiers", {}).get("remote_compute", {}).get("hosts") or []
        host_parts_zh: list[str] = []
        for h in hosts[:6]:
            if isinstance(h, dict) and h.get("name"):
                role = str(h.get("role", "")).strip()
                host_parts_zh.append(f"{h['name']}({role})" if role else str(h["name"]))
            elif isinstance(h, str) and h.strip():
                host_parts_zh.append(h.strip())
        disk_lines_zh = [
            "### 1. 硬盘水位线与存储分层",
            f"- 水位线：{wm['warn_pct']}% 警告 / {wm['limit_pct']}% 禁非必要大写入 / {wm['stop_pct']}% 硬停（且启动盘保留 >={floor_gb} GiB 底线）。",
            f"- 单次预计写入 >={large_label}（模型、压缩包、镜像、大导出）前，必须先调 `dingslim_disk_budget` 并优先落位外接盘或算力节点。",
            "- 存储分层：",
            "  - **本机 SSD**：活跃 Git 仓、运行中 SQLite、IDE 工作区。",
            "  - **云同步盘（Google Drive/iCloud/OneDrive/Dropbox）**：仅放 Office/PDF 最终交付物与跨设备文档；严禁存放 `.git`、`node_modules`、`.venv`、SQLite `-wal/-shm`、Docker/VM 镜像与大模型权重。",
            "  - **外接盘 / NAS**：大模型权重、冷归档与校验快照（远程/NAS 默认只读，写入需人工明确授权）。",
        ]
        if host_parts_zh:
            disk_lines_zh.append(f"- 全网节点分工：{'、'.join(host_parts_zh)}。")
        sections.append("\n".join(disk_lines_zh))

    if mods.get("workspace_hygiene", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 2. 书写与目录规范",
                    f"- Git 仓内依靠 Git 管理，严禁生成 `.bak` / `.bak-*` / `*_copy` 副本堆积（非 Git 关键配置最多留 {max_non_git_bak} 份备份）。",
                    f"- 一次性脚本、中间数据与调试产物统一放进 `{scratch_name}/` 或系统临时目录，不污染项目根目录与桌面。",
                    "- 成品交付物输出至清晰可见路径并语义化命名（含日期/版本），严禁静默覆盖原文件。",
                ]
            )
        )

    if mods.get("mutation_safety", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 3. 删改与去重铁律",
                    "- 默认只输出清理候选清单，不自行删除，严禁 `rm -rf`。",
                    "- 经批准的删除一律进系统回收站；跨盘迁移一律走 `Copy -> SHA-256 核验 -> Junction/Symlink -> Undo 账本`。",
                    "- 批量判重严禁仅凭同名、同体积或文件数判定，必须逐文件两阶段 SHA-256 核验。",
                ]
            )
        )

    if mods.get("security_boundary", {}).get("enabled", True):
        sections.append(
            "\n".join(
                [
                    "### 4. 安全与隐私红线",
                    "- 硬屏蔽受保护路径：`.ssh`、`.gnupg`、`.aws`、`.kube`、Keychains、`.env*`、`secrets.json`、`*.pem`、`*.key`、生产库与备份卷。",
                    "- 生产服务、共享盘、外发、改权限与付费操作默认只读/拦截，动前必须取得人工明确批准。",
                    "- 坚持本地优先处理，内部敏感资料严禁上传第三方云服务。",
                    "- 写大文件或高危路径操作前，优先调用 `dingslim mcp`（`dingslim_disk_budget` / `dingslim_check_path` / `dingslim_storage_advice` / `dingslim_plan_cleanup`）预检。",
                ]
            )
        )

    scope_cfg = mods.get("scope_anti_slop", {})
    if isinstance(scope_cfg, dict) and scope_cfg.get("enabled", False):
        max_lines = int(scope_cfg.get("max_file_lines", 500))
        parking = str(scope_cfg.get("parking_lot_file", "PARKING_LOT.md")).strip() or "PARKING_LOT.md"
        sections.append(
            "\n".join(
                [
                    "### 5. 防跑偏与反屎山护栏",
                    f"- 偏离主线门禁的新想法先停：询问「记入 `{parking}` / 换主线 / 20分钟验证」，禁直接开写。",
                    f"- 能配标准件不手搓；大改动先交1页契约；单文件<={max_lines}行、修根因不叠补丁、里程碑新会话盲审。",
                    "- 活前端实时读真源（禁把MD/数据写死进HTML）；代码统一落工作区，禁按Agent名建目录。",
                ]
            )
        )

    return "\n\n".join(sections)


def compile_policy_markdown(
    policy: dict[str, Any] | None = None,
    *,
    language: str | None = None,
) -> dict[str, Any]:
    """Compile policy.json into a bounded, marker-wrapped rule block with SHA-256 & token metrics."""
    cfg = policy if policy is not None else load_policy()
    lang = (language or cfg["profile"].get("language", "en")).strip().lower()
    if lang == "zh":
        body = _render_zh_body(cfg)
    elif lang == "bilingual":
        body = _render_en_body(cfg) + "\n\n---\n\n" + _render_zh_body(cfg)
    else:
        lang = "en"
        body = _render_en_body(cfg)

    body_sha = _sha256_text(body)
    sha8 = body_sha[:8]
    block = f"<!-- DINGSLIM:POLICY:BEGIN v=2 lang={lang} sha={sha8} -->\n{body}\n<!-- DINGSLIM:POLICY:END -->"
    return {
        "language": lang,
        "body": body,
        "block": block,
        "sha256": body_sha,
        "sha8": sha8,
        "chars": len(block),
        "bytes": len(block.encode("utf-8")),
        "lines": len(block.splitlines()),
        "est_tokens": _estimate_tokens(block),
    }


def _expand_with_home(raw_path: str, home: Path) -> Path:
    if raw_path == "~":
        return home
    if raw_path.startswith("~/") or raw_path.startswith("~\\"):
        return home / raw_path[2:]
    return Path(raw_path).expanduser()


def resolve_sync_targets(
    policy: dict[str, Any] | None = None,
    *,
    home: str | os.PathLike[str] | None = None,
    include_disabled: bool = False,
) -> list[dict[str, Any]]:
    """Expand global and project sync targets from policy.json into concrete filesystem paths."""
    cfg = policy if policy is not None else load_policy()
    base_home = Path(home).expanduser() if home is not None else Path.home()
    sync_cfg = cfg["sync"]
    project_roots = [
        _expand_with_home(str(p).strip(), base_home)
        for p in sync_cfg.get("project_roots", [])
        if str(p).strip()
    ]

    resolved: list[dict[str, Any]] = []
    for tgt in sync_cfg.get("targets", []):
        enabled = bool(tgt.get("enabled", False))
        if not include_disabled and not enabled:
            continue
        client = str(tgt["client"])
        scope = str(tgt["scope"])
        fmt = str(tgt.get("format", "markdown_block"))
        max_chars = int(tgt.get("max_chars") or _CLIENT_DEFAULT_MAX_CHARS.get(client, 12000))
        rel_or_abs = str(tgt["path"]).strip()

        if scope == "global":
            abs_p = _expand_with_home(rel_or_abs, base_home)
            resolved.append(
                {
                    "client": client,
                    "scope": scope,
                    "enabled": enabled,
                    "format": fmt,
                    "max_chars": max_chars,
                    "configured_path": rel_or_abs,
                    "resolved_path": os.path.abspath(os.fspath(abs_p)),
                    "project_root": None,
                }
            )
        else:
            for proot in project_roots:
                abs_p = proot / rel_or_abs
                resolved.append(
                    {
                        "client": client,
                        "scope": scope,
                        "enabled": enabled,
                        "format": fmt,
                        "max_chars": max_chars,
                        "configured_path": rel_or_abs,
                        "resolved_path": os.path.abspath(os.fspath(abs_p)),
                        "project_root": os.path.abspath(os.fspath(proot)),
                    }
                )
    return resolved


def _extract_marker_span(text: str) -> tuple[re.Match[str] | None, re.Match[str] | None]:
    begins = list(_BEGIN_RE.finditer(text))
    ends = list(_END_RE.finditer(text))
    if not begins and not ends:
        return None, None
    if len(begins) != 1 or len(ends) != 1 or begins[0].end() > ends[0].start():
        raise CorruptedMarkerError(
            f"Malformed DingSlim policy markers (begin_count={len(begins)}, end_count={len(ends)}). "
            "Refusing to overwrite; please inspect the file manually."
        )
    return begins[0], ends[0]


def merge_managed_block(
    existing_text: str | None,
    managed_block: str,
    *,
    fmt: str = "markdown_block",
) -> str:
    """Merge managed_block into existing_text without altering any user-written content."""
    if existing_text is None:
        if fmt == "cursor_mdc":
            return _CURSOR_FRONTMATTER + managed_block + "\n"
        if fmt == "windsurf_md":
            return _WINDSURF_FRONTMATTER + managed_block + "\n"
        return managed_block + "\n"

    begin_m, end_m = _extract_marker_span(existing_text)
    if begin_m is not None and end_m is not None:
        prefix = existing_text[: begin_m.start()]
        suffix = existing_text[end_m.end() :]
        merged = prefix + managed_block + suffix
        return merged if merged.endswith("\n") else merged + "\n"

    # Existing file without DingSlim markers: append cleanly after blank line
    if not existing_text.strip():
        return merge_managed_block(None, managed_block, fmt=fmt)
    sep = "\n\n" if not existing_text.endswith("\n") else ("\n" if existing_text.endswith("\n\n") else "\n\n")
    if existing_text.endswith("\n\n"):
        sep = ""
    elif existing_text.endswith("\n"):
        sep = "\n"
    else:
        sep = "\n\n"
    return existing_text + sep + managed_block + "\n"


def inspect_sync_status(
    policy: dict[str, Any] | None = None,
    *,
    home: str | os.PathLike[str] | None = None,
    language: str | None = None,
    include_diff: bool = True,
) -> dict[str, Any]:
    """Check sync state, drift, marker integrity, and char budget across all enabled targets."""
    cfg = policy if policy is not None else load_policy()
    compiled = compile_policy_markdown(cfg, language=language)
    targets = resolve_sync_targets(cfg, home=home, include_disabled=False)

    items: list[dict[str, Any]] = []
    for tgt in targets:
        fpath = Path(tgt["resolved_path"])
        existed = fpath.is_file()
        existing_text = fpath.read_text(encoding="utf-8") if existed else None
        max_chars = tgt["max_chars"]

        status = "MISSING"
        error = ""
        merged_text: str | None = None
        diff_text = ""

        try:
            merged_text = merge_managed_block(existing_text, compiled["block"], fmt=tgt["format"])
            if len(merged_text) > max_chars:
                status = "OVER_BUDGET"
                error = f"Merged file ({len(merged_text)} chars) exceeds client cap ({max_chars} chars)."
            elif not existed:
                status = "MISSING"
            else:
                assert existing_text is not None
                begin_m, end_m = _extract_marker_span(existing_text)
                if begin_m is None:
                    status = "OUTDATED"
                else:
                    inner_body = existing_text[begin_m.end() : end_m.start()].strip("\r\n")
                    meta = begin_m.group("meta") or ""
                    sha_match = re.search(r"sha=([0-9a-fA-F]{8})", meta)
                    declared_sha8 = sha_match.group(1).lower() if sha_match else ""
                    actual_sha8 = _sha256_text(inner_body)[:8]
                    if declared_sha8 and actual_sha8 != declared_sha8:
                        status = "USER_EDITED"
                    elif actual_sha8 == compiled["sha8"] and existing_text == merged_text:
                        status = "IN_SYNC"
                    else:
                        status = "OUTDATED"

            if include_diff and merged_text is not None:
                before_lines = (existing_text or "").splitlines(keepends=True)
                after_lines = merged_text.splitlines(keepends=True)
                diff_text = "".join(
                    difflib.unified_diff(
                        before_lines,
                        after_lines,
                        fromfile=f"a/{fpath.name}" if existed else "/dev/null",
                        tofile=f"b/{fpath.name}",
                        n=2,
                    )
                )
        except CorruptedMarkerError as exc:
            status = "CORRUPTED_MARKER"
            error = str(exc)

        current_tokens = _estimate_tokens(existing_text) if existing_text is not None else 0
        merged_tokens = _estimate_tokens(merged_text) if merged_text is not None else 0
        bloat_warning = merged_tokens > RULE_BLOAT_WARN_TOKENS
        bloat_message = (
            f"Rule file (~{merged_tokens} tok) exceeds {RULE_BLOAT_WARN_TOKENS}-tok thin-constitution target; "
            "move details to on-demand skills/MCP to prevent instruction overload."
            if bloat_warning
            else ""
        )

        items.append(
            {
                **tgt,
                "exists": existed,
                "status": status,
                "current_chars": len(existing_text) if existing_text is not None else 0,
                "merged_chars": len(merged_text) if merged_text is not None else 0,
                "current_est_tokens": current_tokens,
                "merged_est_tokens": merged_tokens,
                "bloat_warning": bloat_warning,
                "bloat_message": bloat_message,
                "error": error,
                "diff": diff_text,
            }
        )

    counts: dict[str, int] = {}
    bloat_count = 0
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
        if it["bloat_warning"]:
            bloat_count += 1

    return {
        "compiled": {
            "language": compiled["language"],
            "sha8": compiled["sha8"],
            "sha256": compiled["sha256"],
            "chars": compiled["chars"],
            "bytes": compiled["bytes"],
            "lines": compiled["lines"],
            "est_tokens": compiled["est_tokens"],
        },
        "rule_bloat_warn_tokens": RULE_BLOAT_WARN_TOKENS,
        "bloat_warning_count": bloat_count,
        "target_count": len(items),
        "status_counts": counts,
        "targets": items,
    }


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=os.fspath(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def sync_policies(
    policy: dict[str, Any] | None = None,
    *,
    dry_run: bool = True,
    ledger: UndoLedger | None = None,
    home: str | os.PathLike[str] | None = None,
    language: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Synchronize compiled policy block to all enabled targets (Dry-Run by default, Undo-backed on apply)."""
    cfg = policy if policy is not None else load_policy()
    compiled = compile_policy_markdown(cfg, language=language)
    inspection = inspect_sync_status(cfg, home=home, language=language, include_diff=True)

    planned_writes: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []

    for item in inspection["targets"]:
        st = item["status"]
        if st == "IN_SYNC":
            skipped.append({"path": item["resolved_path"], "client": item["client"], "reason": "Already in sync."})
            continue
        if st in ("OVER_BUDGET", "CORRUPTED_MARKER"):
            blocked.append(
                {
                    "path": item["resolved_path"],
                    "client": item["client"],
                    "status": st,
                    "error": item["error"],
                }
            )
            continue

        fpath = Path(item["resolved_path"])
        existed = fpath.is_file()
        before_text = fpath.read_text(encoding="utf-8") if existed else None
        after_text = merge_managed_block(before_text, compiled["block"], fmt=item["format"])
        planned_writes.append(
            {
                "target_path": item["resolved_path"],
                "client": item["client"],
                "scope": item["scope"],
                "status_before": st,
                "existed_before": existed,
                "before_content": before_text,
                "before_sha256": _sha256_text(before_text) if before_text is not None else "",
                "after_content": after_text,
                "after_sha256": _sha256_text(after_text),
                "diff": item["diff"],
            }
        )

    if dry_run:
        return {
            "dry_run": True,
            "applied": False,
            "batch_id": None,
            "compiled": inspection["compiled"],
            "planned_count": len(planned_writes),
            "skipped_count": len(skipped),
            "blocked_count": len(blocked),
            "planned": [
                {k: v for k, v in w.items() if k not in ("before_content", "after_content")}
                for w in planned_writes
            ],
            "skipped": skipped,
            "blocked": blocked,
        }

    batch_id: str | None = None
    if planned_writes:
        batch_id = f"psync-{uuid.uuid4().hex[:12]}"
        active_ledger = ledger if ledger is not None else UndoLedger()
        if cfg["sync"].get("create_backup_before_sync", True):
            active_ledger.record_policy_sync_batch(
                batch_id=batch_id,
                policy_sha256=compiled["sha256"],
                language=compiled["language"],
                files=planned_writes,
                note=note,
            )
        for w in planned_writes:
            _atomic_write_text(Path(w["target_path"]), w["after_content"])

    return {
        "dry_run": False,
        "applied": bool(planned_writes),
        "batch_id": batch_id,
        "compiled": inspection["compiled"],
        "written_count": len(planned_writes),
        "skipped_count": len(skipped),
        "blocked_count": len(blocked),
        "written": [
            {k: v for k, v in w.items() if k not in ("before_content", "after_content")}
            for w in planned_writes
        ],
        "skipped": skipped,
        "blocked": blocked,
    }


def rollback_policy_sync(batch_id: str, *, ledger: UndoLedger | None = None) -> dict[str, Any]:
    """Restore every target rule file touched by a policy sync batch to its exact pre-image."""
    active_ledger = ledger if ledger is not None else UndoLedger()
    batch = active_ledger.get_policy_sync_batch(batch_id)
    if batch is None:
        raise RuleSyncError(f"Policy sync batch not found: {batch_id}")
    if batch["status"] == "rolled_back":
        raise RuleSyncError(f"Policy sync batch '{batch_id}' was already rolled back.")

    restored: list[dict[str, Any]] = []
    for rec in batch["files"]:
        fpath = Path(rec["target_path"])
        if rec["existed_before"]:
            before_text = rec["before_content"] if rec["before_content"] is not None else ""
            _atomic_write_text(fpath, before_text)
            restored.append({"path": rec["target_path"], "action": "restored_previous_content"})
        else:
            if fpath.is_file():
                current_sha = _sha256_text(fpath.read_text(encoding="utf-8"))
                if current_sha != rec["after_sha256"]:
                    raise RuleSyncError(
                        f"Refusing to delete newly modified file '{fpath}' during rollback (content changed since sync)."
                    )
                fpath.unlink()
                restored.append({"path": rec["target_path"], "action": "removed_created_file"})
            else:
                restored.append({"path": rec["target_path"], "action": "already_absent"})

    active_ledger.mark_policy_sync_rolled_back(batch_id)
    return {
        "batch_id": batch_id,
        "status": "rolled_back",
        "restored_count": len(restored),
        "restored": restored,
    }
