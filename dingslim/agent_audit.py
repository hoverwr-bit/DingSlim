"""DingSlim Read-Only 4-Zone Multi-Agent Directory Audit (pure Python stdlib).

Classifies local AI coding agent directories (Antigravity, Gemini CLI, Claude Code,
Codex, Cursor, Windsurf) into four actionable storage governance zones:
  - zone1_rules_locked   (RED)   : Rule files & plugin configs (never auto-delete; flags >1500 tok bloat)
  - zone2_sessions_cold  (AMBER) : Aged/large conversation brains & transcripts (cold-archive candidates)
  - zone3_scratch_cache  (GREEN) : Scratch dirs, browser sandboxes, debug logs & caches (safe OS Trash)
  - zone4_agent_named    (AMBER) : Desktop folders named after an AI agent (consolidate into ~/workspace)

Strictly read-only. Never reads credential files or mutates disk.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .rule_sync import RULE_BLOAT_WARN_TOKENS, _estimate_tokens
from .safety import is_cloud_placeholder, is_in_cloud_sync_path

_AGENT_DESKTOP_PATTERNS = (
    re.compile(r"^agy[\s_-]", re.I),
    re.compile(r"gemini", re.I),
    re.compile(r"^claude", re.I),
    re.compile(r"^codex", re.I),
    re.compile(r"^antigravity", re.I),
    re.compile(r"^cursor[\s_-]", re.I),
)

_SAFE_SCRATCH_SUBDIRS = ("scratch", "browser_sandbox", "debug", "logs", "log", "cache", "caches", "shell-snapshots")
_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_RULE_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+\S")


def _analyze_rule_text(text: str) -> tuple[int, int]:
    """Return (line_count, heuristic_rule_count) for a Markdown instruction file.

    Counts non-empty Markdown list items (-, *, +, 1., 1)) outside fenced code blocks
    as a deterministic lower-bound estimate of explicit rules.
    """
    if not text:
        return 0, 0
    lines = text.splitlines()
    in_fence = False
    rule_count = 0
    for ln in lines:
        if _FENCE_RE.match(ln):
            in_fence = not in_fence
            continue
        if not in_fence and _RULE_LIST_ITEM_RE.match(ln):
            rule_count += 1
    return len(lines), rule_count


def _dir_physical_bytes(root: Path, *, max_files: int = 20000) -> tuple[int, int, float]:
    """Return (physical_bytes, file_count, newest_mtime) without hydrating cloud placeholders."""
    total = 0
    count = 0
    newest = 0.0
    in_cloud, _ = is_in_cloud_sync_path(root)
    try:
        st0 = os.lstat(root)
        newest = st0.st_mtime
    except OSError:
        return 0, 0, 0.0

    for cur, _dirs, files in os.walk(root, followlinks=False):
        for fn in files:
            if count >= max_files:
                return total, count, newest
            fp = os.path.join(cur, fn)
            try:
                st = os.lstat(fp)
                if os.path.islink(fp) or is_cloud_placeholder(fp, st, in_cloud_root=in_cloud):
                    continue
                phys = st.st_blocks * 512 if hasattr(st, "st_blocks") and st.st_blocks > 0 else st.st_size
                total += min(phys, st.st_size) if st.st_size > 0 else phys
                count += 1
                if st.st_mtime > newest:
                    newest = st.st_mtime
            except OSError:
                pass
    return total, count, newest


def _file_bytes(path: Path) -> tuple[int, float]:
    try:
        st = os.lstat(path)
        return st.st_size, st.st_mtime
    except OSError:
        return 0, 0.0


def audit_agent_homes(
    *,
    home: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    stale_session_days: int = 60,
    stale_scratch_days: int = 14,
    large_session_mb: float = 50.0,
) -> dict[str, Any]:
    """Run a read-only 4-Zone audit across local AI agent folders."""
    t0 = time.monotonic()
    base = Path(home).expanduser() if home is not None else Path.home()
    now = time.time()
    session_cutoff = now - stale_session_days * 86400
    scratch_cutoff = now - stale_scratch_days * 86400
    large_session_bytes = int(large_session_mb * 1024 * 1024)

    findings: list[dict[str, Any]] = []

    def _add(
        *,
        zone: str,
        tier: str,
        agent: str,
        path: Path,
        size_bytes: int,
        reason: str,
        action_hint: str,
        est_tokens: int | None = None,
        line_count: int | None = None,
        rule_count: int | None = None,
        bloat_warning: bool = False,
        age_days: int | None = None,
    ) -> None:
        item: dict[str, Any] = {
            "zone": zone,
            "tier": tier,
            "agent": agent,
            "path": os.path.abspath(os.fspath(path)),
            "size_bytes": size_bytes,
            "size_mb": round(size_bytes / (1024 * 1024), 2),
            "reason": reason,
            "action_hint": action_hint,
            "locked": tier == "red",
        }
        if est_tokens is not None:
            item["est_tokens"] = est_tokens
            item["bloat_warning"] = bloat_warning
        if line_count is not None:
            item["line_count"] = line_count
        if rule_count is not None:
            item["rule_count"] = rule_count
        if age_days is not None:
            item["age_days"] = age_days
        findings.append(item)

    # Zone 1: Rule files (Markdown only — never read secrets/credentials)
    rule_candidates = [
        ("claude_code", base / ".claude" / "CLAUDE.md"),
        ("codex", base / ".codex" / "AGENTS.md"),
        ("gemini_cli", base / ".gemini" / "GEMINI.md"),
        ("windsurf", base / ".codeium" / "windsurf" / "memories" / "global_rules.md"),
    ]
    if cwd is not None:
        cwd_path = Path(cwd).expanduser()
        rule_candidates.extend(
            [
                ("claude_code", cwd_path / "CLAUDE.md"),
                ("codex", cwd_path / "AGENTS.md"),
                ("gemini_cli", cwd_path / "GEMINI.md"),
                ("cursor", cwd_path / ".cursorrules"),
            ]
        )
    seen_rules: set[str] = set()
    for agent, rpath in rule_candidates:
        if rpath.is_file() and not rpath.is_symlink():
            norm_rule = os.path.abspath(os.fspath(rpath))
            if norm_rule in seen_rules:
                continue
            seen_rules.add(norm_rule)
            sz, _ = _file_bytes(rpath)
            try:
                txt = rpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                txt = ""
            tok = _estimate_tokens(txt)
            line_cnt, rule_cnt = _analyze_rule_text(txt)
            bloated = tok > RULE_BLOAT_WARN_TOKENS
            meta = f"~{tok} tok, {line_cnt} lines" + (f", ~{rule_cnt} rules" if rule_cnt else "")
            _add(
                zone="zone1_rules_locked",
                tier="red",
                agent=agent,
                path=rpath,
                size_bytes=sz,
                est_tokens=tok,
                line_count=line_cnt,
                rule_count=rule_cnt,
                bloat_warning=bloated,
                reason=(
                    f"Global rule file ({meta}) exceeds {RULE_BLOAT_WARN_TOKENS}-tok thin-constitution budget."
                    if bloated
                    else f"Protected global rule file ({meta}, within thin budget)."
                ),
                action_hint=(
                    "Slim down: move bulky checklists to on-demand skills/MCP; never delete blindly."
                    if bloated
                    else "Locked (Red). Manage via DingSlim policy sync."
                ),
            )

    # Zone 1: Protected plugin/config directories (size only, never read contents)
    for agent, cdir in (
        ("antigravity", base / ".gemini" / "config"),
        ("claude_code", base / ".claude" / "skills"),
    ):
        if cdir.is_dir() and not cdir.is_symlink():
            sz, _cnt, _mt = _dir_physical_bytes(cdir)
            _add(
                zone="zone1_rules_locked",
                tier="red",
                agent=agent,
                path=cdir,
                size_bytes=sz,
                reason="Protected agent skills/plugins configuration directory.",
                action_hint="Locked (Red). Keep local and back up configs cleanly.",
            )

    # Zone 2 & Zone 3: Antigravity brain (<uuid> dirs + scratch/browser_sandbox)
    brain_root = base / ".gemini" / "antigravity" / "brain"
    if brain_root.is_dir() and not brain_root.is_symlink():
        try:
            brain_entries = list(brain_root.iterdir())
        except OSError:
            brain_entries = []
        for conv in brain_entries:
            if not conv.is_dir() or conv.is_symlink():
                continue
            for sname in ("scratch", "browser_sandbox"):
                sdir = conv / sname
                if sdir.is_dir() and not sdir.is_symlink():
                    sz, cnt, mt = _dir_physical_bytes(sdir)
                    if sz > 0 and (mt < scratch_cutoff or sz >= 5 * 1024 * 1024):
                        age = max(0, int((now - mt) / 86400)) if mt > 0 else 0
                        _add(
                            zone="zone3_scratch_cache",
                            tier="green",
                            agent="antigravity",
                            path=sdir,
                            size_bytes=sz,
                            age_days=age,
                            reason=f"Temporary agent {sname} directory ({cnt} files, {age}d old).",
                            action_hint="Safe to move to OS Trash after verifying no needed exports remain.",
                        )
            sz, cnt, mt = _dir_physical_bytes(conv)
            if sz >= large_session_bytes or (sz > 0 and mt > 0 and mt < session_cutoff):
                age = max(0, int((now - mt) / 86400)) if mt > 0 else 0
                _add(
                    zone="zone2_sessions_cold",
                    tier="amber",
                    agent="antigravity",
                    path=conv,
                    size_bytes=sz,
                    age_days=age,
                    reason=f"Antigravity brain session ({cnt} files, {age}d old).",
                    action_hint="Cold-archive to external SSD/NAS with SHA-256 verify before freeing local SSD.",
                )

    # Zone 2 & Zone 3: Other agent homes (~/.claude, ~/.codex, ~/.cursor, ~/.codeium/windsurf)
    agent_session_dirs = [
        ("claude_code", base / ".claude" / "projects"),
        ("codex", base / ".codex" / "sessions"),
        ("codex", base / "Documents" / "Codex" / "_archives"),
    ]
    for agent, sdir in agent_session_dirs:
        if sdir.is_dir() and not sdir.is_symlink():
            sz, cnt, mt = _dir_physical_bytes(sdir)
            if sz > 0:
                age = max(0, int((now - mt) / 86400)) if mt > 0 else 0
                _add(
                    zone="zone2_sessions_cold",
                    tier="amber",
                    agent=agent,
                    path=sdir,
                    size_bytes=sz,
                    age_days=age,
                    reason=f"Agent session/archive store ({cnt} files, latest change {age}d ago).",
                    action_hint="Review aged items (>60d) for SHA-256 verified cold backup to external storage.",
                )

    for agent, root in (
        ("claude_code", base / ".claude"),
        ("codex", base / ".codex"),
        ("cursor", base / ".cursor"),
        ("windsurf", base / ".codeium" / "windsurf"),
    ):
        if not root.is_dir() or root.is_symlink():
            continue
        for sub in _SAFE_SCRATCH_SUBDIRS:
            cdir = root / sub
            if cdir.is_dir() and not cdir.is_symlink():
                sz, cnt, mt = _dir_physical_bytes(cdir)
                if sz > 0:
                    age = max(0, int((now - mt) / 86400)) if mt > 0 else 0
                    _add(
                        zone="zone3_scratch_cache",
                        tier="green",
                        agent=agent,
                        path=cdir,
                        size_bytes=sz,
                        age_days=age,
                        reason=f"Regenerable agent {sub}/ folder ({cnt} files).",
                        action_hint="Safe Dry-Run OS Trash candidate when no active session depends on it.",
                    )

    # Zone 4: Agent-named workspace sprawl on Desktop
    desktop = base / "Desktop"
    if desktop.is_dir() and not desktop.is_symlink():
        try:
            d_entries = list(desktop.iterdir())
        except OSError:
            d_entries = []
        for entry in d_entries:
            if not entry.is_dir() or entry.is_symlink():
                continue
            if any(pat.search(entry.name) for pat in _AGENT_DESKTOP_PATTERNS):
                sz, cnt, mt = _dir_physical_bytes(entry)
                age = max(0, int((now - mt) / 86400)) if mt > 0 else 0
                _add(
                    zone="zone4_agent_named",
                    tier="amber",
                    agent="workspace",
                    path=entry,
                    size_bytes=sz,
                    age_days=age,
                    reason=f"Desktop folder named after an AI agent ({cnt} files).",
                    action_hint="Move active repos/deliverables into unified ~/workspace/<project>; avoid per-agent folders.",
                )

    findings.sort(key=lambda x: (x["zone"], -x["size_bytes"], x["path"]))

    zone_summary: dict[str, dict[str, Any]] = {
        z: {"count": 0, "size_bytes": 0, "size_mb": 0.0}
        for z in ("zone1_rules_locked", "zone2_sessions_cold", "zone3_scratch_cache", "zone4_agent_named")
    }
    bloat_count = 0
    rule_totals = {
        "file_count": 0,
        "total_bytes": 0,
        "total_tokens": 0,
        "total_lines": 0,
        "total_rules": 0,
    }
    for f in findings:
        zs = zone_summary[f["zone"]]
        zs["count"] += 1
        zs["size_bytes"] += f["size_bytes"]
        if f.get("bloat_warning"):
            bloat_count += 1
        if f["zone"] == "zone1_rules_locked" and "est_tokens" in f:
            rule_totals["file_count"] += 1
            rule_totals["total_bytes"] += int(f["size_bytes"])
            rule_totals["total_tokens"] += int(f["est_tokens"])
            rule_totals["total_lines"] += int(f.get("line_count", 0))
            rule_totals["total_rules"] += int(f.get("rule_count", 0))
    for zs in zone_summary.values():
        zs["size_mb"] = round(zs["size_bytes"] / (1024 * 1024), 2)

    return {
        "dry_run": True,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "rule_bloat_warn_tokens": RULE_BLOAT_WARN_TOKENS,
        "rule_bloat_count": bloat_count,
        "rule_totals": rule_totals,
        "zones": zone_summary,
        "finding_count": len(findings),
        "findings": findings,
    }
