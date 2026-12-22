"""Shareable ASCII/Unicode Terminal Health Card renderer for DingSlim (pure stdlib).

Produces a compact, fixed-width (74-col), privacy-safe (~ home prefix) traffic-light
report combining:
  1. Context Constitution (CLAUDE.md / AGENTS.md / GEMINI.md token bloat vs 1,500-tok budget)
  2. Hidden AI Disk Footprint (AI models/VMs, agent sessions, scratch/caches, desktop sprawl)
  3. Top Offenders (largest physical on-disk items, sparse-aware)
  4. Boot SSD headroom bar & actionable Green/Amber totals
"""

from __future__ import annotations

import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from . import __version__
from .scanner import format_bytes

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_UUID_BRAIN_RE = re.compile(r"(/brain/)([0-9a-fA-F]{8})-[0-9a-fA-F-]{27}")

# ANSI SGR codes
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[1;31m"
_AMBER = "\033[1;33m"
_GREEN = "\033[1;32m"
_CYAN = "\033[1;36m"
_WHITE = "\033[1;37m"


def should_use_color(stream: Any = None, *, force: bool | None = None) -> bool:
    """Respect --color / --no-color, NO_COLOR, FORCE_COLOR, and TTY auto-detection."""
    if force is not None:
        return bool(force)
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR", "").strip() not in ("", "0"):
        return True
    target = stream if stream is not None else sys.stdout
    try:
        return bool(target.isatty())
    except Exception:
        return False


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _char_width(ch: str) -> int:
    if unicodedata.combining(ch):
        return 0
    ea = unicodedata.east_asian_width(ch)
    return 2 if ea in ("W", "F") else 1


def _display_width(text: str) -> int:
    return sum(_char_width(ch) for ch in _strip_ansi(text))


def _truncate_end(text: str, max_width: int) -> str:
    if max_width <= 0:
        return ""
    if _display_width(text) <= max_width:
        return text
    if max_width <= 3:
        return "." * max_width
    out: list[str] = []
    used = 0
    limit = max_width - 3
    for ch in text:
        w = _char_width(ch)
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + "..."


def _truncate_middle(text: str, max_width: int) -> str:
    if max_width <= 0:
        return ""
    if _display_width(text) <= max_width:
        return text
    if max_width <= 5:
        return _truncate_end(text, max_width)
    budget = max_width - 3
    left_target = budget // 2
    right_target = budget - left_target

    left: list[str] = []
    lw = 0
    for ch in text:
        w = _char_width(ch)
        if lw + w > left_target:
            break
        left.append(ch)
        lw += w

    right: list[str] = []
    rw = 0
    for ch in reversed(text):
        w = _char_width(ch)
        if rw + w > right_target:
            break
        right.append(ch)
        rw += w
    right.reverse()
    return "".join(left) + "..." + "".join(right)


def _compact_path(
    raw_path: str,
    *,
    home: Path | None = None,
    cwd: Path | None = None,
    redact: bool = False,
) -> str:
    """Shorten home directory to '~', compact long UUID brain paths, and optionally redact names."""
    p = raw_path.replace("\\", "/")
    home_str = os.path.abspath(os.fspath(home or Path.home())).replace("\\", "/").rstrip("/")
    cwd_str = os.path.abspath(os.fspath(cwd)).replace("\\", "/").rstrip("/") if cwd else ""

    if cwd_str and (p == cwd_str or p.startswith(cwd_str + "/")) and cwd_str != home_str:
        rel = p[len(cwd_str) :].lstrip("/")
        p = f"./{rel}" if rel else "."
    elif p == home_str:
        p = "~"
    elif p.startswith(home_str + "/"):
        p = "~" + p[len(home_str) :]

    # Compact 36-char Antigravity conversation UUIDs for readability
    p = _UUID_BRAIN_RE.sub(r"\1\2...", p)

    if redact:
        if p.startswith("~/Desktop/"):
            p = "~/Desktop/<agent-folder>"
        elif "/brain/" in p:
            parts = p.split("/brain/", 1)
            tail = parts[1]
            sub = "/" + tail.split("/", 1)[1] if "/" in tail else ""
            p = parts[0] + "/brain/<session>" + sub
    return p


def _bar(ratio: float, width: int = 12, *, filled_char: str = "█", empty_char: str = "░") -> str:
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    if ratio > 0 and filled == 0:
        filled = 1
    return (filled_char * filled) + (empty_char * (width - filled))


def _pick_boot_volume(volumes: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    if not volumes:
        return None
    for v in volumes:
        if v.get("is_system"):
            return v
    return volumes[0]


def _compute_dedup_agent_bytes(agent_res: dict[str, Any]) -> dict[str, int]:
    """Avoid double-counting Zone 3 scratch dirs nested inside Zone 2 session dirs."""
    findings = agent_res.get("findings", [])
    z2_paths = [
        f["path"].rstrip(os.sep) + os.sep
        for f in findings
        if f.get("zone") == "zone2_sessions_cold"
    ]
    nested_scratch = 0
    for f in findings:
        if f.get("zone") != "zone3_scratch_cache":
            continue
        fp = f.get("path", "")
        if any(fp.startswith(zp) for zp in z2_paths):
            nested_scratch += int(f.get("size_bytes", 0))

    zones = agent_res.get("zones", {})
    z2_raw = int(zones.get("zone2_sessions_cold", {}).get("size_bytes", 0))
    z3_raw = int(zones.get("zone3_scratch_cache", {}).get("size_bytes", 0))
    z4_raw = int(zones.get("zone4_agent_named", {}).get("size_bytes", 0))
    z2_net = max(0, z2_raw - nested_scratch)

    return {
        "z2_net_bytes": z2_net,
        "z2_count": int(zones.get("zone2_sessions_cold", {}).get("count", 0)),
        "z3_bytes": z3_raw,
        "z3_count": int(zones.get("zone3_scratch_cache", {}).get("count", 0)),
        "z4_bytes": z4_raw,
        "z4_count": int(zones.get("zone4_agent_named", {}).get("count", 0)),
        "nested_scratch_bytes": nested_scratch,
    }


def render_health_card(
    agent_res: dict[str, Any],
    ai_bloat_res: dict[str, Any] | None = None,
    *,
    volumes: list[dict[str, Any]] | None = None,
    home: Path | None = None,
    cwd: Path | None = None,
    color: bool = True,
    redact: bool = False,
    width: int = 74,
) -> str:
    """Render a crisp, shareable terminal Health Card (fixed-width Unicode box)."""
    inner = max(64, width - 2)

    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    def border(text: str) -> str:
        return paint(_DIM, text)

    def box_line(content: str) -> str:
        vis = _display_width(content)
        pad = max(0, inner - vis)
        return f"{border('│')}{content}{' ' * pad}{border('│')}"

    top = border("╭" + "─" * inner + "╮")
    sep = border("├" + "─" * inner + "┤")
    bot = border("╰" + "─" * inner + "╯")

    # Gather metrics
    budget = int(agent_res.get("rule_bloat_warn_tokens", 1500))
    rule_bloat_count = int(agent_res.get("rule_bloat_count", 0))
    rule_files = [
        f for f in agent_res.get("findings", [])
        if f.get("zone") == "zone1_rules_locked" and "est_tokens" in f
    ]
    rule_files.sort(key=lambda x: (-int(x.get("est_tokens", 0)), x.get("path", "")))

    ag_bytes = _compute_dedup_agent_bytes(agent_res)

    ai_amber_bytes = 0
    ai_amber_count = 0
    ai_green_bytes = 0
    ai_green_count = 0
    ai_findings = (ai_bloat_res or {}).get("findings", [])
    for f in ai_findings:
        sb = int(f.get("size_bytes", 0))
        if f.get("tier") == "green":
            ai_green_bytes += sb
            ai_green_count += 1
        else:
            ai_amber_bytes += sb
            ai_amber_count += 1

    green_total = ag_bytes["z3_bytes"] + ai_green_bytes
    amber_total = ag_bytes["z2_net_bytes"] + ag_bytes["z4_bytes"] + ai_amber_bytes
    grand_total = green_total + amber_total

    boot = _pick_boot_volume(volumes)
    boot_pct = float(boot.get("used_pct", 0.0)) if boot else 0.0
    boot_free = int(boot.get("free_bytes", 0)) if boot else 0

    # Overall verdict
    if boot_pct >= 90.0 or rule_bloat_count >= 2 or grand_total >= 20 * (1024 ** 3):
        status_badge = paint(_RED, "[!] CRITICAL ")
    elif boot_pct >= 80.0 or rule_bloat_count >= 1 or grand_total >= 2 * (1024 ** 3):
        status_badge = paint(_AMBER, "[!] ATTENTION")
    else:
        status_badge = paint(_GREEN, "[✓] HEALTHY  ")

    elapsed_ms = int(agent_res.get("elapsed_ms", 0)) + int((ai_bloat_res or {}).get("elapsed_ms", 0))

    lines: list[str] = [top]

    # Header row
    left_hdr = f"  {paint(_CYAN, 'DINGSLIM')} {paint(_WHITE, '· AI AGENT HEALTH CARD')}"
    right_hdr = paint(_DIM, f"v{__version__} · Read-Only · {elapsed_ms}ms  ")
    hdr_gap = max(1, inner - _display_width(left_hdr) - _display_width(right_hdr))
    lines.append(box_line(left_hdr + (" " * hdr_gap) + right_hdr))
    lines.append(sep)

    # Headline status + Boot SSD bar
    bloat_lbl = f"{rule_bloat_count} bloated rule{'s' if rule_bloat_count != 1 else ''}" if rule_bloat_count else "rules thin"
    headline_summary = f"({bloat_lbl} · {format_bytes(grand_total)} hidden AI bloat)"
    max_sum_w = inner - 14 - _display_width(status_badge)
    lines.append(box_line(f"  {paint(_BOLD, 'STATUS  ')} {status_badge}  {_truncate_end(headline_summary, max_sum_w)}"))

    if boot:
        bar_color = _RED if boot_pct >= 90.0 else (_AMBER if boot_pct >= 80.0 else _GREEN)
        ssd_bar = paint(bar_color, _bar(boot_pct / 100.0, width=20))
        ssd_meta = f"{boot_pct:4.1f}% used  ·  {format_bytes(boot_free)} free"
        lines.append(box_line(f"  {paint(_BOLD, 'BOOT SSD')} [{ssd_bar}]  {ssd_meta}"))

    lines.append(sep)

    # Section 1: Context Constitution
    s1_title = f"  {paint(_WHITE, '1. CONTEXT CONSTITUTION')}  {paint(_DIM, f'(Thin-Rule Budget <= {budget:,} tok / file)')}"
    lines.append(box_line(s1_title))
    if not rule_files:
        lines.append(box_line(f"  {paint(_GREEN, '● OK   ')}  {paint(_DIM, 'No global/local CLAUDE.md or AGENTS.md detected.')}"))
    else:
        for rf in rule_files[:5]:
            tok = int(rf.get("est_tokens", 0))
            ratio = tok / float(max(1, budget))
            if tok > budget:
                dot = paint(_RED, "● RED  ")
                bar_str = paint(_RED, _bar(min(1.0, ratio), width=10))
                tag = paint(_RED, f"{ratio:.1f}x OVER")
            elif tok >= int(budget * 0.8):
                dot = paint(_AMBER, "● AMBER")
                bar_str = paint(_AMBER, _bar(ratio, width=10))
                tag = paint(_AMBER, "NEAR CAP ")
            else:
                dot = paint(_GREEN, "● GREEN")
                bar_str = paint(_GREEN, _bar(ratio, width=10))
                tag = paint(_GREEN, "OK       ")

            cpath = _compact_path(rf["path"], home=home, cwd=cwd, redact=redact)
            # Fixed columns: "  " (2) + dot (7) + "  " (2) + path (25) + " " (1) + tok (10) + "  [" + bar(10) + "] " + tag(9) = 70
            path_col = _truncate_middle(cpath, 25)
            path_pad = " " * max(0, 25 - _display_width(path_col))
            tok_col = f"{tok:>6,} tok"
            lines.append(box_line(f"  {dot}  {path_col}{path_pad} {tok_col}  [{bar_str}] {tag}"))

        total_files = len(rule_files)
        total_tok = sum(int(rf.get("est_tokens", 0)) for rf in rule_files)
        total_bytes = sum(int(rf.get("size_bytes", 0)) for rf in rule_files)
        has_lines = any("line_count" in rf for rf in rule_files)
        total_lines = sum(int(rf.get("line_count", 0)) for rf in rule_files)
        total_rules = sum(int(rf.get("rule_count", 0)) for rf in rule_files)
        file_word = "file" if total_files == 1 else "files"
        parts = [f"Total: {total_files} {file_word}", f"{total_tok:,} tok", format_bytes(total_bytes)]
        if has_lines:
            line_word = "line" if total_lines == 1 else "lines"
            line_part = f"{total_lines:,} {line_word}"
            if total_rules > 0:
                rule_word = "rule" if total_rules == 1 else "rules"
                line_part += f" (~{total_rules:,} {rule_word})"
            parts.append(line_part)
        summary_txt = _truncate_end(" · ".join(parts), inner - 4)
        lines.append(box_line(f"  {paint(_DIM, summary_txt)}"))

    lines.append(sep)

    # Section 2: Hidden AI Disk Footprint
    s2_title = f"  {paint(_WHITE, '2. HIDDEN AI DISK FOOTPRINT')}  {paint(_DIM, '(Physical On-Disk · Sparse-Aware)')}"
    lines.append(box_line(s2_title))

    footprint_rows: list[tuple[str, str, int, int, str]] = [
        ("AMBER", "AI Models / VMs", ai_amber_count, ai_amber_bytes, "Docker / Ollama / HF / VMs"),
        ("AMBER", "Agent Sessions", ag_bytes["z2_count"], ag_bytes["z2_net_bytes"], "Cold brains & archives"),
        ("GREEN", "Agent Scratch", ag_bytes["z3_count"], ag_bytes["z3_bytes"], "Safe OS Trash candidates"),
        ("GREEN", "Pkg / AI Caches", ai_green_count, ai_green_bytes, "npm / uv / pip / Playwright"),
    ]
    if ag_bytes["z4_count"] > 0:
        footprint_rows.append(("AMBER", "Desktop Sprawl", ag_bytes["z4_count"], ag_bytes["z4_bytes"], "Agent-named Desktop dirs"))

    for tier, label, cnt, nbytes, desc in footprint_rows:
        if nbytes == 0 and cnt == 0 and label == "Desktop Sprawl":
            continue
        t_code = _GREEN if tier == "GREEN" else _AMBER
        dot = paint(t_code, f"● {tier:<5}")
        lbl_txt = f"{label} ({cnt})"
        lbl_pad = " " * max(0, 21 - _display_width(lbl_txt))
        sz_txt = f"{format_bytes(nbytes):>9}"
        sz_styled = paint(t_code, sz_txt) if nbytes > 0 else paint(_DIM, sz_txt)
        desc_col = _truncate_end(desc, inner - 45)
        lines.append(box_line(f"  {dot}  {lbl_txt}{lbl_pad} {sz_styled}  {paint(_DIM, desc_col)}"))

    lines.append(sep)

    # Section 3: Top Offenders
    s3_title = f"  {paint(_WHITE, '3. TOP OFFENDERS')}  {paint(_DIM, '(Largest items · Dry-Run only)')}"
    lines.append(box_line(s3_title))

    offenders: list[dict[str, Any]] = []
    for f in ai_findings:
        if int(f.get("size_bytes", 0)) > 0:
            offenders.append({"tier": f.get("tier", "amber"), "size_bytes": int(f["size_bytes"]), "path": f["path"]})
    z3_by_parent: dict[str, int] = {}
    for f in agent_res.get("findings", []):
        if f.get("zone") == "zone3_scratch_cache":
            parent = os.path.dirname(f["path"])
            z3_by_parent[parent] = z3_by_parent.get(parent, 0) + int(f.get("size_bytes", 0))
    for f in agent_res.get("findings", []):
        if f.get("zone") == "zone1_rules_locked":
            continue
        sz = int(f.get("size_bytes", 0))
        if f.get("zone") == "zone2_sessions_cold":
            # Show net non-scratch size so parent session and child scratch don't double-report
            sz = max(0, sz - z3_by_parent.get(f["path"], 0))
        if sz > 0:
            offenders.append({"tier": f.get("tier", "amber"), "size_bytes": sz, "path": f["path"]})

    # Deduplicate by path and sort descending by physical bytes
    seen_paths: set[str] = set()
    unique_offenders: list[dict[str, Any]] = []
    for item in sorted(offenders, key=lambda x: (-x["size_bytes"], x["path"])):
        if item["path"] in seen_paths:
            continue
        seen_paths.add(item["path"])
        unique_offenders.append(item)

    if not unique_offenders:
        lines.append(box_line(f"  {paint(_GREEN, '[CLEAN]')}  No significant AI bloat or agent scratch found."))
    else:
        for item in unique_offenders[:5]:
            t_up = str(item["tier"]).upper()
            t_code = _GREEN if t_up == "GREEN" else (_RED if t_up == "RED" else _AMBER)
            badge = paint(t_code, f"[{t_up:<5}]")
            sz_col = f"{format_bytes(item['size_bytes']):>9}"
            cpath = _compact_path(item["path"], home=home, cwd=cwd, redact=redact)
            max_p = inner - 23
            lines.append(box_line(f"  {badge} {sz_col}  {_truncate_middle(cpath, max_p)}"))

    lines.append(sep)

    # Footer: Actionable totals + viral repo callout
    g_str = paint(_GREEN, format_bytes(green_total))
    a_str = paint(_AMBER, format_bytes(amber_total))
    lines.append(box_line(f"  Reclaimable (GREEN): {g_str}   ·   Review / Offload (AMBER): {a_str}"))
    next_cmd = paint(_CYAN, "uvx dingslim serve --open")
    repo_url = paint(_DIM, "github.com/hoverwr-bit/DingSlim")
    lines.append(box_line(f"  Next -> {next_cmd}  ·  {repo_url}"))
    lines.append(bot)
    return "\n".join(lines)
