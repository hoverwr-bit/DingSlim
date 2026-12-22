"""DingSlim v2 Zero-Dependency Read-Only Stdio MCP Guardrail Server (pure Python stdlib).

Exposes exactly 4 compact read-only tools (<750 tokens total schema):
  1. dingslim_disk_budget
  2. dingslim_check_path
  3. dingslim_storage_advice
  4. dingslim_plan_cleanup

Never mutates, deletes, or moves files on disk. All mutations require human confirmation
in the local DingSlim WebUI or CLI with SHA-256 verification and SQLite Undo Ledger.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .migrator import UndoLedger
from .monitor import (
    audit_migration_links,
    audit_purgeable_space,
    compute_disk_delta,
    load_watch_state,
)
from .policy import (
    advise_storage_tier,
    default_data_dir,
    evaluate_disk_budget,
    evaluate_path_action,
    load_policy,
)
from .scanner import analyze_cleanup, audit_ai_bloat, audit_cloud_misplacements

PROTOCOL_VERSION = "2025-03-26"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "dingslim_disk_budget",
        "description": "Check volume free space and 80/90/95% watermarks before writes >=1 GiB; returns verdict and fallback tier.",
        "annotations": {
            "title": "Check Disk Budget & Watermarks",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Target file or directory path (existing or planned).",
                },
                "planned_write_mb": {
                    "type": "number",
                    "minimum": 0,
                    "default": 0,
                    "description": "Estimated write size in MiB.",
                },
            },
        },
    },
    {
        "name": "dingslim_check_path",
        "description": "Classify a path (protected/cloud_sync/git_repo/external/workspace) and validate a planned action against policy.json.",
        "annotations": {
            "title": "Check Path Policy Compliance",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "required": ["path", "action"],
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute or ~-prefixed path to evaluate.",
                },
                "action": {
                    "type": "string",
                    "enum": ["read", "write", "create_repo", "install_deps", "create_db", "backup_copy", "delete", "move"],
                    "description": "Planned filesystem action.",
                },
            },
        },
    },
    {
        "name": "dingslim_storage_advice",
        "description": "Return deterministic storage tier (Local SSD vs Cloud Sync vs External vs NAS) for a file category and size.",
        "annotations": {
            "title": "Get Storage Tier Placement Advice",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "required": ["category"],
            "additionalProperties": False,
            "properties": {
                "category": {
                    "type": "string",
                    "enum": [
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
                    ],
                    "description": "Artifact category.",
                },
                "size_mb": {
                    "type": "number",
                    "minimum": 0,
                    "default": 0,
                    "description": "Estimated artifact size in MiB.",
                },
            },
        },
    },
    {
        "name": "dingslim_plan_cleanup",
        "description": "Run read-only Dry-Run audit for AI bloat (Ollama/HF/.venv/node_modules/.bak) and cloud-sync misplacements; never mutates disk.",
        "annotations": {
            "title": "Read-Only AI Disk & Cloud Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "scope": {
                    "type": "string",
                    "enum": [
                        "quick_ai_bloat",
                        "cloud_misplacements",
                        "purgeable_space",
                        "broken_links",
                        "disk_delta",
                        "path_audit",
                        "full_summary",
                    ],
                    "default": "quick_ai_bloat",
                    "description": "Audit mode.",
                },
                "root_path": {
                    "type": "string",
                    "description": "Directory path (required for path_audit or disk_delta).",
                },
                "max_items": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 200,
                    "default": 30,
                    "description": "Maximum findings returned to keep context compact.",
                },
            },
        },
    },
]


MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024
MAX_MCP_MESSAGE_BYTES = 16 * 1024 * 1024


def _append_audit_log(
    *,
    data_dir: str | os.PathLike[str] | None,
    tool_name: str,
    arguments: dict[str, Any],
    verdict_summary: str,
    max_bytes: int = MAX_AUDIT_LOG_BYTES,
) -> None:
    try:
        log_path = default_data_dir(data_dir) / "mcp_audit.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if max_bytes > 0 and log_path.exists():
            try:
                if log_path.stat().st_size >= max_bytes:
                    rotated = log_path.with_name(f"{log_path.name}.1")
                    os.replace(log_path, rotated)
            except OSError:
                pass
        entry = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool": tool_name,
            "args_keys": sorted(arguments.keys()),
            "summary": verdict_summary[:240],
        }
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _run_plan_cleanup(
    arguments: dict[str, Any],
    policy: dict[str, Any],
    *,
    data_dir: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    scope = str(arguments.get("scope") or "quick_ai_bloat").strip().lower()
    max_cap = int(policy.get("mcp", {}).get("max_cleanup_scan_items", 100))
    max_items = max(5, min(int(arguments.get("max_items", 30)), max_cap))
    root_path = str(arguments.get("root_path") or "").strip()
    stale_days = int(policy.get("modules", {}).get("disk_policy", {}).get("stale_cache_days", 60))
    ledger_path = default_data_dir(data_dir) / "ledger.sqlite3"
    ledger = UndoLedger(ledger_path) if ledger_path.is_file() else None

    findings: list[dict[str, Any]] = []
    skipped_placeholders = 0
    green_mb = 0.0
    amber_mb = 0.0
    cloud_count = 0
    ai_bloat_mb = 0.0

    if scope == "quick_ai_bloat":
        wroots = policy.get("storage_tiers", {}).get("local_ssd", {}).get("paths", [])
        res = audit_ai_bloat(workspace_roots=wroots, stale_days=stale_days, max_items=max_items)
        skipped_placeholders = int(res["skipped_cloud_placeholders"])
        green_mb = float(res["summary"]["reclaimable_green_mb"])
        amber_mb = float(res["summary"]["review_amber_mb"])
        ai_bloat_mb = float(res["summary"]["ai_bloat_mb"])
        findings = [
            {
                "path": f["path"],
                "category": f["category"],
                "tier": f["tier"],
                "size_mb": f["size_mb"],
                "reason": f["reason"],
                "suggested_action": f["suggested_action"],
            }
            for f in res["findings"]
        ]
    elif scope == "cloud_misplacements":
        res = audit_cloud_misplacements(max_items=max_items)
        skipped_placeholders = int(res["skipped_cloud_placeholders"])
        cloud_count = int(res["summary"]["cloud_misplacement_count"])
        amber_mb = float(res["summary"]["total_mb"])
        findings = [
            {
                "path": f["path"],
                "category": f["category"],
                "tier": f["tier"],
                "size_mb": f["size_mb"],
                "reason": f["reason"],
                "suggested_action": f["suggested_action"],
            }
            for f in res["findings"]
        ]
    elif scope == "purgeable_space":
        res = audit_purgeable_space()
        amber_mb = float(res["summary"]["total_mb"])
        findings = [
            {
                "path": it["path"],
                "category": it["category"],
                "tier": it["tier"],
                "size_mb": it["size_mb"],
                "reason": f"{it['reason']} Safe command: {it['safe_command']}",
                "suggested_action": "keep_protected",
            }
            for it in res["items"][:max_items]
        ]
    elif scope == "broken_links":
        res = audit_migration_links(ledger=ledger)
        findings = [
            {
                "path": lnk["path"],
                "category": lnk["status"],
                "tier": lnk["tier"],
                "size_mb": 0.0,
                "reason": lnk["hint"],
                "suggested_action": "keep_protected" if lnk["status"] == "healthy" else "migrate_to_external",
            }
            for lnk in res["links"][:max_items]
        ]
    elif scope == "disk_delta":
        target_dir = root_path or os.fspath(Path.home())
        active_ledger = ledger if ledger is not None else UndoLedger(ledger_path)
        res = compute_disk_delta(target_dir, ledger=active_ledger, record_current=False, limit=max_items)
        ai_bloat_mb = float(res["total_delta_mb"])
        findings = [
            {
                "path": g["path"],
                "category": f"delta_{g['status']}",
                "tier": "amber" if g["delta_mb"] >= 100 else "green",
                "size_mb": g["delta_mb"],
                "reason": f"Grew by +{g['delta_mb']} MB (now {g['current_mb']} MB).",
                "suggested_action": "migrate_to_external",
            }
            for g in res["grown"][:max_items]
        ]
    elif scope == "path_audit":
        if not root_path:
            raise ValueError("'root_path' is required when scope='path_audit'.")
        res = analyze_cleanup(root_path, stale_days=stale_days)
        skipped_placeholders = int(res.get("skipped_cloud_placeholders", 0))
        green_mb = round(res["summary"]["green_bytes"] / (1024 * 1024), 1)
        amber_mb = round(res["summary"]["amber_bytes"] / (1024 * 1024), 1)
        for item in res["items"][:max_items]:
            tier = item["tier"]
            action = "keep_protected" if tier == "red" else ("trash_in_webui" if tier == "green" else "migrate_to_external")
            findings.append(
                {
                    "path": item["path"],
                    "category": item["category"],
                    "tier": tier,
                    "size_mb": round(item["size_bytes"] / (1024 * 1024), 2),
                    "reason": item["reason"],
                    "suggested_action": action,
                }
            )
    elif scope == "full_summary":
        wroots = policy.get("storage_tiers", {}).get("local_ssd", {}).get("paths", [])
        ai_res = audit_ai_bloat(workspace_roots=wroots, stale_days=stale_days, max_items=max_items // 2 or 10)
        cl_res = audit_cloud_misplacements(max_items=max_items // 2 or 10)
        skipped_placeholders = int(ai_res["skipped_cloud_placeholders"]) + int(cl_res["skipped_cloud_placeholders"])
        green_mb = float(ai_res["summary"]["reclaimable_green_mb"])
        amber_mb = round(float(ai_res["summary"]["review_amber_mb"]) + float(cl_res["summary"]["total_mb"]), 1)
        ai_bloat_mb = float(ai_res["summary"]["ai_bloat_mb"])
        cloud_count = int(cl_res["summary"]["cloud_misplacement_count"])
        combined = cl_res["findings"] + ai_res["findings"]
        findings = [
            {
                "path": f["path"],
                "category": f["category"],
                "tier": f["tier"],
                "size_mb": f["size_mb"],
                "reason": f["reason"],
                "suggested_action": f["suggested_action"],
            }
            for f in combined[:max_items]
        ]
    else:
        raise ValueError(f"Unsupported scope '{scope}'.")

    return {
        "dry_run": True,
        "scope": scope,
        "skipped_cloud_placeholders": skipped_placeholders,
        "summary": {
            "reclaimable_green_mb": green_mb,
            "review_amber_mb": amber_mb,
            "cloud_misplacement_count": cloud_count,
            "ai_bloat_mb": ai_bloat_mb,
        },
        "findings": findings,
        "next_step": "Review candidates with the user and execute approved trash/migrations in DingSlim WebUI (`dingslim serve --open`) or CLI with SHA-256 Undo Ledger.",
    }


def call_tool(
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    policy_path: str | os.PathLike[str] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Dispatch one of the 4 strictly read-only DingSlim MCP tools."""
    args = arguments if isinstance(arguments, dict) else {}
    policy = load_policy(policy_path=policy_path, data_dir=data_dir)

    if name == "dingslim_disk_budget":
        result = evaluate_disk_budget(
            args.get("path", ""),
            float(args.get("planned_write_mb", 0.0)),
            policy=policy,
        )
        ws = load_watch_state(data_dir=data_dir)
        if ws and (ws.get("broken_links_count", 0) > 0 or ws.get("alert_count", 0) > 0):
            result["watch_context"] = {
                "checked_at": ws.get("checked_at", ""),
                "overall_status": ws.get("overall_status", "OK"),
                "broken_links_count": ws.get("broken_links_count", 0),
            }
        summary = f"{result['status']}/{result['verdict']} ({result['projected_used_pct']}%)"
    elif name == "dingslim_check_path":
        result = evaluate_path_action(
            args.get("path", ""),
            args.get("action", ""),
            policy=policy,
        )
        summary = f"{result['decision']} ({result['classification']}/{result['storage_tier']})"
    elif name == "dingslim_storage_advice":
        result = advise_storage_tier(
            args.get("category", ""),
            float(args.get("size_mb", 0.0)),
            policy=policy,
        )
        summary = f"tier={result['recommended_tier']}"
    elif name == "dingslim_plan_cleanup":
        result = _run_plan_cleanup(args, policy, data_dir=data_dir)
        summary = f"scope={result['scope']} findings={len(result['findings'])}"
    else:
        raise KeyError(f"Unknown DingSlim MCP tool: {name}")

    if policy.get("mcp", {}).get("audit_log_enabled", True):
        _append_audit_log(data_dir=data_dir, tool_name=name, arguments=args, verdict_summary=summary)

    return result


def handle_jsonrpc_message(
    msg: dict[str, Any],
    *,
    policy_path: str | os.PathLike[str] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request/notification and return response dict (or None for notifications)."""
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
        }

    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Notifications (no id) require no response
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto if client_proto in ("2024-11-05", "2025-03-26") else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "dingslim", "version": __version__},
                "instructions": (
                    "DingSlim read-only AI disk guardrail: call dingslim_disk_budget before writes >=1 GiB, "
                    "dingslim_check_path before high-risk or cloud-sync operations, dingslim_storage_advice for tier placement, "
                    "and dingslim_plan_cleanup for read-only bloat/cloud audits. Never delete files via MCP."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            payload = call_tool(tool_name, arguments, policy_path=policy_path, data_dir=data_dir)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)}],
                    "isError": True,
                },
            }
        except Exception:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "Internal MCP tool error"}, ensure_ascii=False)}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_exact(in_stream: Any, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = in_stream.read(length - len(buf))
        if not chunk:
            break
        buf.extend(chunk.encode("utf-8", "surrogateescape") if isinstance(chunk, str) else chunk)
    return bytes(buf)


def _read_framed_message(in_stream: Any) -> tuple[str, Any]:
    """Read one MCP JSON-RPC message (Content-Length or NDJSON) with a strict 16 MiB cap."""
    headers: dict[str, str] = {}
    while True:
        raw_line = in_stream.readline(MAX_MCP_MESSAGE_BYTES + 1)
        if not raw_line:
            return ("eof", None)
        raw_bytes = raw_line.encode("utf-8", "surrogateescape") if isinstance(raw_line, str) else raw_line
        if len(raw_bytes) > MAX_MCP_MESSAGE_BYTES:
            return ("error_ndjson", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Message exceeds 16 MiB limit"}})
        stripped = raw_bytes.strip()
        if not headers and not stripped:
            continue
        if not headers and stripped.startswith(b"{"):
            try:
                return ("ndjson", json.loads(stripped.decode("utf-8")))
            except (UnicodeDecodeError, ValueError):
                return ("error_ndjson", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        if raw_bytes in (b"\r\n", b"\n"):
            break
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        else:
            return ("error_ndjson", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
    if "content-length" not in headers:
        return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Missing Content-Length"}})
    try:
        length = int(headers["content-length"])
    except ValueError:
        return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid Content-Length"}})
    if length <= 0 or length > MAX_MCP_MESSAGE_BYTES:
        return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Content-Length out of bounds"}})
    body_bytes = _read_exact(in_stream, length)
    if len(body_bytes) < length:
        if not body_bytes:
            return ("eof", None)
        return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Truncated message body"}})
    try:
        return ("cl", json.loads(body_bytes.decode("utf-8")))
    except (UnicodeDecodeError, ValueError):
        return ("error_cl", {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})


def _write_framed_message(out_stream: Any, payload: dict[str, Any], mode: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    frame = (f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded) if mode == "cl" else (encoded + b"\n")
    if hasattr(out_stream, "buffer"):
        out_stream.buffer.write(frame)
        out_stream.buffer.flush()
    else:
        try:
            out_stream.write(frame)
        except TypeError:
            out_stream.write(frame.decode("utf-8"))
        out_stream.flush()


def serve_stdio(
    *,
    policy_path: str | os.PathLike[str] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the JSON-RPC 2.0 stdio MCP server loop (supports both Content-Length and NDJSON framing)."""
    in_stream: Any = stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin)
    out_stream: Any = stdout if stdout is not None else sys.stdout

    while True:
        mode, msg = _read_framed_message(in_stream)
        if mode == "eof":
            break
        if mode in ("error_cl", "error_ndjson"):
            _write_framed_message(out_stream, msg, "cl" if mode == "error_cl" else "ndjson")
            break

        resp = handle_jsonrpc_message(msg, policy_path=policy_path, data_dir=data_dir)
        if resp is not None:
            _write_framed_message(out_stream, resp, mode)

    return 0


def client_mcp_snippet(*, use_uvx: bool = True) -> dict[str, Any]:
    """Return copy-pasteable MCP server configuration snippet for Claude Code / Cursor / Codex / Antigravity."""
    if use_uvx:
        return {"mcpServers": {"dingslim": {"command": "uvx", "args": ["dingslim", "mcp"]}}}
    return {"mcpServers": {"dingslim": {"command": "dingslim", "args": ["mcp"]}}}
