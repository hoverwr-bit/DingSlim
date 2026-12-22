"""Strictly local 127.0.0.1 HTTP server with CSRF token (X-DingSlim-Token) and strict CSP."""

from __future__ import annotations

import hmac
import json
import os
import platform
import secrets
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__, edition
from . import updater as _updater
# PRO-BEGIN
from . import license as _license
# PRO-END
from .mcp_server import TOOLS as MCP_TOOLS
from .mcp_server import client_mcp_snippet
from .migrator import MigrationError, UndoLedger, VerificationError, execute_migration, plan_migration, undo_migration
from .monitor import (
    audit_migration_links,
    audit_purgeable_space,
    compute_disk_delta,
    generate_offload_env_hints,
    load_watch_state,
    render_schedule_config,
    run_watch_check,
)
from .policy import (
    advise_storage_tier,
    evaluate_disk_budget,
    evaluate_path_action,
    load_policy,
    save_policy,
)
from .rule_sync import (
    RuleSyncError,
    compile_policy_markdown,
    inspect_sync_status,
    rollback_policy_sync,
    sync_policies,
)
from .safety import SafetyError, move_to_trash
from .scanner import (
    advise_volumes,
    analyze_cleanup,
    audit_ai_bloat,
    audit_cloud_misplacements,
    find_duplicates,
    scan_directory,
)

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB JSON limit


def _resolve_web_dir(web_dir: str | os.PathLike[str] | None = None) -> Path:
    if web_dir is not None:
        return Path(web_dir).resolve()
    env_web = os.environ.get("DINGSLIM_WEB_DIR", "").strip()
    if env_web:
        p = Path(env_web).expanduser().resolve()
        if p.is_dir():
            return p
    repo_web = Path(__file__).resolve().parent.parent / "web"
    if repo_web.is_dir():
        return repo_web
    pkg_web = Path(__file__).resolve().parent / "web"
    if pkg_web.is_dir():
        return pkg_web
    raise FileNotFoundError("Unable to locate DingSlim web assets directory.")


class DingSlimHTTPServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server holding CSRF token, ledger, data_dir, and web root."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        csrf_token: str,
        ledger: UndoLedger,
        web_dir: Path,
        data_dir: Path | None = None,
        trash_dir: Path | None = None,
        license_keys: dict[str, Any] | None = None,
    ) -> None:
        host = server_address[0]
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"DingSlim server is strictly local loopback only; refused host '{host}'.")
        super().__init__(server_address, handler_cls)
        self.csrf_token = csrf_token
        self.ledger = ledger
        self.web_dir = web_dir
        self.data_dir = data_dir if data_dir is not None else ledger.db_path.parent
        self.trash_dir = trash_dir
        self.license_keys = license_keys


class DingSlimRequestHandler(BaseHTTPRequestHandler):
    server: DingSlimHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Quiet by default unless DINGSLIM_HTTP_LOG=1
        if os.environ.get("DINGSLIM_HTTP_LOG") == "1":
            super().log_message(format, *args)

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _check_origin_and_csrf(self) -> bool:
        port = self.server.server_address[1]
        allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = (self.headers.get("Host") or "").strip().lower()
        if not host or host not in allowed_hosts:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden Host header."})
            return False

        origin = self.headers.get("Origin", "").strip()
        if origin:
            allowed = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
            if origin.rstrip("/") not in allowed:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden Origin header."})
                return False

        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden Sec-Fetch-Site header."})
            return False

        token = self.headers.get("X-DingSlim-Token", "").strip()
        if not token or not hmac.compare_digest(token, self.server.csrf_token):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Missing or invalid X-DingSlim-Token CSRF header."},
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError("Request body exceeds maximum allowed size.")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _serve_static(self, rel_name: str, content_type: str, *, inject_token: bool = False) -> None:
        fpath = (self.server.web_dir / rel_name).resolve()
        if not str(fpath).startswith(str(self.server.web_dir.resolve())) or not fpath.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found."})
            return
        raw = fpath.read_bytes()
        if inject_token:
            text = raw.decode("utf-8")
            placeholder = '<meta name="dingslim-token" content="">'
            injected = f'<meta name="dingslim-token" content="{self.server.csrf_token}">'
            text = text.replace(placeholder, injected, 1)
            raw = text.encode("utf-8")
        self._send_bytes(HTTPStatus.OK, raw, content_type)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            self._serve_static("index.html", "text/html; charset=utf-8", inject_token=True)
            return
        if path == "/styles.css":
            self._serve_static("styles.css", "text/css; charset=utf-8")
            return
        if path == "/app.js":
            self._serve_static("app.js", "application/javascript; charset=utf-8")
            return
        if path in ("/icon.svg", "/favicon.ico"):
            self._serve_static("icon.svg", "image/svg+xml; charset=utf-8")
            return
        if path == "/api/health":
            ed_name, _ = edition.detect(
                data_dir=os.fspath(self.server.data_dir),
                keys=self.server.license_keys,
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "app": "DingSlim",
                    "service": "DingSlim",
                    "version": __version__,
                    "edition": ed_name,
                    "platform": platform.system(),
                    "home": os.fspath(Path.home()),
                },
            )
            return

        if path.startswith("/api/"):
            if not self._check_origin_and_csrf():
                return
            data_dir_str = os.fspath(self.server.data_dir)
            keys = self.server.license_keys
            try:
                if path == "/api/capabilities":
                    desc = edition.describe(data_dir=data_dir_str, keys=keys)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "app": "DingSlim",
                            "version": __version__,
                            **desc,
                        },
                    )
                    return
                if path == "/api/license":
                    desc = edition.describe(data_dir=data_dir_str, keys=keys)
                    self._send_json(HTTPStatus.OK, {"ok": True, **desc})
                    return
                if path == "/api/team/audit-report":
                    edition.require("team_audit_report", data_dir=data_dir_str, keys=keys)
                    batches = self.server.ledger.list_batches(limit=200)
                    vols = advise_volumes()
                    ed_desc = edition.describe(data_dir=data_dir_str, keys=keys)
                    completed = [b for b in batches if b.get("status") == "completed"]
                    undone = [b for b in batches if b.get("status") == "undone"]
                    failed = [b for b in batches if b.get("status") == "failed"]
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "app": "DingSlim",
                            "version": __version__,
                            "platform": platform.system(),
                            "edition": ed_desc["edition"],
                            "license": ed_desc["license"],
                            "volumes": vols["volumes"],
                            "recommendation": vols["recommendation"],
                            "ledger_summary": {
                                "total_batches": len(batches),
                                "completed_batches": len(completed),
                                "undone_batches": len(undone),
                                "failed_batches": len(failed),
                                "completed_bytes": sum(int(b.get("total_bytes") or 0) for b in completed),
                            },
                            "recent_batches": batches[:25],
                        },
                    )
                    return
                if path == "/api/volumes":
                    self._send_json(HTTPStatus.OK, {"ok": True, **advise_volumes()})
                    return
                if path == "/api/ledger":
                    batches = self.server.ledger.list_batches(limit=100)
                    policy_batches = self.server.ledger.list_policy_sync_batches(limit=50)
                    self._send_json(HTTPStatus.OK, {"ok": True, "batches": batches, "policy_sync_batches": policy_batches})
                    return
                if path == "/api/policy":
                    cfg = load_policy(data_dir=data_dir_str)
                    compiled = compile_policy_markdown(cfg)
                    sync_status = inspect_sync_status(cfg, include_diff=False)
                    sync_batches = self.server.ledger.list_policy_sync_batches(limit=20)
                    all_targets = [
                        {
                            **tgt,
                            "exists": Path(os.path.expanduser(str(tgt.get("path", "")))).is_file()
                            if tgt.get("scope") == "global"
                            else False,
                        }
                        for tgt in cfg.get("sync", {}).get("targets", [])
                    ]
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "policy": cfg,
                            "compiled": compiled,
                            "sync_status": sync_status,
                            "all_targets": all_targets,
                            "sync_batches": sync_batches,
                            "mcp_snippet": client_mcp_snippet(use_uvx=True),
                        },
                    )
                    return
                if path == "/api/mcp/snippet":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "uvx": client_mcp_snippet(use_uvx=True),
                            "local": client_mcp_snippet(use_uvx=False),
                            "tools": [{"name": t["name"], "description": t["description"]} for t in MCP_TOOLS],
                        },
                    )
                    return
                if path == "/api/watch/status":
                    cached = load_watch_state(data_dir=data_dir_str)
                    sched = render_schedule_config()
                    self._send_json(HTTPStatus.OK, {"ok": True, "watch": cached, "schedule": sched})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown endpoint: {path}"})
                return
            except edition.EditionError as exc:
                self._send_json(
                    HTTPStatus.PAYMENT_REQUIRED,
                    {
                        "ok": False,
                        "code": "edition_required",
                        "feature": exc.feature,
                        "minimum": exc.minimum,
                        "error": exc.message,
                    },
                )
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        if not self._check_origin_and_csrf():
            return

        try:
            body = self._read_json_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        data_dir_str = os.fspath(self.server.data_dir)
        keys = self.server.license_keys

        try:
            # PRO-BEGIN
            if path == "/api/license":
                key = str(body.get("license") or body.get("key") or "").strip()
                if not key:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "code": "license_missing", "error": "License key is required."},
                    )
                    return
                payload = _license.install(key, data_dir=data_dir_str, keys=keys)
                desc = edition.describe(data_dir=data_dir_str, keys=keys)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "edition": payload["ed"],
                        "license": payload,
                        "capabilities": desc,
                    },
                )
                return
            # PRO-END

            if path == "/api/scan":
                target = str(body.get("path") or Path.home())
                max_depth = int(body.get("max_depth", 6))
                max_entries = int(body.get("max_entries", 30000))
                large_file_mb = int(body.get("large_file_mb", 100))
                scan_res = scan_directory(
                    target,
                    max_depth=max(1, min(max_depth, 20)),
                    max_entries=max(100, min(max_entries, 200000)),
                    large_file_mb=max(1, large_file_mb),
                )
                dup_res = find_duplicates(
                    target,
                    min_size_bytes=max(1, int(body.get("min_dup_bytes", 1024))),
                    max_depth=max(1, min(max_depth, 20)),
                    max_entries=max(100, min(max_entries, 200000)),
                )
                cleanup_res = analyze_cleanup(
                    target,
                    duplicate_result=dup_res,
                    max_depth=max(1, min(max_depth, 20)),
                    max_entries=max(100, min(max_entries, 200000)),
                )
                delta_res = compute_disk_delta(
                    target,
                    ledger=self.server.ledger,
                    current_scan=scan_res,
                    record_current=True,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "scan": scan_res, "duplicates": dup_res, "cleanup": cleanup_res, "delta": delta_res},
                )
                return

            if path == "/api/duplicates":
                target = str(body.get("path") or Path.home())
                min_bytes = max(1, int(body.get("min_size_bytes", 1024)))
                max_depth = max(1, min(int(body.get("max_depth", 10)), 20))
                dup_res = find_duplicates(target, min_size_bytes=min_bytes, max_depth=max_depth)
                self._send_json(HTTPStatus.OK, {"ok": True, "duplicates": dup_res})
                return

            if path == "/api/trash":
                raw_paths = body.get("paths")
                if not isinstance(raw_paths, list) or not raw_paths:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Provide a non-empty 'paths' list."})
                    return
                dry_run = bool(body.get("dry_run", True))
                if len(raw_paths) > 1:
                    edition.require("batch_dedup_trash", data_dir=data_dir_str, keys=keys)
                else:
                    edition.require("safe_trash_single", data_dir=data_dir_str, keys=keys)
                results = []
                blocked = []
                for p in raw_paths:
                    try:
                        res = move_to_trash(str(p), dry_run=dry_run, trash_dir=self.server.trash_dir)
                        results.append(res)
                    except (SafetyError, FileNotFoundError, OSError) as item_exc:
                        blocked.append({"path": str(p), "error": str(item_exc)})
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": len(blocked) == 0,
                        "dry_run": dry_run,
                        "results": results,
                        "blocked": blocked,
                        "total_bytes": sum(int(r.get("size_bytes", 0)) for r in results),
                    },
                )
                return

            if path == "/api/migrate/plan":
                source = str(body.get("source", "")).strip()
                dest = str(body.get("dest", "")).strip()
                link_mode = str(body.get("link_mode", "auto")).strip()
                if not source or not dest:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "Both 'source' and 'dest' paths are required."},
                    )
                    return
                plan = plan_migration(source, dest, link_mode=link_mode)
                self._send_json(HTTPStatus.OK, {"ok": True, "plan": plan})
                return

            if path == "/api/migrate/execute":
                edition.require("safe_mover_execute", data_dir=data_dir_str, keys=keys)
                source = str(body.get("source", "")).strip()
                dest = str(body.get("dest", "")).strip()
                link_mode = str(body.get("link_mode", "auto")).strip()
                note = str(body.get("note", "")).strip()
                if not source or not dest:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "Both 'source' and 'dest' paths are required."},
                    )
                    return
                result = execute_migration(
                    source,
                    dest,
                    ledger=self.server.ledger,
                    link_mode=link_mode,
                    note=note,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "migration": result})
                return

            if path == "/api/migrate/undo":
                edition.require("undo_ledger", data_dir=data_dir_str, keys=keys)
                batch_id = str(body.get("batch_id", "")).strip()
                if not batch_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "'batch_id' is required."})
                    return
                result = undo_migration(batch_id, ledger=self.server.ledger)
                self._send_json(HTTPStatus.OK, {"ok": True, "undo": result})
                return

            if path == "/api/policy":
                raw_policy = body.get("policy") if isinstance(body.get("policy"), dict) else body
                saved_path = save_policy(raw_policy, data_dir=data_dir_str)
                cfg = load_policy(policy_path=saved_path)
                compiled = compile_policy_markdown(cfg)
                sync_status = inspect_sync_status(cfg, include_diff=False)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "path": os.fspath(saved_path),
                        "policy": cfg,
                        "compiled": compiled,
                        "sync_status": sync_status,
                    },
                )
                return

            if path == "/api/policy/diff":
                cfg = load_policy(data_dir=data_dir_str)
                lang = str(body.get("language") or "").strip() or None
                status = inspect_sync_status(cfg, language=lang, include_diff=True)
                self._send_json(HTTPStatus.OK, {"ok": True, **status})
                return

            if path == "/api/policy/sync":
                cfg = load_policy(data_dir=data_dir_str)
                dry_run = bool(body.get("dry_run", True))
                lang = str(body.get("language") or "").strip() or None
                note = str(body.get("note") or "").strip()
                result = sync_policies(cfg, dry_run=dry_run, ledger=self.server.ledger, language=lang, note=note)
                self._send_json(HTTPStatus.OK, {"ok": True, "sync": result})
                return

            if path == "/api/policy/rollback":
                batch_id = str(body.get("batch_id") or "").strip()
                if not batch_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "'batch_id' is required."})
                    return
                result = rollback_policy_sync(batch_id, ledger=self.server.ledger)
                self._send_json(HTTPStatus.OK, {"ok": True, "rollback": result})
                return

            if path == "/api/audit/cloud":
                roots = body.get("cloud_roots") if isinstance(body.get("cloud_roots"), list) else None
                max_depth = max(1, min(int(body.get("max_depth", 5)), 12))
                max_items = max(5, min(int(body.get("max_items", 50)), 200))
                result = audit_cloud_misplacements(cloud_roots=roots, max_depth=max_depth, max_items=max_items)
                self._send_json(HTTPStatus.OK, {"ok": True, "audit": result})
                return

            if path == "/api/audit/ai":
                cfg = load_policy(data_dir=data_dir_str)
                wroots = body.get("workspace_roots")
                if not isinstance(wroots, list):
                    wroots = cfg.get("storage_tiers", {}).get("local_ssd", {}).get("paths", [])
                stale_days = max(7, min(int(body.get("stale_days", 60)), 365))
                max_items = max(5, min(int(body.get("max_items", 50)), 200))
                result = audit_ai_bloat(workspace_roots=wroots, stale_days=stale_days, max_items=max_items)
                self._send_json(HTTPStatus.OK, {"ok": True, "audit": result})
                return

            if path == "/api/policy/check":
                cfg = load_policy(data_dir=data_dir_str)
                target_p = str(body.get("path") or "").strip()
                action = str(body.get("action") or "write").strip()
                planned_mb = float(body.get("planned_write_mb", 0.0))
                res_path = evaluate_path_action(target_p, action, policy=cfg)
                res_budget = evaluate_disk_budget(target_p, planned_mb, policy=cfg)
                self._send_json(HTTPStatus.OK, {"ok": True, "path_check": res_path, "disk_budget": res_budget})
                return

            if path == "/api/policy/advice":
                cfg = load_policy(data_dir=data_dir_str)
                category = str(body.get("category") or "").strip()
                size_mb = float(body.get("size_mb", 0.0))
                res = advise_storage_tier(category, size_mb, policy=cfg)
                self._send_json(HTTPStatus.OK, {"ok": True, "advice": res})
                return

            if path == "/api/audit/delta":
                target = str(body.get("path") or Path.home()).strip()
                record_current = bool(body.get("record_current", True))
                max_depth = max(1, min(int(body.get("max_depth", 5)), 12))
                res = compute_disk_delta(
                    target,
                    ledger=self.server.ledger,
                    record_current=record_current,
                    max_depth=max_depth,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "delta": res})
                return

            if path == "/api/audit/links":
                extra = body.get("extra_paths") if isinstance(body.get("extra_paths"), list) else None
                res = audit_migration_links(ledger=self.server.ledger, extra_paths=extra)
                self._send_json(HTTPStatus.OK, {"ok": True, "audit": res})
                return

            if path == "/api/audit/purgeable":
                res = audit_purgeable_space()
                self._send_json(HTTPStatus.OK, {"ok": True, "audit": res})
                return

            if path == "/api/updates/check":
                try:
                    res = _updater.check_for_updates(__version__)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/watch/check":
                cfg = load_policy(data_dir=data_dir_str)
                notify = bool(body.get("notify", False))
                res = run_watch_check(policy=cfg, data_dir=data_dir_str, ledger=self.server.ledger, notify=notify)
                self._send_json(HTTPStatus.OK, {"ok": True, "watch": res})
                return

            if path == "/api/offload-env":
                dest_root = str(body.get("dest_root") or "").strip()
                res = generate_offload_env_hints(dest_root)
                self._send_json(HTTPStatus.OK, {"ok": True, "offload": res})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown endpoint: {path}"})
        except edition.EditionError as exc:
            self._send_json(
                HTTPStatus.PAYMENT_REQUIRED,
                {
                    "ok": False,
                    "code": "edition_required",
                    "feature": exc.feature,
                    "minimum": exc.minimum,
                    "error": exc.message,
                },
            )
        except SafetyError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
        except (VerificationError, MigrationError, RuleSyncError) as exc:
            self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": str(exc)})
        except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "Internal server error"})


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    ledger_path: str | os.PathLike[str] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
    token: str | None = None,
    web_dir: str | os.PathLike[str] | None = None,
    trash_dir: str | os.PathLike[str] | None = None,
    license_keys: dict[str, Any] | None = None,
) -> DingSlimHTTPServer:
    """Create a strictly local loopback DingSlim HTTP server."""
    csrf_token = token or secrets.token_urlsafe(32)
    resolved_data_dir = Path(data_dir).expanduser().resolve() if data_dir is not None else None
    if ledger_path is None and resolved_data_dir is not None:
        ledger_path = resolved_data_dir / "ledger.sqlite3"
    ledger = UndoLedger(ledger_path)
    if resolved_data_dir is None:
        resolved_data_dir = ledger.db_path.parent
    resolved_web = _resolve_web_dir(web_dir)
    resolved_trash = Path(trash_dir) if trash_dir is not None else None
    return DingSlimHTTPServer(
        (host, port),
        DingSlimRequestHandler,
        csrf_token=csrf_token,
        ledger=ledger,
        web_dir=resolved_web,
        data_dir=resolved_data_dir,
        trash_dir=resolved_trash,
        license_keys=license_keys,
    )
