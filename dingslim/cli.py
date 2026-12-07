"""DingSlim Command-Line Interface (scan, duplicates, plan-move, move, undo, ledger, serve)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from pathlib import Path
from typing import Sequence

from . import __version__, edition
from . import license as _license
from .migrator import MigrationError, UndoLedger, execute_migration, plan_migration, undo_migration
from .safety import SafetyError
from .scanner import analyze_cleanup, find_duplicates, format_bytes, scan_directory
from .server import create_server


def _print_json(data: object) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _cmd_scan(args: argparse.Namespace) -> int:
    scan_res = scan_directory(
        args.path,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
        top_n=args.top,
        large_file_mb=args.large_mb,
    )
    dup_res = find_duplicates(args.path, max_depth=args.max_depth, max_entries=args.max_entries)
    cleanup_res = analyze_cleanup(
        args.path,
        duplicate_result=dup_res,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
    )
    payload = {"scan": scan_res, "duplicates": dup_res, "cleanup": cleanup_res}
    if args.json:
        _print_json(payload)
        return 0

    print(f"DingSlim Scan: {scan_res['root']}")
    print(
        f"  Files: {scan_res['scanned_files']} | Dirs: {scan_res['scanned_dirs']} | "
        f"Total: {format_bytes(scan_res['total_bytes'])} | Elapsed: {scan_res['elapsed_ms']} ms"
    )
    csum = cleanup_res["summary"]
    print(
        f"  Traffic-Light Advisor: Green={csum['green_count']} ({format_bytes(csum['green_bytes'])}) | "
        f"Amber={csum['amber_count']} ({format_bytes(csum['amber_bytes'])}) | "
        f"Red Locked={csum['red_count']}"
    )
    print("\nTop Largest Folders:")
    for f in scan_res["largest_folders"][:10]:
        lock = " [LOCKED]" if f["protected"] else ""
        print(f"  {format_bytes(f['size_bytes']):>10}  {f['rel_path']}{lock}")
    print("\nTop Largest Files:")
    for f in scan_res["largest_files"][:10]:
        lock = " [LOCKED]" if f["protected"] else ""
        print(f"  {format_bytes(f['size_bytes']):>10}  {f['rel_path']}{lock}")
    return 0


def _cmd_duplicates(args: argparse.Namespace) -> int:
    res = find_duplicates(
        args.path,
        min_size_bytes=args.min_bytes,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
    )
    if args.json:
        _print_json(res)
        return 0

    st = res["stage_stats"]
    print(f"DingSlim Two-Stage SHA-256 Duplicate Finder: {res['root']}")
    print(
        f"  Scanned: {st['total_files_scanned']} -> Size Candidates: {st['size_candidates']} -> "
        f"64KB Partial: {st['partial_hash_candidates']} -> Confirmed Groups: {st['confirmed_groups']}"
    )
    print(
        f"  Reclaimable: {st['reclaimable_files']} file(s), {format_bytes(st['reclaimable_bytes'])} "
        f"({res['elapsed_ms']} ms)"
    )
    for idx, grp in enumerate(res["groups"][:20], 1):
        print(f"\n  Group #{idx} | {format_bytes(grp['size_bytes'])} x {grp['count']} | sha256:{grp['sha256'][:16]}...")
        for f in grp["files"]:
            tag = "KEEP" if f["role"] == "keep" else "DUP "
            print(f"    [{tag}] {f['rel_path']}")
    return 0


def _cmd_plan_move(args: argparse.Namespace) -> int:
    plan = plan_migration(args.source, args.dest, link_mode=args.link_mode)
    if args.json:
        _print_json(plan)
        return 0 if plan["ready"] else 1

    print("DingSlim Dry-Run Migration Plan (Read-Only):")
    print(f"  Source:        {plan['source_path']}")
    print(f"  Destination:   {plan['dest_path']}")
    print(f"  Link Mode:     {plan['effective_link_mode']}")
    print(f"  Files / Size:  {plan['file_count']} file(s), {format_bytes(plan['total_bytes'])}")
    print(f"  Dest Free:     {format_bytes(plan['dest_free_bytes'])} (required: {format_bytes(plan['required_bytes'])})")
    print(f"  Manifest Hash: {plan['manifest_sha256']}")
    print(f"  Ready:         {'YES' if plan['ready'] else 'NO'}")
    for w in plan["warnings"]:
        print(f"  [WARN]  {w}")
    for e in plan["errors"]:
        print(f"  [ERROR] {e}")
    return 0 if plan["ready"] else 1


def _cmd_move(args: argparse.Namespace) -> int:
    if not args.yes:
        plan = plan_migration(args.source, args.dest, link_mode=args.link_mode)
        if args.json:
            _print_json({"executed": False, "reason": "Pass --yes to execute verified migration.", "plan": plan})
            return 0
        print("Dry-Run Preview Only (pass --yes to execute verified migration):")
        print(f"  {plan['source_path']} -> {plan['dest_path']} ({plan['file_count']} files, {format_bytes(plan['total_bytes'])})")
        print(f"  Manifest SHA-256: {plan['manifest_sha256']}")
        return 0

    ledger = UndoLedger(args.ledger)
    result = execute_migration(
        args.source,
        args.dest,
        ledger=ledger,
        link_mode=args.link_mode,
        note=args.note,
    )
    if args.json:
        _print_json(result)
        return 0

    print(f"Migration Completed & Verified (Batch ID: {result['batch_id']})")
    print(f"  Source: {result['source_path']} (link={result['link_mode']}, created={result['link_created']})")
    print(f"  Dest:   {result['dest_path']}")
    print(f"  Files:  {result['verified_files']} verified ({format_bytes(result['total_bytes'])})")
    print(f"  Undo:   dingslim undo {result['batch_id']}")
    return 0


def _cmd_undo(args: argparse.Namespace) -> int:
    ledger = UndoLedger(args.ledger)
    result = undo_migration(args.batch_id, ledger=ledger)
    if args.json:
        _print_json(result)
        return 0

    print(f"Undo Completed & SHA-256 Verified (Batch ID: {result['batch_id']})")
    print(f"  Restored: {result['restored_path']}")
    print(f"  Verified: {result['files_verified']} file(s), {format_bytes(result['total_bytes'])}")
    return 0


def _cmd_ledger(args: argparse.Namespace) -> int:
    ledger = UndoLedger(args.ledger)
    batches = ledger.list_batches(limit=args.limit)
    if args.json:
        _print_json({"batches": batches})
        return 0

    if not batches:
        print("Undo Ledger is empty.")
        return 0
    for b in batches:
        print(
            f"{b['batch_id']} | {b['status']:<9} | {b['file_count']} files ({format_bytes(b['total_bytes'])}) | "
            f"{b['source_path']} -> {b['dest_path']}"
        )
    return 0


def _cmd_license(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or ""
    if args.license_action == "install":
        payload = _license.install(args.key, data_dir=data_dir)
        out = {"ok": True, "edition": payload["ed"], "license": payload}
        if args.json:
            _print_json(out)
            return 0
        print(f"DingSlim license activated: edition={payload['ed']} prefix={payload['prefix']} exp={payload['exp']}")
        return 0

    desc = edition.describe(data_dir=data_dir)
    if args.json:
        _print_json(desc)
        return 0
    print(f"DingSlim Edition: {desc['edition']} (enforced={desc['enforced']})")
    print(f"  Features ({len(desc['features'])}): {', '.join(desc['features'])}")
    print(f"  License: {json.dumps(desc['license'], ensure_ascii=False)}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    srv = None
    last_err: OSError | None = None
    span = 20 if args.auto_port else 1
    for offset in range(span):
        try_port = args.port + offset
        try:
            srv = create_server(
                host="127.0.0.1",
                port=try_port,
                ledger_path=args.ledger,
                data_dir=args.data_dir,
                web_dir=args.web_root,
            )
            break
        except OSError as exc:
            last_err = exc
    if srv is None:
        raise last_err or OSError(f"Unable to bind DingSlim server on port {args.port}")

    actual_port = srv.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    state_file = Path(srv.data_dir) / "server.json"
    try:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps({"url": url, "port": actual_port, "pid": os.getpid(), "version": __version__}, indent=2),
            encoding="utf-8",
        )
    except OSError:
        pass

    print(f"DingSlim v{__version__} local server running at {url} (127.0.0.1 only, zero telemetry)")
    print("Press Ctrl+C to stop.")
    if args.open:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down DingSlim server.")
    finally:
        srv.server_close()
        try:
            if state_file.exists():
                state_file.unlink()
        except OSError:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dingslim",
        description="DingSlim — Local-First Disk Doctor, SHA-256 Duplicate Finder & Safe C-to-D Mover",
    )
    parser.add_argument("--version", action="version", version=f"DingSlim {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a folder for largest folders/files and traffic-light cleanup advice")
    p_scan.add_argument("path", help="Directory path to scan")
    p_scan.add_argument("--max-depth", type=int, default=8)
    p_scan.add_argument("--max-entries", type=int, default=50000)
    p_scan.add_argument("--top", type=int, default=25)
    p_scan.add_argument("--large-mb", type=int, default=100)
    p_scan.add_argument("--json", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_dup = sub.add_parser("duplicates", help="Find exact duplicates using two-stage SHA-256 hashing")
    p_dup.add_argument("path", help="Directory path to scan")
    p_dup.add_argument("--min-bytes", type=int, default=1024)
    p_dup.add_argument("--max-depth", type=int, default=10)
    p_dup.add_argument("--max-entries", type=int, default=50000)
    p_dup.add_argument("--json", action="store_true")
    p_dup.set_defaults(func=_cmd_duplicates)

    p_plan = sub.add_parser("plan-move", help="Dry-run migration plan with SHA-256 manifest & free-space check")
    p_plan.add_argument("source", help="Source file or directory")
    p_plan.add_argument("dest", help="Destination directory or target path")
    p_plan.add_argument("--link-mode", choices=("auto", "symlink", "junction", "none"), default="auto")
    p_plan.add_argument("--json", action="store_true")
    p_plan.set_defaults(func=_cmd_plan_move)

    p_move = sub.add_parser("move", help="Execute a SHA-256 verified migration with Undo Ledger")
    p_move.add_argument("source", help="Source file or directory")
    p_move.add_argument("dest", help="Destination directory or target path")
    p_move.add_argument("--link-mode", choices=("auto", "symlink", "junction", "none"), default="auto")
    p_move.add_argument("--ledger", default=None, help="Custom SQLite Undo Ledger path")
    p_move.add_argument("--note", default="", help="Optional batch note")
    p_move.add_argument("--yes", action="store_true", help="Confirm execution (without --yes runs dry-run preview)")
    p_move.add_argument("--json", action="store_true")
    p_move.set_defaults(func=_cmd_move)

    p_undo = sub.add_parser("undo", help="1-click SHA-256 verified rollback of a completed migration batch")
    p_undo.add_argument("batch_id", help="Migration batch ID from the Undo Ledger")
    p_undo.add_argument("--ledger", default=None, help="Custom SQLite Undo Ledger path")
    p_undo.add_argument("--json", action="store_true")
    p_undo.set_defaults(func=_cmd_undo)

    p_ledger = sub.add_parser("ledger", help="List migration history from the SQLite Undo Ledger")
    p_ledger.add_argument("--ledger", default=None, help="Custom SQLite Undo Ledger path")
    p_ledger.add_argument("--limit", type=int, default=50)
    p_ledger.add_argument("--json", action="store_true")
    p_ledger.set_defaults(func=_cmd_ledger)

    p_serve = sub.add_parser("serve", help="Start the strictly local 127.0.0.1 Web UI")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--auto-port", action="store_true", help="Automatically try subsequent ports if busy")
    p_serve.add_argument("--data-dir", default=None, help="Custom DingSlim data directory (ledger + license)")
    p_serve.add_argument("--web-root", default=None, help="Custom Web UI assets directory")
    p_serve.add_argument("--ledger", default=None, help="Custom SQLite Undo Ledger path")
    p_serve.add_argument("--open", action="store_true", help="Open the UI in the default browser")
    p_serve.set_defaults(func=_cmd_serve)

    p_lic = sub.add_parser("license", help="Inspect or install an offline DS2 / DK2 Ed25519 license key")
    lic_sub = p_lic.add_subparsers(dest="license_action", required=True)
    p_lic_status = lic_sub.add_parser("status", help="Show active edition and offline license details")
    p_lic_status.add_argument("--data-dir", default=None)
    p_lic_status.add_argument("--json", action="store_true")
    p_lic_status.set_defaults(func=_cmd_license)

    p_lic_install = lic_sub.add_parser("install", help="Verify and install a DS2 or DK2 offline license key")
    p_lic_install.add_argument("key", help="Signed DS2.* or DK2.* license key")
    p_lic_install.add_argument("--data-dir", default=None)
    p_lic_install.add_argument("--json", action="store_true")
    p_lic_install.set_defaults(func=_cmd_license)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (SafetyError, MigrationError, FileNotFoundError, NotADirectoryError, ValueError) as exc:
        if getattr(args, "json", False):
            _print_json({"ok": False, "error": str(exc)})
        else:
            print(f"[DingSlim Error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
