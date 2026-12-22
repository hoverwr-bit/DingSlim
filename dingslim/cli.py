"""DingSlim Command-Line Interface (scan, duplicates, audit-cloud, policy, mcp, move, undo, ledger, serve)."""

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
from .agent_audit import audit_agent_homes
from .health_card import render_health_card, should_use_color
from .mcp_server import serve_stdio
from .migrator import MigrationError, UndoLedger, execute_migration, plan_migration, undo_migration
from .monitor import (
    audit_migration_links,
    audit_purgeable_space,
    compute_disk_delta,
    generate_offload_env_hints,
    render_schedule_config,
    run_watch_check,
)
from .policy import (
    advise_storage_tier,
    build_default_policy,
    default_policy_path,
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
from .safety import SafetyError, list_volumes
from .scanner import (
    analyze_cleanup,
    audit_ai_bloat,
    audit_cloud_misplacements,
    find_duplicates,
    format_bytes,
    scan_directory,
)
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


def _cmd_mcp(args: argparse.Namespace) -> int:
    return serve_stdio(policy_path=args.policy, data_dir=args.data_dir)


def _cmd_audit_cloud(args: argparse.Namespace) -> int:
    roots = args.root if args.root else None
    res = audit_cloud_misplacements(cloud_roots=roots, max_depth=args.max_depth, max_items=args.max_items)
    if args.json:
        _print_json(res)
        return 0
    s = res["summary"]
    print(f"DingSlim Cloud Misplacement Audit (Dry-Run, {res['elapsed_ms']} ms)")
    print(f"  Cloud roots scanned: {len(res['cloud_roots'])} | Skipped dataless placeholders: {res['skipped_cloud_placeholders']}")
    print(f"  Findings: {s['cloud_misplacement_count']} (Red={s['red_count']}, Amber={s['amber_count']}, Total={s['total_mb']} MB)")
    for f in res["findings"][:20]:
        print(f"  [{f['tier'].upper():<5}] {f['category']:<20} {f['size_mb']:>7.1f} MB  {f['path']}")
        print(f"         -> {f['reason']}")
    return 0


def _cmd_audit_ai(args: argparse.Namespace) -> int:
    policy = load_policy(policy_path=args.policy, data_dir=args.data_dir)
    wroots = args.workspace if args.workspace else policy.get("storage_tiers", {}).get("local_ssd", {}).get("paths", [])
    res = audit_ai_bloat(workspace_roots=wroots, stale_days=args.stale_days, max_items=args.max_items)
    if args.json:
        _print_json(res)
        return 0
    s = res["summary"]
    print(f"DingSlim AI Bloat Audit (Dry-Run, {res['elapsed_ms']} ms)")
    print(f"  Green reclaimable: {s['reclaimable_green_mb']} MB | Amber review: {s['review_amber_mb']} MB | Total: {s['ai_bloat_mb']} MB")
    for f in res["findings"][:20]:
        print(f"  [{f['tier'].upper():<5}] {f['category']:<20} {f['size_mb']:>7.1f} MB  {f['path']}")
    return 0


def _cmd_audit_agents(args: argparse.Namespace) -> int:
    cwd_path = None if getattr(args, "no_cwd", False) else Path.cwd()
    res = audit_agent_homes(
        cwd=cwd_path,
        stale_session_days=args.stale_session_days,
        stale_scratch_days=args.stale_scratch_days,
    )
    ai_bloat = None if getattr(args, "no_bloat", False) else audit_ai_bloat(workspace_roots=[])
    volumes = list_volumes()
    if args.json:
        payload = dict(res)
        if ai_bloat is not None:
            payload["ai_bloat"] = ai_bloat
        payload["volumes"] = volumes
        _print_json(payload)
        return 0
    if getattr(args, "plain", False):
        z = res["zones"]
        print(f"DingSlim 4-Zone Agent Audit (Dry-Run, {res['elapsed_ms']} ms, rule_bloat={res['rule_bloat_count']})")
        print(
            f"  Zone1 Rules(RED): {z['zone1_rules_locked']['count']} ({z['zone1_rules_locked']['size_mb']} MB) | "
            f"Zone2 Sessions(AMBER): {z['zone2_sessions_cold']['count']} ({z['zone2_sessions_cold']['size_mb']} MB) | "
            f"Zone3 Scratch(GREEN): {z['zone3_scratch_cache']['count']} ({z['zone3_scratch_cache']['size_mb']} MB) | "
            f"Zone4 Agent-Named(AMBER): {z['zone4_agent_named']['count']} ({z['zone4_agent_named']['size_mb']} MB)"
        )
        for f in res["findings"][:25]:
            if "est_tokens" in f:
                linfo = f", {f['line_count']}L" if "line_count" in f else ""
                rinfo = f", ~{f['rule_count']} rules" if f.get("rule_count") else ""
                extra = f" (~{f['est_tokens']}t{linfo}{rinfo}{' BLOAT!' if f.get('bloat_warning') else ''})"
            else:
                extra = ""
            print(f"  [{f['zone']:<19}] [{f['tier'].upper():<5}] {f['size_mb']:>7.1f} MB  {f['path']}{extra}")
        return 0

    force_color: bool | None = None
    if getattr(args, "no_color", False):
        force_color = False
    elif getattr(args, "color", False):
        force_color = True
    use_color = should_use_color(sys.stdout, force=force_color)
    card = render_health_card(
        res,
        ai_bloat,
        volumes=volumes,
        cwd=cwd_path,
        color=use_color,
        redact=bool(getattr(args, "redact", False)),
    )
    print(card)
    return 0


def _cmd_policy(args: argparse.Namespace) -> int:
    act = args.policy_action
    policy_path = getattr(args, "policy", None)
    data_dir = getattr(args, "data_dir", None)

    if act == "init":
        target_p = Path(policy_path).expanduser() if policy_path else default_policy_path(data_dir)
        if target_p.exists() and not args.force:
            cfg = load_policy(policy_path=target_p)
            out = {"ok": True, "created": False, "path": os.fspath(target_p), "policy": cfg}
        else:
            cfg = build_default_policy()
            if args.language:
                cfg["profile"]["language"] = args.language
            saved = save_policy(cfg, policy_path=target_p)
            out = {"ok": True, "created": True, "path": os.fspath(saved), "policy": cfg}
        if args.json:
            _print_json(out)
            return 0
        print(f"DingSlim policy {'initialized' if out['created'] else 'already exists'}: {out['path']}")
        return 0

    cfg = load_policy(policy_path=policy_path, data_dir=data_dir)

    if act == "show":
        compiled = compile_policy_markdown(cfg, language=args.language)
        if args.json:
            _print_json({"policy": cfg, "compiled": compiled})
            return 0
        print(
            f"DingSlim Policy ({cfg['profile']['name']}, lang={compiled['language']}, "
            f"{compiled['lines']} lines, {compiled['chars']} chars, ~{compiled['est_tokens']} tokens, sha={compiled['sha8']})\n"
        )
        print(compiled["block"])
        return 0

    if act in ("status", "diff"):
        res = inspect_sync_status(cfg, language=args.language, include_diff=(act == "diff"))
        if args.json:
            _print_json(res)
            return 0
        c = res["compiled"]
        print(f"DingSlim Policy Sync Status (lang={c['language']}, sha={c['sha8']}, {c['chars']} chars / ~{c['est_tokens']} tokens)")
        for t in res["targets"]:
            print(f"  [{t['status']:<16}] {t['client']:<12} ({t['scope']:<6}) {t['resolved_path']} ({t['merged_chars']}/{t['max_chars']} chars)")
            if t["error"]:
                print(f"      ERROR: {t['error']}")
            if act == "diff" and t["diff"]:
                print(t["diff"])
        return 0

    if act == "sync":
        ledger = UndoLedger(args.ledger) if args.ledger else UndoLedger(Path(data_dir) / "ledger.sqlite3" if data_dir else None)
        res = sync_policies(cfg, dry_run=not args.apply, ledger=ledger, language=args.language, note=args.note)
        if args.json:
            _print_json(res)
            return 0
        if res["dry_run"]:
            print(f"DingSlim Policy Sync Dry-Run (pass --apply to write): planned={res['planned_count']}, skipped={res['skipped_count']}, blocked={res['blocked_count']}")
            for w in res["planned"]:
                print(f"  [PLAN   ] {w['client']:<12} {w['target_path']} ({w['status_before']})")
        else:
            print(f"DingSlim Policy Sync Applied (batch_id={res['batch_id']}): written={res['written_count']}, skipped={res['skipped_count']}, blocked={res['blocked_count']}")
            for w in res["written"]:
                print(f"  [WRITTEN] {w['client']:<12} {w['target_path']}")
            if res["batch_id"]:
                print(f"  Rollback: dingslim policy rollback {res['batch_id']}")
        for b in res["blocked"]:
            print(f"  [BLOCKED] {b['client']:<12} {b['path']} — {b['error']}")
        return 0

    if act == "rollback":
        ledger = UndoLedger(args.ledger) if args.ledger else UndoLedger(Path(data_dir) / "ledger.sqlite3" if data_dir else None)
        res = rollback_policy_sync(args.batch_id, ledger=ledger)
        if args.json:
            _print_json(res)
            return 0
        print(f"Policy Sync Rolled Back (batch_id={res['batch_id']}, restored={res['restored_count']})")
        for r in res["restored"]:
            print(f"  [{r['action']}] {r['path']}")
        return 0

    if act == "budget":
        res = evaluate_disk_budget(args.path, args.mb, policy=cfg)
        if args.json:
            _print_json(res)
            return 0 if res["verdict"] != "deny" else 2
        print(f"[{res['status']}] {res['verdict'].upper()} — {res['recommendation']}")
        return 0 if res["verdict"] != "deny" else 2

    if act == "check":
        res = evaluate_path_action(args.path, args.action, policy=cfg)
        if args.json:
            _print_json(res)
            return 0 if res["allowed"] else 2
        print(f"[{res['decision'].upper()}] class={res['classification']} tier={res['storage_tier']} placeholder={res['is_cloud_placeholder']}")
        for r in res["reasons"]:
            print(f"  - {r}")
        if res["safe_alternative"]:
            print(f"  Safe alternative: {res['safe_alternative']}")
        return 0 if res["allowed"] else 2

    if act == "advice":
        res = advise_storage_tier(args.category, args.mb, policy=cfg)
        if args.json:
            _print_json(res)
            return 0
        print(f"Recommended Tier: {res['recommended_tier']} | Roots: {', '.join(res['recommended_roots'])}")
        print(f"  Rationale: {res['rationale']}")
        if res["migration_hint"]:
            print(f"  Hint: {res['migration_hint']}")
        return 0

    raise ValueError(f"Unknown policy action: {act}")


def _cmd_delta(args: argparse.Namespace) -> int:
    ledger = UndoLedger(args.ledger) if args.ledger else UndoLedger(Path(args.data_dir) / "ledger.sqlite3" if args.data_dir else None)
    res = compute_disk_delta(
        args.path,
        ledger=ledger,
        record_current=not args.no_record,
        max_depth=args.max_depth,
        limit=args.top,
    )
    if args.json:
        _print_json(res)
        return 0
    print(f"DingSlim Disk Delta: {res['root']} ({res['elapsed_ms']} ms)")
    print(f"  {res['message']}")
    if res["grown"]:
        print("\nTop Grown Folders:")
        for g in res["grown"][:15]:
            print(f"  +{g['delta_mb']:>8.2f} MB  (now {g['current_mb']:>8.2f} MB)  [{g['status']}] {g['rel_path']}")
    if res["shrunk"]:
        print("\nTop Shrunk Folders:")
        for s in res["shrunk"][:10]:
            print(f"  {s['delta_mb']:>9.2f} MB  (now {s['current_mb']:>8.2f} MB)  {s['rel_path']}")
    return 0


def _cmd_audit_links(args: argparse.Namespace) -> int:
    ledger = UndoLedger(args.ledger) if args.ledger else UndoLedger(Path(args.data_dir) / "ledger.sqlite3" if args.data_dir else None)
    res = audit_migration_links(ledger=ledger, extra_paths=args.path or None)
    if args.json:
        _print_json(res)
        return 0
    s = res["summary"]
    print(f"DingSlim External Link Doctor (Dry-Run, {res['elapsed_ms']} ms)")
    print(f"  Total links: {s['total_links']} | Healthy: {s['healthy_count']} | Broken: {s['broken_count']}")
    for lnk in res["links"]:
        print(f"  [{lnk['status'].upper():<12}] {lnk['path']} -> {lnk['target']}")
        if lnk["status"] != "healthy":
            print(f"                 Hint: {lnk['hint']}")
    return 0 if s["broken_count"] == 0 else 2


def _cmd_audit_purgeable(args: argparse.Namespace) -> int:
    res = audit_purgeable_space()
    if args.json:
        _print_json(res)
        return 0
    s = res["summary"]
    print(f"DingSlim Purgeable / Ghost Space Audit ({res['platform']}, {res['elapsed_ms']} ms)")
    print(f"  Items: {s['item_count']} | Visible footprint: {s['total_mb']} MB")
    for it in res["items"]:
        print(f"  [{it['tier'].upper():<5}] {it['size_mb']:>8.1f} MB  {it['id']}  ({it['path']})")
        print(f"         Reason: {it['reason']}")
        print(f"         Safe Cmd: {it['safe_command']}")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.print_schedule:
        sched = render_schedule_config(interval_hours=args.interval_hours)
        if args.json:
            _print_json(sched)
            return 0
        print(f"DingSlim Watch Schedule Templates (every {sched['interval_hours']}h):")
        print(f"\n# macOS launchd ({sched['macos_launchd_path']}):\n{sched['macos_launchd_plist']}")
        print(f"\n# Windows Task Scheduler:\n{sched['windows_schtasks_cmd']}")
        print(f"\n# Linux cron:\n{sched['linux_cron_line']}")
        return 0

    ledger = UndoLedger(args.ledger) if args.ledger else UndoLedger(Path(args.data_dir) / "ledger.sqlite3" if args.data_dir else None)
    cfg = load_policy(policy_path=args.policy, data_dir=args.data_dir)
    res = run_watch_check(policy=cfg, data_dir=args.data_dir, ledger=ledger, notify=args.notify)
    if args.json:
        _print_json(res)
        return 0 if res["overall_status"] == "OK" and res["broken_links_count"] == 0 else 2
    print(
        f"DingSlim Watch [{res['overall_status']}] @ {res['checked_at']} | "
        f"Alerts: {res['alert_count']} | Broken links: {res['broken_links_count']}"
    )
    for v in res["volumes"]:
        print(f"  [{v['status']:<5}] {v['mount']:<20} {v['used_pct']:>5.1f}% used ({v['free_mb']:.1f} MiB free)")
    return 0 if res["overall_status"] == "OK" and res["broken_links_count"] == 0 else 2


def _cmd_offload_env(args: argparse.Namespace) -> int:
    res = generate_offload_env_hints(args.dest_root)
    if args.json:
        _print_json(res)
        return 0
    print(res["posix_shell"])
    print()
    print(res["powershell"])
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

    # v2: Read-only stdio MCP server
    p_mcp = sub.add_parser("mcp", help="Start the zero-dependency read-only stdio MCP guardrail server")
    p_mcp.add_argument("--policy", default=None, help="Optional custom policy.json path")
    p_mcp.add_argument("--data-dir", default=None, help="Optional custom DingSlim data directory")
    p_mcp.set_defaults(func=_cmd_mcp)

    # v2: Cloud misplacement & AI bloat Dry-Run audits
    p_acloud = sub.add_parser("audit-cloud", help="Dry-Run audit for .git/SQLite/node_modules inside cloud-synced folders")
    p_acloud.add_argument("--root", action="append", default=[], help="Explicit cloud root(s) to audit (defaults to auto-detect)")
    p_acloud.add_argument("--max-depth", type=int, default=5)
    p_acloud.add_argument("--max-items", type=int, default=50)
    p_acloud.add_argument("--json", action="store_true")
    p_acloud.set_defaults(func=_cmd_audit_cloud)

    p_aai = sub.add_parser("audit-ai", help="Dry-Run audit for AI bloat (Ollama/HF/LM Studio/Docker/uv/stale venv/.bak)")
    p_aai.add_argument("--workspace", action="append", default=[], help="Workspace root(s) to scan for stale venv/node_modules/.bak")
    p_aai.add_argument("--stale-days", type=int, default=60)
    p_aai.add_argument("--max-items", type=int, default=50)
    p_aai.add_argument("--policy", default=None)
    p_aai.add_argument("--data-dir", default=None)
    p_aai.add_argument("--json", action="store_true")
    p_aai.set_defaults(func=_cmd_audit_ai)

    p_aag = sub.add_parser("audit-agents", help="Shareable terminal Health Card: CLAUDE.md/AGENTS.md bloat + hidden AI disk footprint")
    p_aag.add_argument("--stale-session-days", type=int, default=60)
    p_aag.add_argument("--stale-scratch-days", type=int, default=14)
    p_aag.add_argument("--no-bloat", action="store_true", help="Skip AI model/cache disk bloat scan")
    p_aag.add_argument("--no-cwd", action="store_true", help="Skip current-directory CLAUDE.md/AGENTS.md scan")
    p_aag.add_argument("--redact", action="store_true", help="Redact personal Desktop/session folder names for public screenshots")
    p_aag.add_argument("--color", action="store_true", help="Force ANSI traffic-light colors even when piped")
    p_aag.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_aag.add_argument("--plain", action="store_true", help="Print legacy line-by-line audit output")
    p_aag.add_argument("--json", action="store_true")
    p_aag.set_defaults(func=_cmd_audit_agents)

    # v2: Unified 4-in-1 policy compiler, multi-client sync & guardrails
    p_pol = sub.add_parser("policy", help="Manage ~/.dingslim/policy.json, multi-AI rule sync, and runtime guardrails")
    pol_sub = p_pol.add_subparsers(dest="policy_action", required=True)

    p_pinit = pol_sub.add_parser("init", help="Create default ~/.dingslim/policy.json")
    p_pinit.add_argument("--policy", default=None)
    p_pinit.add_argument("--data-dir", default=None)
    p_pinit.add_argument("--language", choices=("en", "zh", "bilingual"), default=None)
    p_pinit.add_argument("--force", action="store_true", help="Overwrite existing policy.json")
    p_pinit.add_argument("--json", action="store_true")
    p_pinit.set_defaults(func=_cmd_policy)

    p_pshow = pol_sub.add_parser("show", help="Compile and print the compact AI rule block")
    p_pshow.add_argument("--policy", default=None)
    p_pshow.add_argument("--data-dir", default=None)
    p_pshow.add_argument("--language", choices=("en", "zh", "bilingual"), default=None)
    p_pshow.add_argument("--json", action="store_true")
    p_pshow.set_defaults(func=_cmd_policy)

    for sub_name, sub_help in (("status", "Inspect sync drift across enabled AI clients"), ("diff", "Show unified diff for all enabled AI clients")):
        p_ps = pol_sub.add_parser(sub_name, help=sub_help)
        p_ps.add_argument("--policy", default=None)
        p_ps.add_argument("--data-dir", default=None)
        p_ps.add_argument("--language", choices=("en", "zh", "bilingual"), default=None)
        p_ps.add_argument("--json", action="store_true")
        p_ps.set_defaults(func=_cmd_policy)

    p_psync = pol_sub.add_parser("sync", help="Dry-run or apply non-destructive policy sync to AI clients")
    p_psync.add_argument("--policy", default=None)
    p_psync.add_argument("--data-dir", default=None)
    p_psync.add_argument("--ledger", default=None)
    p_psync.add_argument("--language", choices=("en", "zh", "bilingual"), default=None)
    p_psync.add_argument("--note", default="")
    p_psync.add_argument("--apply", action="store_true", help="Write changes (default is read-only Dry-Run)")
    p_psync.add_argument("--json", action="store_true")
    p_psync.set_defaults(func=_cmd_policy)

    p_proll = pol_sub.add_parser("rollback", help="Roll back a policy sync batch using the SQLite Undo Ledger")
    p_proll.add_argument("batch_id", help="Policy sync batch ID (psync-...)")
    p_proll.add_argument("--data-dir", default=None)
    p_proll.add_argument("--ledger", default=None)
    p_proll.add_argument("--json", action="store_true")
    p_proll.set_defaults(func=_cmd_policy)

    p_pbud = pol_sub.add_parser("budget", help="Check volume 80/90/95% watermarks for a planned write")
    p_pbud.add_argument("path")
    p_pbud.add_argument("--mb", type=float, default=0.0, help="Planned write size in MiB")
    p_pbud.add_argument("--policy", default=None)
    p_pbud.add_argument("--data-dir", default=None)
    p_pbud.add_argument("--json", action="store_true")
    p_pbud.set_defaults(func=_cmd_policy)

    p_pchk = pol_sub.add_parser("check", help="Validate a path and planned action against policy.json")
    p_pchk.add_argument("path")
    p_pchk.add_argument("action", choices=("read", "write", "create_repo", "install_deps", "create_db", "backup_copy", "delete", "move"))
    p_pchk.add_argument("--policy", default=None)
    p_pchk.add_argument("--data-dir", default=None)
    p_pchk.add_argument("--json", action="store_true")
    p_pchk.set_defaults(func=_cmd_policy)

    p_padv = pol_sub.add_parser("advice", help="Get deterministic storage tier advice for a category")
    p_padv.add_argument("category")
    p_padv.add_argument("--mb", type=float, default=0.0)
    p_padv.add_argument("--policy", default=None)
    p_padv.add_argument("--data-dir", default=None)
    p_padv.add_argument("--json", action="store_true")
    p_padv.set_defaults(func=_cmd_policy)

    # v0.3: Disk Delta Snapshots, Broken-Link Doctor, Purgeable Space, Watch & Offload Env
    p_delta = sub.add_parser("delta", help="Compare folder physical usage against previous SQLite snapshot ('who ate my disk?')")
    p_delta.add_argument("path", help="Directory path to track/compare")
    p_delta.add_argument("--max-depth", type=int, default=5)
    p_delta.add_argument("--top", type=int, default=20)
    p_delta.add_argument("--no-record", action="store_true", help="Read-only compare without saving a new baseline snapshot")
    p_delta.add_argument("--data-dir", default=None)
    p_delta.add_argument("--ledger", default=None)
    p_delta.add_argument("--json", action="store_true")
    p_delta.set_defaults(func=_cmd_delta)

    p_alinks = sub.add_parser("audit-links", help="Check migrated symlinks/NTFS junctions and AI offload paths for broken targets")
    p_alinks.add_argument("--path", action="append", default=[], help="Extra link path(s) to check")
    p_alinks.add_argument("--data-dir", default=None)
    p_alinks.add_argument("--ledger", default=None)
    p_alinks.add_argument("--json", action="store_true")
    p_alinks.set_defaults(func=_cmd_audit_links)

    p_apurg = sub.add_parser("audit-purgeable", help="Read-only audit of OS ghost/purgeable space (APFS snapshots, Simulators, WSL2 vhdx)")
    p_apurg.add_argument("--json", action="store_true")
    p_apurg.set_defaults(func=_cmd_audit_purgeable)

    p_watch = sub.add_parser("watch", help="Fast watermark & broken-link check, or print launchd/schtasks/cron schedule templates")
    p_watch.add_argument("--notify", action="store_true", help="Send native OS notification if any watermark or link alert triggers")
    p_watch.add_argument("--print-schedule", action="store_true", help="Print read-only launchd / schtasks / cron schedule templates")
    p_watch.add_argument("--interval-hours", type=int, default=6)
    p_watch.add_argument("--policy", default=None)
    p_watch.add_argument("--data-dir", default=None)
    p_watch.add_argument("--ledger", default=None)
    p_watch.add_argument("--json", action="store_true")
    p_watch.set_defaults(func=_cmd_watch)

    p_off = sub.add_parser("offload-env", help="Generate POSIX & PowerShell env vars to route Ollama/HF/uv/pip/pnpm/Playwright off boot SSD")
    p_off.add_argument("dest_root", help="External drive base path (e.g. /Volumes/FastSSD/AI or D:\\AI)")
    p_off.add_argument("--json", action="store_true")
    p_off.set_defaults(func=_cmd_offload_env)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (SafetyError, MigrationError, RuleSyncError, FileNotFoundError, NotADirectoryError, ValueError) as exc:
        if getattr(args, "json", False):
            _print_json({"ok": False, "error": str(exc)})
        else:
            print(f"[DingSlim Error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
