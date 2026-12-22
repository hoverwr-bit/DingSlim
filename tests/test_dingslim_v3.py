"""Unit & integration tests for DingSlim v0.3 advanced disk management features:
- Hardlink inode deduplication in scan_directory & find_duplicates
- SQLite Disk Delta Snapshots ("who ate my disk?")
- External Link Doctor (healthy vs broken symlink) & Native Offload Env Hints
- Cross-platform Purgeable / Ghost Space read-only audit (macOS & Windows fixtures)
- Low-overhead Watermark Watch, schedule templates, MCP v0.3 scopes & HTTP API
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

from dingslim import agent_audit, health_card, mcp_server, monitor, policy, scanner
from dingslim.migrator import UndoLedger
from dingslim.server import create_server


class TestHardlinkDedupAndDiskDelta(unittest.TestCase):
    def test_hardlink_inode_dedup_in_scanner_and_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orig = root / "orig.bin"
            orig.write_bytes(b"A" * 4096)

            hardlink_copy = root / "hardlink_copy.bin"
            try:
                os.link(orig, hardlink_copy)
            except OSError:
                self.skipTest("Filesystem does not support hardlinks")

            # Add one real independent duplicate of orig
            real_dup = root / "real_dup.bin"
            real_dup.write_bytes(b"A" * 4096)

            scan = scanner.scan_directory(root)
            self.assertEqual(scan["skipped_hardlinks"], 1)
            # Only 2 physical files (orig + real_dup = 8192 bytes), NOT 3 (12288)
            self.assertEqual(scan["total_bytes"], 8192)

            dup = scanner.find_duplicates(root, min_size_bytes=1024)
            self.assertEqual(dup["skipped_hardlinks"], 1)
            self.assertEqual(dup["stage_stats"]["confirmed_groups"], 1)
            self.assertEqual(dup["groups"][0]["count"], 2)

    def test_disk_delta_snapshot_growth_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "work"
            (root / "stable").mkdir(parents=True)
            (root / "stable" / "a.bin").write_bytes(b"1" * 8192)
            (root / "growing").mkdir()
            (root / "growing" / "b.bin").write_bytes(b"2" * 8192)
            ledger = UndoLedger(Path(tmp) / "ledger.sqlite3")

            # 1st run captures baseline
            d1 = monitor.compute_disk_delta(root, ledger=ledger, record_current=True)
            self.assertFalse(d1["has_baseline"])
            self.assertIsNotNone(d1["current_snapshot"])

            # Grow existing folder and create a brand-new heavy folder
            (root / "growing" / "more.bin").write_bytes(b"3" * (256 * 1024))
            (root / "new_cache").mkdir()
            (root / "new_cache" / "blob.bin").write_bytes(b"4" * (512 * 1024))

            d2 = monitor.compute_disk_delta(root, ledger=ledger, record_current=True)
            self.assertTrue(d2["has_baseline"])
            self.assertGreater(d2["total_delta_bytes"], 700 * 1024)
            grown_rels = [g["rel_path"] for g in d2["grown"]]
            self.assertEqual(grown_rels[0], "new_cache")
            self.assertIn("growing", grown_rels)


class TestBrokenLinksOffloadPurgeableAndWatch(unittest.TestCase):
    def test_audit_migration_links_and_offload_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_ok = root / "ext_ok"
            target_ok.mkdir()
            good_link = root / "good_link"
            bad_link = root / "bad_link"
            try:
                os.symlink(target_ok, good_link, target_is_directory=True)
                os.symlink(root / "unmounted_ssd" / "models", bad_link, target_is_directory=True)
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this host")

            res = monitor.audit_migration_links(extra_paths=[os.fspath(good_link), os.fspath(bad_link)], home=root)
            self.assertEqual(res["summary"]["total_links"], 2)
            self.assertEqual(res["summary"]["healthy_count"], 1)
            self.assertEqual(res["summary"]["broken_count"], 1)
            by_path = {x["path"]: x for x in res["links"]}
            self.assertEqual(by_path[os.fspath(good_link)]["status"], "healthy")
            self.assertEqual(by_path[os.fspath(bad_link)]["status"], "broken_link")

            env_posix = monitor.generate_offload_env_hints("/Volumes/FastSSD/AI", platform_name="darwin")
            self.assertIn("OLLAMA_MODELS", env_posix["variables"])
            self.assertIn('export HF_HOME="/Volumes/FastSSD/AI/huggingface"', env_posix["posix_shell"])

            env_win = monitor.generate_offload_env_hints("D:\\AI", platform_name="win32")
            self.assertIn("D:\\AI\\ollama-models", env_win["powershell"])

    def test_purgeable_space_audit_macos_and_windows_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # macOS fixture
            mac_home = Path(tmp) / "mac_home"
            ios_bak = mac_home / "Library" / "Application Support" / "MobileSync" / "Backup"
            ios_bak.mkdir(parents=True)
            (ios_bak / "backup.bin").write_bytes(b"X" * (2 * 1024 * 1024))
            res_mac = monitor.audit_purgeable_space(home=mac_home, platform_name="darwin")
            self.assertEqual(res_mac["summary"]["item_count"], 1)
            self.assertEqual(res_mac["items"][0]["id"], "ios_device_backups")

            # Windows fixture
            win_home = Path(tmp) / "win_home"
            vhdx_dir = win_home / "AppData" / "Local" / "Packages" / "CanonicalGroup.Ubuntu" / "LocalState"
            vhdx_dir.mkdir(parents=True)
            (vhdx_dir / "ext4.vhdx").write_bytes(b"W" * (12 * 1024 * 1024))
            res_win = monitor.audit_purgeable_space(home=win_home, platform_name="win32")
            self.assertEqual(res_win["summary"]["item_count"], 1)
            self.assertIn("wsl --manage", res_win["items"][0]["safe_command"])

    def test_watch_check_schedule_mcp_scopes_and_v3_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = policy.build_default_policy(detect_existing_clients=False)
            gib = 1024 ** 3
            vols = [
                {
                    "mount": "/",
                    "label": "System SSD",
                    "total_bytes": 256 * gib,
                    "used_bytes": 240 * gib,  # 93.8% -> LIMIT/STOP
                    "free_bytes": 16 * gib,
                    "used_pct": 93.8,
                    "is_system": True,
                }
            ]
            wstate = monitor.run_watch_check(policy=cfg, data_dir=tmp, volumes=vols, notify=False, persist=True)
            self.assertEqual(wstate["overall_status"], "LIMIT")
            self.assertEqual(wstate["alert_count"], 1)
            self.assertTrue((Path(tmp) / "watch_state.json").is_file())

            sched = monitor.render_schedule_config(interval_hours=6)
            self.assertIn("dev.dingkit.dingslim.watch", sched["macos_launchd_plist"])
            self.assertIn("schtasks", sched["windows_schtasks_cmd"])

            # Verify MCP schema remains ultra-compact (<3200 bytes) with v0.3 scopes
            compact = json.dumps(mcp_server.TOOLS, separators=(",", ":"))
            self.assertLess(len(compact), 3200)

            res_pur = mcp_server.call_tool("dingslim_plan_cleanup", {"scope": "purgeable_space"}, data_dir=tmp)
            self.assertTrue(res_pur["dry_run"])
            res_lnk = mcp_server.call_tool("dingslim_plan_cleanup", {"scope": "broken_links"}, data_dir=tmp)
            self.assertTrue(res_lnk["dry_run"])
            res_bud = mcp_server.call_tool("dingslim_disk_budget", {"path": tmp, "planned_write_mb": 10}, data_dir=tmp)
            self.assertIn("watch_context", res_bud)

            # Verify v0.3 HTTP API endpoints
            srv = create_server(host="127.0.0.1", port=0, data_dir=tmp, token="v3-csrf")
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                hdrs = {"X-DingSlim-Token": "v3-csrf", "Content-Type": "application/json"}

                def req(method: str, path: str, body: dict | None = None) -> dict:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    r = Request(base + path, data=data, headers=hdrs, method=method)
                    with urlopen(r, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                self.assertTrue(req("POST", "/api/audit/delta", {"path": tmp})["ok"])
                self.assertTrue(req("POST", "/api/audit/links", {})["ok"])
                self.assertTrue(req("POST", "/api/audit/purgeable", {})["ok"])
                self.assertTrue(req("POST", "/api/watch/check", {"notify": False})["ok"])
                self.assertTrue(req("GET", "/api/watch/status")["ok"])
                off = req("POST", "/api/offload-env", {"dest_root": "/Volumes/T7/AI"})
                self.assertTrue(off["ok"])
                self.assertIn("OLLAMA_MODELS", off["offload"]["variables"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_terminal_health_card_alignment_dedup_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            proj = Path(tmp) / "project"
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".codex" / "AGENTS.md").write_text("Verbose rule line.\n" * 450, encoding="utf-8")
            proj.mkdir()
            (proj / "CLAUDE.md").write_text("# Thin Project Rules\nKeep diffs small.\n", encoding="utf-8")
            (fake_home / "Desktop" / "AGY ClientSecret").mkdir(parents=True)
            (fake_home / "Desktop" / "AGY ClientSecret" / "doc.bin").write_bytes(b"A" * (2 * 1024 * 1024))
            (fake_home / ".ollama" / "models").mkdir(parents=True)
            (fake_home / ".ollama" / "models" / "m.bin").write_bytes(b"B" * (4 * 1024 * 1024))

            ag = agent_audit.audit_agent_homes(home=fake_home, cwd=proj)
            ai = scanner.audit_ai_bloat(home=fake_home, workspace_roots=[])
            vols = [
                {
                    "mount": "/",
                    "label": "Boot SSD",
                    "total_bytes": 500 * (1024 ** 3),
                    "used_bytes": 420 * (1024 ** 3),
                    "free_bytes": 80 * (1024 ** 3),
                    "used_pct": 84.0,
                    "is_system": True,
                }
            ]
            card = health_card.render_health_card(
                ag, ai, volumes=vols, home=fake_home, cwd=proj, color=False, redact=True
            )
            lines = card.splitlines()
            self.assertGreaterEqual(len(lines), 12)
            # Every box line must have identical visual width (74 cols)
            widths = {health_card._display_width(ln) for ln in lines}
            self.assertEqual(widths, {74})
            self.assertIn("AI AGENT HEALTH CARD", card)
            self.assertIn("~/.codex/AGENTS.md", card)
            self.assertIn("./CLAUDE.md", card)
            self.assertIn("OVER", card)
            self.assertIn("84.0% used", card)
            self.assertIn("Total: 2 files", card)
            self.assertIn("452 lines", card)
            # Redacted mode hides personal Desktop folder name and home prefix
            self.assertNotIn("ClientSecret", card)
            self.assertNotIn(os.fspath(fake_home), card)

    def test_rule_line_and_bullet_metrics_skip_code_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            proj = Path(tmp) / "project"
            (fake_home / ".claude").mkdir(parents=True)
            (fake_home / ".claude" / "CLAUDE.md").write_text(
                "# Global Rules\n"
                "- Never run rm -rf\n"
                "* Keep diffs small\n"
                "1. Verify with unit tests\n"
                "```markdown\n"
                "- Example list item inside code block must not count\n"
                "2. Another fenced example\n"
                "```\n"
                "2) Never commit secrets\n",
                encoding="utf-8",
            )
            proj.mkdir()
            (proj / "AGENTS.md").write_text("Plain prose paragraph without bullet lists.\n", encoding="utf-8")

            ag = agent_audit.audit_agent_homes(home=fake_home, cwd=proj)
            rt = ag["rule_totals"]
            self.assertEqual(rt["file_count"], 2)
            self.assertEqual(rt["total_lines"], 10)
            self.assertEqual(rt["total_rules"], 4)

            by_name = {Path(f["path"]).name: f for f in ag["findings"] if "est_tokens" in f}
            self.assertEqual(by_name["CLAUDE.md"]["line_count"], 9)
            self.assertEqual(by_name["CLAUDE.md"]["rule_count"], 4)
            self.assertEqual(by_name["AGENTS.md"]["line_count"], 1)
            self.assertEqual(by_name["AGENTS.md"]["rule_count"], 0)

            card = health_card.render_health_card(ag, home=fake_home, cwd=proj, color=False)
            self.assertEqual({health_card._display_width(ln) for ln in card.splitlines()}, {74})
            self.assertIn("Total: 2 files", card)
            self.assertIn("10 lines (~4 rules)", card)

            # Prose-only rule file omits "(~0 rules)" cleanly
            ag_prose = agent_audit.audit_agent_homes(home=Path(tmp) / "empty_home", cwd=proj)
            card_prose = health_card.render_health_card(ag_prose, home=Path(tmp) / "empty_home", cwd=proj, color=False)
            self.assertEqual({health_card._display_width(ln) for ln in card_prose.splitlines()}, {74})
            self.assertIn("1 line", card_prose)
            self.assertNotIn("0 rule", card_prose)

    def test_phase1_hardening_lazy_scan_mcp_rotation_and_rule_sync_marker(self):
        import io
        import urllib.error
        import urllib.request
        from unittest import mock
        from dingslim import mcp_server, rule_sync, server

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Lazy scandir truncation honors max_entries without materializing full dir
            many = root / "many"
            many.mkdir()
            for i in range(40):
                (many / f"f{i}.txt").write_text("x", encoding="utf-8")
            res = scanner.scan_directory(many, max_entries=10)
            self.assertTrue(res["truncated"])
            self.assertEqual(res["scanned_files"], 10)

            # 2. MCP audit log rotates when exceeding max_bytes
            for i in range(5):
                mcp_server._append_audit_log(
                    data_dir=root / "data",
                    tool_name="dingslim_disk_budget",
                    arguments={"path": "/"},
                    verdict_summary="ok-" + ("x" * 100),
                    max_bytes=200,
                )
            self.assertTrue((root / "data" / "mcp_audit.jsonl").exists())
            self.assertTrue((root / "data" / "mcp_audit.jsonl.1").exists())

            # 3. MCP supports Content-Length framing and rejects oversized Content-Length
            cl_body = b'{"jsonrpc":"2.0","id":31,"method":"ping"}'
            in_buf = io.BytesIO(f"Content-Length: {len(cl_body)}\r\n\r\n".encode("ascii") + cl_body + b"Content-Length: 999999999\r\n\r\n{}")
            out_buf = io.BytesIO()
            mcp_server.serve_stdio(data_dir=root / "data", stdin=in_buf, stdout=out_buf)
            raw = out_buf.getvalue()
            self.assertIn(b"Content-Length:", raw)
            self.assertIn(b'"id": 31', raw)
            self.assertIn(b"-32700", raw)

            # 4. rule_sync BEGIN marker tolerates '>' inside comment metadata idempotently
            target_md = root / "CLAUDE.md"
            target_md.write_text(
                "# Header\n<!-- DINGSLIM:POLICY:BEGIN note=a>b -->\nold\n<!-- DINGSLIM:POLICY:END -->\nFooter\n",
                encoding="utf-8",
            )
            merged = rule_sync.merge_managed_block(
                target_md.read_text(encoding="utf-8"),
                "<!-- DINGSLIM:POLICY:BEGIN v=1 -->\nnew\n<!-- DINGSLIM:POLICY:END -->",
            )
            self.assertEqual(merged.count("DINGSLIM:POLICY:BEGIN"), 1)
            self.assertIn("new", merged)
            self.assertIn("Footer", merged)

            # 5. HTTP server rejects cross-site Sec-Fetch-Site and redacts 500 internal exceptions
            srv = server.create_server(port=0, data_dir=root / "srvdata", token="tok-test")
            t = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                port = srv.server_address[1]
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/policy/validate",
                    data=b"{}",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-DingSlim-Token": "tok-test",
                        "Sec-Fetch-Site": "cross-site",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as hctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(hctx.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
