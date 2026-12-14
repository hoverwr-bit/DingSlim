"""Comprehensive v2 unit & integration tests for DingSlim:
- Anti-Hydration cloud placeholder guard (macOS SF_DATALESS & Windows Cloud Files attributes)
- Storage tiering & 80/90/95% + 15 GiB floor watermark evaluator
- 4-in-1 policy.json validation & non-downgrade safety invariants
- AI bloat & cloud-sync misplacement Dry-Run audits
- Multi-client non-destructive marker sync, budget gate, drift detection & SQLite rollback
- Zero-dependency read-only dingslim mcp (in-process + real stdio subprocess)
- v2 HTTP API endpoints with CSRF enforcement
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock
from urllib.request import Request, urlopen

from dingslim import __version__, agent_audit, mcp_server, policy, rule_sync, safety, scanner
from dingslim.migrator import UndoLedger
from dingslim.server import create_server


class TestAntiHydrationAndStorageTiering(unittest.TestCase):
    def test_cloud_placeholder_detection_macos_and_windows(self) -> None:
        # 1. macOS APFS SF_DATALESS flag
        fake_macos_dataless = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=50_000_000,
            st_blocks=0,
            st_flags=safety.SF_DATALESS,
            st_file_attributes=0,
        )
        self.assertTrue(safety.is_cloud_placeholder("/tmp/any.bin", st=fake_macos_dataless))

        # 2. Zero-block regular file inside cloud root (without SF_DATALESS)
        fake_zero_blocks = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=12_000_000,
            st_blocks=0,
            st_flags=0,
            st_file_attributes=0,
        )
        self.assertTrue(
            safety.is_cloud_placeholder("/Users/example/Google Drive/video.mp4", st=fake_zero_blocks)
        )
        self.assertFalse(
            safety.is_cloud_placeholder("/Users/example/Projects/sparse.bin", st=fake_zero_blocks, in_cloud_root=False)
        )

        # 3. Windows FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS & OFFLINE
        fake_win_recall = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=8_000_000,
            st_blocks=16,
            st_flags=0,
            st_file_attributes=0x00400000,
        )
        self.assertTrue(safety.is_cloud_placeholder("C:\\Users\\example\\OneDrive\\deck.pptx", st=fake_win_recall))

        # 4. Normal local file is NOT a placeholder
        fake_local = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=4096,
            st_blocks=8,
            st_flags=0,
            st_file_attributes=0,
        )
        self.assertFalse(safety.is_cloud_placeholder("/Users/example/Projects/main.py", st=fake_local))

    def test_duplicate_finder_never_opens_cloud_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cloud_dir = Path(tmp) / "Google Drive"
            cloud_dir.mkdir()
            p1 = cloud_dir / "a.bin"
            p2 = cloud_dir / "b.bin"
            payload = b"X" * 4096
            p1.write_bytes(payload)
            p2.write_bytes(payload)

            # Force is_cloud_placeholder to treat both files as dehydrated cloud placeholders
            with mock.patch.object(scanner, "is_cloud_placeholder", return_value=True):
                with mock.patch("dingslim.safety.partial_hash_file", side_effect=AssertionError("Must not read placeholder")):
                    dup = scanner.find_duplicates(cloud_dir, min_size_bytes=1024)
                    scan = scanner.scan_directory(cloud_dir)

            self.assertEqual(dup["skipped_cloud_placeholders"], 2)
            self.assertEqual(dup["stage_stats"]["total_files_scanned"], 0)
            self.assertEqual(scan["skipped_cloud_placeholders"], 2)
            self.assertEqual(scan["total_bytes"], 0)

    def test_classify_storage_tiers(self) -> None:
        self.assertEqual(safety.classify_storage_tier("/Users/example/Library/CloudStorage/GoogleDrive-a/doc.pdf"), "cloud_sync")
        self.assertEqual(safety.classify_storage_tier("/Users/example/Library/Mobile Documents/com~apple~CloudDocs/a.md"), "cloud_sync")
        self.assertEqual(safety.classify_storage_tier("/Volumes/FastSSD/models"), "external_bulk")
        self.assertEqual(safety.classify_storage_tier("D:\\Models\\llama.gguf"), "external_bulk")
        self.assertEqual(safety.classify_storage_tier("/Volumes/SMB-Share/team"), "remote_compute")
        self.assertEqual(safety.classify_storage_tier("\\\\NAS\\Vault\\backup"), "remote_compute")
        self.assertEqual(safety.classify_storage_tier("/Users/example/Projects/app"), "local_ssd")


class TestPolicyEngineAndGuardrails(unittest.TestCase):
    def test_policy_invariants_cannot_be_downgraded(self) -> None:
        cfg = policy.build_default_policy(detect_existing_clients=False)
        ok, errs = policy.validate_policy(cfg)
        self.assertTrue(ok, errs)

        bad = json.loads(json.dumps(cfg))
        bad["modules"]["mutation_safety"]["forbid_rm_rf"] = False
        bad["mcp"]["read_only_enforced"] = False
        bad["storage_tiers"]["external_bulk"]["require_sha256_verify"] = False
        ok2, errs2 = policy.validate_policy(bad)
        self.assertFalse(ok2)
        self.assertGreaterEqual(len(errs2), 3)

    def test_disk_budget_watermarks_and_fallback(self) -> None:
        cfg = policy.build_default_policy(detect_existing_clients=False)
        gib = 1024 ** 3
        vols = [
            {
                "mount": "/",
                "label": "System SSD",
                "total_bytes": 500 * gib,
                "used_bytes": 410 * gib,  # 82% used, 90 GiB free
                "free_bytes": 90 * gib,
                "used_pct": 82.0,
                "is_system": True,
            },
            {
                "mount": "/Volumes/T7",
                "label": "T7",
                "total_bytes": 2000 * gib,
                "used_bytes": 400 * gib,  # 20% used, 1600 GiB free
                "free_bytes": 1600 * gib,
                "used_pct": 20.0,
                "is_system": False,
            },
        ]

        # 82% + small write -> WARN
        r_warn = policy.evaluate_disk_budget("/Users/example/work/out.bin", 50.0, policy=cfg, volumes=vols)
        self.assertEqual(r_warn["status"], "WARN")
        self.assertEqual(r_warn["recommended_fallback"]["mount"], "/Volumes/T7")

        # 82% + 45 GiB -> 91% -> LIMIT
        r_limit = policy.evaluate_disk_budget("/Users/example/work/model.gguf", 45 * 1024.0, policy=cfg, volumes=vols)
        self.assertEqual(r_limit["status"], "LIMIT")
        self.assertEqual(r_limit["verdict"], "redirect_recommended")

        # 82% + 80 GiB -> 98% (and <15 GiB floor) -> STOP
        r_stop = policy.evaluate_disk_budget("/Users/example/work/huge.tar", 80 * 1024.0, policy=cfg, volumes=vols)
        self.assertEqual(r_stop["status"], "STOP")
        self.assertEqual(r_stop["verdict"], "deny")

    def test_path_action_compliance_and_storage_advice(self) -> None:
        cfg = policy.build_default_policy(detect_existing_clients=False)

        # Credential hard deny
        r_cred = policy.evaluate_path_action("~/.ssh/id_ed25519", "read", policy=cfg)
        self.assertFalse(r_cred["allowed"])
        self.assertEqual(r_cred["decision"], "deny")
        self.assertEqual(r_cred["classification"], "credential")

        # Cloud sync forbids git repo, deps, sqlite DB
        for act in ("create_repo", "install_deps", "create_db"):
            r_cl = policy.evaluate_path_action("/Users/example/Google Drive/app", act, policy=cfg)
            self.assertFalse(r_cl["allowed"])
            self.assertEqual(r_cl["decision"], "deny")
            self.assertIsNotNone(r_cl["safe_alternative"])

        # Delete always requires human approval
        r_del = policy.evaluate_path_action("/tmp/dingslim_test_file.txt", "delete", policy=cfg)
        self.assertFalse(r_del["allowed"])
        self.assertEqual(r_del["decision"], "require_human_approval")

        # Remote NAS write requires human approval
        r_nas = policy.evaluate_path_action("/Volumes/SMB-NAS/share/data.csv", "write", policy=cfg)
        self.assertFalse(r_nas["allowed"])
        self.assertEqual(r_nas["decision"], "require_human_approval")

        # Storage advice deterministic routing
        adv_llm = policy.advise_storage_tier("llm_weights_bulk", 12000.0, policy=cfg)
        self.assertEqual(adv_llm["recommended_tier"], "external_bulk")
        self.assertIn("cloud_sync", adv_llm["forbidden_tiers"])

        adv_pdf = policy.advise_storage_tier("pdf_report", 5.0, policy=cfg)
        self.assertEqual(adv_pdf["recommended_tier"], "cloud_sync")


class TestCloudAndAiBloatAudits(unittest.TestCase):
    def test_cloud_misplacement_and_ai_bloat_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Fake Google Drive with forbidden artifacts
            gdrive = root / "Google Drive"
            (gdrive / "bad-repo" / ".git").mkdir(parents=True)
            (gdrive / "bad-repo" / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (gdrive / "web" / "node_modules").mkdir(parents=True)
            (gdrive / "web" / "node_modules" / "pkg.js").write_bytes(b"a" * 2048)
            (gdrive / "state.sqlite-wal").write_bytes(b"w" * 1024)
            (gdrive / "qwen.gguf").write_bytes(b"m" * 4096)

            cl_audit = scanner.audit_cloud_misplacements([os.fspath(gdrive)])
            self.assertTrue(cl_audit["dry_run"])
            cats = {f["category"] for f in cl_audit["findings"]}
            self.assertIn("cloud_git_repo", cats)
            self.assertIn("cloud_dev_bloat", cats)
            self.assertIn("cloud_active_sqlite", cats)
            self.assertIn("cloud_bulk_binary", cats)

            # Fake home + workspace with AI bloat
            fake_home = root / "home"
            (fake_home / ".ollama" / "models").mkdir(parents=True)
            (fake_home / ".ollama" / "models" / "blob1").write_bytes(b"z" * 8192)
            proj = fake_home / "Projects" / "demo"
            (proj / ".git").mkdir(parents=True)
            (proj / "main.py.bak-old").write_text("backup", encoding="utf-8")
            old_venv = proj / ".venv"
            old_venv.mkdir()
            (old_venv / "pyvenv.cfg").write_text("home=/usr/bin", encoding="utf-8")
            old_ts = time.time() - 120 * 86400
            os.utime(old_venv, (old_ts, old_ts))

            ai_audit = scanner.audit_ai_bloat(
                home=fake_home,
                workspace_roots=[os.fspath(fake_home / "Projects")],
                stale_days=60,
            )
            ai_cats = {f["category"] for f in ai_audit["findings"]}
            self.assertIn("ai_model_weights", ai_cats)
            self.assertIn("stale_python_venv", ai_cats)
            self.assertIn("git_bak_sprawl", ai_cats)
            self.assertIn("apfs_local_snapshots", ai_audit)

    def test_sparse_file_physical_vs_logical_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            vms = fake_home / "Library" / "Containers" / "com.docker.docker" / "Data" / "vms"
            vms.mkdir(parents=True)
            sparse = vms / "Docker.raw"
            # Create a small file with mocked sparse st_size=500MB vs st_blocks=20480 (10MB physical)
            sparse.write_bytes(b"0" * 8192)
            real_lstat = os.lstat

            def _fake_lstat(p, *a, **kw):
                st = real_lstat(p, *a, **kw)
                if os.fspath(p).endswith("Docker.raw"):
                    return types.SimpleNamespace(
                        st_mode=st.st_mode,
                        st_size=500 * 1024 * 1024,
                        st_blocks=20480,  # 10 MiB allocated
                        st_flags=0,
                        st_file_attributes=0,
                        st_ino=st.st_ino,
                        st_dev=st.st_dev,
                        st_nlink=1,
                    )
                return st

            with mock.patch("os.lstat", side_effect=_fake_lstat):
                res = scanner.audit_ai_bloat(home=fake_home)

            vm_items = [f for f in res["findings"] if f["category"] == "vm_disk_image"]
            self.assertEqual(len(vm_items), 1)
            self.assertAlmostEqual(vm_items[0]["size_mb"], 10.0, delta=0.5)
            self.assertAlmostEqual(vm_items[0]["logical_mb"], 500.0, delta=0.5)
            self.assertIn("actual on-disk", vm_items[0]["reason"])


class TestRuleSyncCompilerAndRollback(unittest.TestCase):
    def test_compile_budgets_non_destructive_merge_drift_and_rollback(self) -> None:
        cfg = policy.build_default_policy(detect_existing_clients=False)
        en = rule_sync.compile_policy_markdown(cfg, language="en")
        zh = rule_sync.compile_policy_markdown(cfg, language="zh")
        self.assertLessEqual(en["chars"], 2400)
        self.assertLessEqual(zh["chars"], 1600)
        self.assertLessEqual(en["est_tokens"], 650)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            proj = Path(tmp) / "myproj"
            fake_home.mkdir()
            proj.mkdir()
            ledger = UndoLedger(Path(tmp) / "ledger.sqlite3")

            # Existing CLAUDE.md with user-written text before and after
            claude_md = fake_home / ".claude" / "CLAUDE.md"
            claude_md.parent.mkdir(parents=True)
            original_claude = "# My Custom Rules\nAlways use pytest.\n"
            claude_md.write_text(original_claude, encoding="utf-8")

            # Configure targets: global claude_code + project cursor (.mdc) + windsurf (budget test)
            cfg["sync"]["project_roots"] = [os.fspath(proj)]
            cfg["sync"]["targets"] = [
                {
                    "client": "claude_code",
                    "scope": "global",
                    "enabled": True,
                    "path": "~/.claude/CLAUDE.md",
                    "format": "markdown_block",
                    "max_chars": 8000,
                },
                {
                    "client": "cursor",
                    "scope": "project",
                    "enabled": True,
                    "path": ".cursor/rules/dingslim-guard.mdc",
                    "format": "cursor_mdc",
                    "max_chars": 8000,
                },
                {
                    "client": "windsurf",
                    "scope": "global",
                    "enabled": True,
                    "path": "~/.codeium/windsurf/memories/global_rules.md",
                    "format": "markdown_block",
                    "max_chars": 1000,  # deliberately smaller than compiled block -> OVER_BUDGET
                },
            ]

            # 1. Dry-Run does not write
            dry = rule_sync.sync_policies(cfg, dry_run=True, ledger=ledger, home=fake_home)
            self.assertEqual(dry["planned_count"], 2)
            self.assertEqual(dry["blocked_count"], 1)
            self.assertEqual(dry["blocked"][0]["status"], "OVER_BUDGET")
            self.assertFalse((proj / ".cursor" / "rules" / "dingslim-guard.mdc").exists())

            # 2. Apply writes 2 targets, preserves user content, blocks over-budget windsurf
            applied = rule_sync.sync_policies(cfg, dry_run=False, ledger=ledger, home=fake_home)
            self.assertTrue(applied["applied"])
            self.assertEqual(applied["written_count"], 2)
            self.assertEqual(applied["blocked_count"], 1)
            batch_id = applied["batch_id"]
            self.assertIsNotNone(batch_id)

            merged_claude = claude_md.read_text(encoding="utf-8")
            self.assertTrue(merged_claude.startswith(original_claude))
            self.assertIn("<!-- DINGSLIM:POLICY:BEGIN", merged_claude)

            cursor_mdc = proj / ".cursor" / "rules" / "dingslim-guard.mdc"
            self.assertTrue(cursor_mdc.is_file())
            self.assertIn("alwaysApply: true", cursor_mdc.read_text(encoding="utf-8"))

            # 3. Inspect drift -> IN_SYNC
            st = rule_sync.inspect_sync_status(cfg, home=fake_home, include_diff=False)
            by_client = {t["client"]: t["status"] for t in st["targets"]}
            self.assertEqual(by_client["claude_code"], "IN_SYNC")
            self.assertEqual(by_client["cursor"], "IN_SYNC")
            self.assertEqual(by_client["windsurf"], "OVER_BUDGET")

            # 4. Rollback restores CLAUDE.md byte-for-byte and removes newly created .mdc
            rb = rule_sync.rollback_policy_sync(batch_id, ledger=ledger)
            self.assertEqual(rb["restored_count"], 2)
            self.assertEqual(claude_md.read_text(encoding="utf-8"), original_claude)
            self.assertFalse(cursor_mdc.exists())

            # 5. Corrupted marker file refuses overwrite
            claude_md.write_text("<!-- DINGSLIM:POLICY:BEGIN v=2 -->\nno end marker", encoding="utf-8")
            st_bad = rule_sync.inspect_sync_status(cfg, home=fake_home, include_diff=False)
            self.assertEqual(st_bad["targets"][0]["status"], "CORRUPTED_MARKER")

    def test_scope_anti_slop_thin_module_and_rule_bloat_guard(self) -> None:
        cfg = policy.build_default_policy(detect_existing_clients=False)
        base_en = rule_sync.compile_policy_markdown(cfg, language="en")
        self.assertNotIn("PARKING_LOT.md", base_en["body"])

        # Enable 5th thin module + remote compute hosts: must stay ultra-compact
        cfg["modules"]["scope_anti_slop"]["enabled"] = True
        cfg["storage_tiers"]["remote_compute"]["hosts"] = [
            {"name": "spark", "role": "LLM/bulk/vault"},
            {"name": "mini", "role": "prod RO"},
        ]
        ok, errs = policy.validate_policy(cfg)
        self.assertTrue(ok, errs)

        en = rule_sync.compile_policy_markdown(cfg, language="en")
        zh = rule_sync.compile_policy_markdown(cfg, language="zh")
        self.assertIn("Scope & Anti-Slop Guard", en["body"])
        self.assertIn("PARKING_LOT.md", en["body"])
        self.assertIn("<=500L", en["body"])
        self.assertIn("spark(LLM/bulk/vault)", en["body"])
        self.assertLessEqual(en["est_tokens"] - base_en["est_tokens"], 125)
        self.assertIn("never hardcode MD/data", en["body"])
        self.assertIn("防跑偏与反屎山护栏", zh["body"])
        self.assertIn("PARKING_LOT.md", zh["body"])
        self.assertIn("禁把MD/数据写死进HTML", zh["body"])
        self.assertIn("spark(LLM/bulk/vault)", zh["body"])

        # Reject invalid scope_anti_slop settings
        bad = json.loads(json.dumps(cfg))
        bad["modules"]["scope_anti_slop"]["max_file_lines"] = 20
        bad["modules"]["scope_anti_slop"]["parking_lot_file"] = "../escape.md"
        ok_bad, errs_bad = policy.validate_policy(bad)
        self.assertFalse(ok_bad)
        self.assertGreaterEqual(len(errs_bad), 2)

        # Rule bloat guard warns when merged rule file exceeds thin-constitution token threshold
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            claude_md = fake_home / ".claude" / "CLAUDE.md"
            claude_md.parent.mkdir(parents=True)
            # ~1600+ tokens of user prose, still under max_chars=12000
            claude_md.write_text(("Rule line with verbose prose.\n" * 240), encoding="utf-8")
            cfg["sync"]["targets"] = [
                {
                    "client": "claude_code",
                    "scope": "global",
                    "enabled": True,
                    "path": "~/.claude/CLAUDE.md",
                    "format": "markdown_block",
                    "max_chars": 12000,
                }
            ]
            st = rule_sync.inspect_sync_status(cfg, home=fake_home, include_diff=False)
            self.assertEqual(st["bloat_warning_count"], 1)
            self.assertTrue(st["targets"][0]["bloat_warning"])
            self.assertGreater(st["targets"][0]["merged_est_tokens"], rule_sync.RULE_BLOAT_WARN_TOKENS)
            self.assertIn("instruction overload", st["targets"][0]["bloat_message"])

    def test_agent_four_zone_audit_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            # Zone 1: bloated CLAUDE.md (>1500 tok)
            claude_md = fake_home / ".claude" / "CLAUDE.md"
            claude_md.parent.mkdir(parents=True)
            claude_md.write_text("Verbose instruction line for rule bloat check.\n" * 200, encoding="utf-8")
            # Zone 2 + Zone 3: aged Antigravity brain session + scratch
            conv = fake_home / ".gemini" / "antigravity" / "brain" / "conv-old-123"
            scratch = conv / "scratch"
            scratch.mkdir(parents=True)
            sfile = scratch / "temp.bin"
            sfile.write_bytes(b"a" * 8192)
            old_ts = time.time() - 90 * 86400
            os.utime(sfile, (old_ts, old_ts))
            os.utime(scratch, (old_ts, old_ts))
            os.utime(conv, (old_ts, old_ts))
            # Zone 4: Desktop folder named after an agent
            agy_dir = fake_home / "Desktop" / "AGY ERP任务"
            agy_dir.mkdir(parents=True)
            (agy_dir / "note.txt").write_text("hi", encoding="utf-8")

            res = agent_audit.audit_agent_homes(home=fake_home, stale_session_days=60, stale_scratch_days=14)
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["rule_bloat_count"], 1)
            self.assertEqual(res["zones"]["zone1_rules_locked"]["count"], 1)
            self.assertEqual(res["zones"]["zone2_sessions_cold"]["count"], 1)
            self.assertEqual(res["zones"]["zone3_scratch_cache"]["count"], 1)
            self.assertEqual(res["zones"]["zone4_agent_named"]["count"], 1)


class TestReadOnlyMcpAndV2HTTP(unittest.TestCase):
    def test_mcp_tools_schema_budget_and_real_stdio_roundtrip(self) -> None:
        # 1. Verify strictly 4 read-only tools & compact token tax (<900 tokens)
        self.assertEqual(len(mcp_server.TOOLS), 4)
        for tool in mcp_server.TOOLS:
            ann = tool["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
        compact = json.dumps(mcp_server.TOOLS, separators=(",", ":"))
        self.assertLess(len(compact), 3200)

        # 2. Spawn real subprocess `python3 -m dingslim mcp`
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(__file__).resolve().parent.parent
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "dingslim_disk_budget", "arguments": {"path": tmp, "planned_write_mb": 10}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "dingslim_check_path",
                        "arguments": {"path": "/Users/example/Google Drive/repo", "action": "create_repo"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "dingslim_storage_advice", "arguments": {"category": "llm_weights_bulk", "size_mb": 8192}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "dingslim_plan_cleanup", "arguments": {"scope": "path_audit", "root_path": tmp}},
                },
            ]
            stdin_payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            proc = subprocess.run(
                [sys.executable, "-m", "dingslim", "mcp", "--data-dir", tmp],
                input=stdin_payload,
                capture_output=True,
                text=True,
                cwd=os.fspath(repo_root),
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            # 6 requests with ids (notification produces no response)
            self.assertEqual(len(lines), 6, f"Unexpected stdout: {proc.stdout!r}")
            responses = [json.loads(ln) for ln in lines]

            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "dingslim")
            self.assertEqual(responses[0]["result"]["serverInfo"]["version"], __version__)
            self.assertEqual(len(responses[1]["result"]["tools"]), 4)
            self.assertFalse(responses[2]["result"]["isError"])
            self.assertIn(responses[2]["result"]["structuredContent"]["status"], ("OK", "WARN", "LIMIT", "STOP"))
            self.assertFalse(responses[3]["result"]["structuredContent"]["allowed"])
            self.assertEqual(responses[4]["result"]["structuredContent"]["recommended_tier"], "external_bulk")
            self.assertTrue(responses[5]["result"]["structuredContent"]["dry_run"])

            # Verify local audit log was written
            audit_file = Path(tmp) / "mcp_audit.jsonl"
            self.assertTrue(audit_file.is_file())
            self.assertEqual(len(audit_file.read_text(encoding="utf-8").splitlines()), 4)

    def test_v2_http_policy_and_audit_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = create_server(host="127.0.0.1", port=0, data_dir=tmp, token="v2-csrf-tok")
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                headers = {"X-DingSlim-Token": "v2-csrf-tok", "Content-Type": "application/json"}

                def req(method: str, path: str, body: dict | None = None) -> dict:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    r = Request(base + path, data=data, headers=headers, method=method)
                    with urlopen(r, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                p_get = req("GET", "/api/policy")
                self.assertTrue(p_get["ok"])
                self.assertEqual(p_get["policy"]["schema_version"], "2.0.0")
                self.assertIn("mcpServers", p_get["mcp_snippet"])
                self.assertGreaterEqual(len(p_get["all_targets"]), 8)

                snip = req("GET", "/api/mcp/snippet")
                self.assertTrue(snip["ok"])
                self.assertEqual(len(snip["tools"]), 4)

                # Save updated policy (switch language to zh)
                updated = p_get["policy"]
                updated["profile"]["language"] = "zh"
                p_save = req("POST", "/api/policy", {"policy": updated})
                self.assertTrue(p_save["ok"])
                self.assertEqual(p_save["compiled"]["language"], "zh")

                # Dry-run cloud audit on empty isolated temp folder
                ca = req("POST", "/api/audit/cloud", {"cloud_roots": [tmp]})
                self.assertTrue(ca["ok"])
                self.assertTrue(ca["audit"]["dry_run"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
