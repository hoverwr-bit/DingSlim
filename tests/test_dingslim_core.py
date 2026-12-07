"""Comprehensive unit & integration tests for DingSlim core, safety, migrator, CLI, and local HTTP server."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dingslim import __version__, ed25519, edition, license as ds_license
from dingslim.cli import main as cli_main
from dingslim.migrator import (
    MigrationError,
    UndoLedger,
    VerificationError,
    execute_migration,
    plan_migration,
    undo_migration,
)
from dingslim.safety import (
    SafetyError,
    assert_safe_path,
    is_protected_path,
    move_to_trash,
    sha256_file,
)
from dingslim.scanner import advise_volumes, analyze_cleanup, find_duplicates, scan_directory
from dingslim.server import create_server


class TestSafetyAndProtectedPaths(unittest.TestCase):
    def test_protected_system_and_credential_paths(self) -> None:
        must_block = [
            r"C:\Windows\System32",
            r"C:\Program Files\WindowsApps\App",
            r"C:\Program Files (x86)\Legacy",
            "/System/Library/CoreServices",
            "/usr/bin/python3",
            "/Library/LaunchDaemons",
            "/etc/hosts",
            "/tmp/project/.ssh/id_ed25519",
            "/tmp/project/.gnupg/secring.gpg",
            "/tmp/project/.aws/credentials",
            "/tmp/project/.env",
            "/tmp/project/.env.production",
            "/tmp/demo/Library/Keychains/login.keychain-db",
            "/tmp/repo/.git/config",
        ]
        for raw in must_block:
            protected, reason = is_protected_path(raw)
            self.assertTrue(protected, f"Expected protected path to be blocked: {raw}")
            self.assertTrue(bool(reason), f"Expected non-empty reason for: {raw}")

    def test_git_repo_root_and_symlinks_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "active_repo"
            (repo / ".git").mkdir(parents=True)
            (repo / "README.md").write_text("hello", encoding="utf-8")

            protected, reason = is_protected_path(repo, check_git_root=True)
            self.assertTrue(protected)
            self.assertIn(".git", reason)
            with self.assertRaises(SafetyError):
                assert_safe_path(repo)

            # Symlink target rejection
            real_file = base / "normal.txt"
            real_file.write_text("safe data", encoding="utf-8")
            link_file = base / "link_to_normal.txt"
            os.symlink(real_file, link_file)

            with self.assertRaises(SafetyError):
                assert_safe_path(link_file, allow_symlink=False)
            with self.assertRaises(SafetyError):
                move_to_trash(link_file, dry_run=True)
            with self.assertRaises(SafetyError):
                plan_migration(link_file, base / "dest")

    def test_move_to_trash_dry_run_and_isolated_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sample = base / "old_installer.dmg"
            sample.write_bytes(b"installer-bytes-12345")
            trash_dir = base / "_isolated_trash"

            preview = move_to_trash(sample, dry_run=True, trash_dir=trash_dir)
            self.assertEqual(preview["action"], "trash_dry_run")
            self.assertFalse(preview["trashed"])
            self.assertTrue(sample.exists())
            self.assertEqual(preview["sha256"], sha256_file(sample))

            done = move_to_trash(sample, dry_run=False, trash_dir=trash_dir)
            self.assertTrue(done["trashed"])
            self.assertFalse(sample.exists())
            self.assertTrue(Path(done["trash_path"]).exists())


class TestScannerDuplicatesAndTrafficLight(unittest.TestCase):
    def test_two_stage_duplicate_finder_and_traffic_light_advisor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Build >140KB blobs:
            # - dup_a & dup_b: truly identical
            # - same_edge_diff_mid: identical 64KB head + 64KB tail, different middle (passes stage 1, rejected at stage 2)
            # - same_size_diff_head: identical size, different head (rejected at stage 1)
            head = b"H" * 65536
            tail = b"T" * 65536
            mid_1 = b"A" * 16384
            mid_2 = b"B" * 16384

            blob_identical = head + mid_1 + tail
            blob_mid_diff = head + mid_2 + tail
            blob_head_diff = (b"X" * 65536) + mid_1 + tail

            (root / "dup_a.bin").write_bytes(blob_identical)
            (root / "nested").mkdir()
            (root / "nested" / "dup_b.bin").write_bytes(blob_identical)
            (root / "same_edge_diff_mid.bin").write_bytes(blob_mid_diff)
            (root / "same_size_diff_head.bin").write_bytes(blob_head_diff)

            # Traffic-light items:
            # Green: __pycache__, empty_dir, old .dmg installer
            cache_dir = root / "__pycache__"
            cache_dir.mkdir()
            (cache_dir / "mod.pyc").write_bytes(b"0" * 4096)

            empty_dir = root / "empty_folder"
            empty_dir.mkdir()

            downloads = root / "Downloads"
            downloads.mkdir()
            old_dmg = downloads / "AppSetup.dmg"
            old_dmg.write_bytes(b"D" * 8192)
            old_ts = time.time() - 30 * 86400
            os.utime(old_dmg, (old_ts, old_ts))

            # Amber: large stale archive (>10MB & >180 days old)
            stale_zip = root / "archive_old.zip"
            stale_zip.write_bytes(b"Z" * (11 * 1024 * 1024))
            amber_ts = time.time() - 220 * 86400
            os.utime(stale_zip, (amber_ts, amber_ts))

            # Red: active .git repo + .env file
            git_repo = root / "my_repo"
            (git_repo / ".git").mkdir(parents=True)
            (git_repo / "main.py").write_text("print('ok')\n", encoding="utf-8")
            env_file = root / ".env"
            env_file.write_text("DUMMY_KEY=fixture\n", encoding="utf-8")

            scan = scan_directory(root)
            self.assertGreaterEqual(scan["scanned_files"], 7)
            self.assertGreater(scan["total_bytes"], 11 * 1024 * 1024)
            self.assertTrue(len(scan["largest_folders"]) >= 1)
            self.assertTrue(len(scan["largest_files"]) >= 1)

            dups = find_duplicates(root, min_size_bytes=1024)
            st = dups["stage_stats"]
            self.assertEqual(st["size_candidates"], 4)  # all 4 blobs share exact length
            self.assertEqual(st["partial_hash_candidates"], 3)  # dup_a, dup_b, same_edge_diff_mid share 64KB head+tail
            self.assertEqual(st["confirmed_groups"], 1)  # only dup_a & dup_b survive full SHA-256
            self.assertEqual(st["reclaimable_files"], 1)
            self.assertEqual(st["reclaimable_bytes"], len(blob_identical))
            self.assertEqual(Path(dups["groups"][0]["keep_path"]).name, "dup_a.bin")

            cleanup = analyze_cleanup(root, duplicate_result=dups)
            by_name = {Path(i["path"]).name: i for i in cleanup["items"]}

            self.assertEqual(by_name["dup_b.bin"]["tier"], "green")
            self.assertEqual(by_name["__pycache__"]["tier"], "green")
            self.assertEqual(by_name["empty_folder"]["tier"], "green")
            self.assertEqual(by_name["AppSetup.dmg"]["tier"], "green")
            self.assertEqual(by_name["archive_old.zip"]["tier"], "amber")
            self.assertEqual(by_name["my_repo"]["tier"], "red")
            self.assertTrue(by_name["my_repo"]["locked"])
            self.assertFalse(by_name["my_repo"]["auto_selected"])
            self.assertEqual(by_name[".env"]["tier"], "red")
            self.assertTrue(by_name[".env"]["locked"])

    def test_volume_headroom_advisor_c_to_d(self) -> None:
        synthetic_vols = [
            {
                "mount": "C:\\",
                "label": "Drive C:",
                "total_bytes": 500 * 1024**3,
                "used_bytes": 440 * 1024**3,
                "free_bytes": 60 * 1024**3,
                "used_pct": 88.0,
                "is_system": True,
                "is_removable": False,
            },
            {
                "mount": "D:\\",
                "label": "Drive D:",
                "total_bytes": 1000 * 1024**3,
                "used_bytes": 150 * 1024**3,
                "free_bytes": 850 * 1024**3,
                "used_pct": 15.0,
                "is_system": False,
                "is_removable": False,
            },
        ]
        advice = advise_volumes(synthetic_vols)
        self.assertTrue(advice["recommendation"]["needed"])
        self.assertEqual(advice["recommendation"]["source_mount"], "C:\\")
        self.assertEqual(advice["recommendation"]["target_mount"], "D:\\")
        self.assertEqual(advice["volumes"][0]["health"], "warning")
        self.assertEqual(advice["volumes"][1]["health"], "healthy")


class TestSafeMigratorAndUndoLedger(unittest.TestCase):
    def test_fault_injection_corrupt_copy_aborts_and_preserves_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "ProjectsData"
            (src / "sub").mkdir(parents=True)
            f1 = src / "report.bin"
            f2 = src / "sub" / "notes.txt"
            f1.write_bytes(b"important-binary-payload-0123456789" * 100)
            f2.write_text("never lose user data\n", encoding="utf-8")

            orig_h1 = sha256_file(f1)
            orig_h2 = sha256_file(f2)

            dest_root = base / "ExternalD"
            dest_root.mkdir()
            ledger = UndoLedger(base / "ledger.sqlite3")

            def corrupt_staged_file(staging_path: Path, _batch_id: str) -> None:
                victim = staging_path / "report.bin"
                data = bytearray(victim.read_bytes())
                data[10] ^= 0xFF  # flip 1 byte before SHA-256 verification
                victim.write_bytes(bytes(data))

            with self.assertRaises(VerificationError):
                execute_migration(
                    src,
                    dest_root,
                    ledger=ledger,
                    link_mode="symlink",
                    pre_verify_hook=corrupt_staged_file,
                )

            # Source must remain 100% untouched (real directory, identical SHA-256)
            self.assertTrue(src.is_dir())
            self.assertFalse(os.path.islink(src))
            self.assertEqual(sha256_file(f1), orig_h1)
            self.assertEqual(sha256_file(f2), orig_h2)

            # Destination must not exist and staging directory must be completely cleaned up
            self.assertFalse((dest_root / "ProjectsData").exists())
            leftovers = [p.name for p in dest_root.iterdir()]
            self.assertEqual(leftovers, [])

            # Ledger must record the failed attempt
            batches = ledger.list_batches()
            self.assertEqual(len(batches), 1)
            self.assertEqual(batches[0]["status"], "failed")
            self.assertIn("SHA-256 mismatch", batches[0]["error_message"])

    def test_full_directory_migration_symlink_and_1click_undo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "MediaLibrary"
            (src / "2026" / "clips").mkdir(parents=True)
            f1 = src / "index.json"
            f2 = src / "2026" / "clips" / "sample.dat"
            f1.write_text('{"album":"demo"}\n', encoding="utf-8")
            f2.write_bytes(os.urandom(32768))

            orig_h1 = sha256_file(f1)
            orig_h2 = sha256_file(f2)

            dest_root = base / "VolumeD"
            dest_root.mkdir()
            ledger = UndoLedger(base / "ledger.sqlite3")

            # Dry-run plan must be strictly read-only
            plan = plan_migration(src, dest_root, link_mode="symlink")
            self.assertTrue(plan["ready"])
            self.assertEqual(plan["file_count"], 2)
            self.assertFalse((dest_root / "MediaLibrary").exists())

            # Execute verified migration
            res = execute_migration(src, dest_root, ledger=ledger, link_mode="symlink", note="unit test move")
            self.assertEqual(res["status"], "completed")
            self.assertTrue(res["link_created"])
            self.assertEqual(res["verified_files"], 2)

            dest_dir = Path(res["dest_path"])
            self.assertTrue(dest_dir.is_dir())
            self.assertTrue(os.path.islink(src))
            self.assertEqual(sha256_file(dest_dir / "index.json"), orig_h1)
            self.assertEqual(sha256_file(dest_dir / "2026" / "clips" / "sample.dat"), orig_h2)
            # Reading through symlink works transparently
            self.assertEqual(sha256_file(src / "2026" / "clips" / "sample.dat"), orig_h2)

            # 1-Click Undo restores byte-for-byte
            undone = undo_migration(res["batch_id"], ledger=ledger)
            self.assertEqual(undone["status"], "undone")
            self.assertEqual(undone["files_verified"], 2)
            self.assertTrue(src.is_dir())
            self.assertFalse(os.path.islink(src))
            self.assertFalse(dest_dir.exists())
            self.assertEqual(sha256_file(src / "index.json"), orig_h1)
            self.assertEqual(sha256_file(src / "2026" / "clips" / "sample.dat"), orig_h2)

            batch = ledger.get_batch(res["batch_id"])
            assert batch is not None
            self.assertEqual(batch["status"], "undone")

    def test_undo_refuses_to_overwrite_occupied_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "Archive"
            src.mkdir()
            (src / "doc.txt").write_text("original content", encoding="utf-8")

            dest_root = base / "VolumeD"
            dest_root.mkdir()
            ledger = UndoLedger(base / "ledger.sqlite3")

            res = execute_migration(src, dest_root, ledger=ledger, link_mode="none")
            self.assertFalse(src.exists())

            # Someone creates a new file/folder at the original source path
            src.mkdir()
            occupier = src / "new_user_work.txt"
            occupier.write_text("do not overwrite me!", encoding="utf-8")

            with self.assertRaises(MigrationError) as ctx:
                undo_migration(res["batch_id"], ledger=ledger)
            self.assertIn("occupied", str(ctx.exception).lower())
            self.assertEqual(occupier.read_text(encoding="utf-8"), "do not overwrite me!")
            self.assertTrue(Path(res["dest_path"]).exists())


class TestHTTPServerAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.token = "test-csrf-token-fixture-12345"
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            ledger_path=self.base / "server_ledger.sqlite3",
            token=self.token,
            trash_dir=self.base / "server_trash",
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _req(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict | None = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"http://127.0.0.1:{self.port}{path}"
        headers: dict[str, str] = {}
        data: bytes | None = None
        if token is not None:
            headers["X-DingSlim-Token"] = token
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if extra_headers:
            headers.update(extra_headers)
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except HTTPError as err:
            return err.code, dict(err.headers.items()), err.read()

    def test_strict_csp_zero_inline_styles_and_csrf_enforcement(self) -> None:
        # 1. Verify GET / returns strict CSP and zero inline style= attributes
        status, headers, raw_html = self._req("/")
        self.assertEqual(status, 200)
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)

        html = raw_html.decode("utf-8")
        self.assertIn(f'<meta name="dingslim-token" content="{self.token}">', html)
        self.assertIsNone(re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE), "Inline style= found in HTML!")

        # Also check web/app.js has zero inline style= or .style. writes
        status_js, _, raw_js = self._req("/app.js")
        self.assertEqual(status_js, 200)
        js_text = raw_js.decode("utf-8")
        self.assertIsNone(re.search(r"\bstyle\s*=", js_text, flags=re.IGNORECASE), "Inline style= found in app.js!")
        self.assertNotIn(".style.", js_text, "Direct .style.* mutation found in app.js!")

        # 2. Verify CSRF rejection on missing / invalid token & bad Origin
        st_missing, _, _ = self._req("/api/scan", method="POST", body={"path": str(self.base)})
        self.assertEqual(st_missing, 403)

        st_wrong, _, _ = self._req("/api/scan", method="POST", body={"path": str(self.base)}, token="wrong-token")
        self.assertEqual(st_wrong, 403)

        st_bad_origin, _, _ = self._req(
            "/api/volumes",
            method="GET",
            token=self.token,
            extra_headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st_bad_origin, 403)

    def test_full_http_api_round_trip(self) -> None:
        # Prepare workspace fixtures
        work = self.base / "workspace"
        work.mkdir()
        (work / "a.bin").write_bytes(b"Z" * 4096)
        (work / "b.bin").write_bytes(b"Z" * 4096)
        move_src = work / "move_me"
        move_src.mkdir()
        (move_src / "hello.txt").write_text("round trip content", encoding="utf-8")
        move_dest = self.base / "target_drive"
        move_dest.mkdir()

        # Health
        st, _, raw = self._req("/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["version"], __version__)

        # Volumes
        st, _, raw = self._req("/api/volumes", token=self.token)
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["ok"])

        # Scan
        st, _, raw = self._req("/api/scan", method="POST", body={"path": str(work)}, token=self.token)
        self.assertEqual(st, 200)
        scan_payload = json.loads(raw)
        self.assertEqual(scan_payload["duplicates"]["stage_stats"]["confirmed_groups"], 1)

        # Trash dry-run + execute on duplicate b.bin
        st, _, raw = self._req(
            "/api/trash",
            method="POST",
            body={"paths": [str(work / "b.bin")], "dry_run": True},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue((work / "b.bin").exists())

        st, _, raw = self._req(
            "/api/trash",
            method="POST",
            body={"paths": [str(work / "b.bin")], "dry_run": False},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse((work / "b.bin").exists())

        # Migrate plan -> execute -> ledger -> undo
        st, _, raw = self._req(
            "/api/migrate/plan",
            method="POST",
            body={"source": str(move_src), "dest": str(move_dest), "link_mode": "symlink"},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)["plan"]["ready"])

        st, _, raw = self._req(
            "/api/migrate/execute",
            method="POST",
            body={"source": str(move_src), "dest": str(move_dest), "link_mode": "symlink"},
            token=self.token,
        )
        self.assertEqual(st, 200)
        batch_id = json.loads(raw)["migration"]["batch_id"]
        self.assertTrue(os.path.islink(move_src))

        st, _, raw = self._req("/api/ledger", token=self.token)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["batches"][0]["batch_id"], batch_id)

        st, _, raw = self._req(
            "/api/migrate/undo",
            method="POST",
            body={"batch_id": batch_id},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse(os.path.islink(move_src))
        self.assertEqual((move_src / "hello.txt").read_text(encoding="utf-8"), "round trip content")

    def test_cli_scan_move_and_undo(self) -> None:
        cli_src = self.base / "cli_folder"
        cli_src.mkdir()
        (cli_src / "item.txt").write_text("cli payload", encoding="utf-8")
        cli_dst = self.base / "cli_dst"
        cli_dst.mkdir()
        ledger_file = self.base / "cli_ledger.sqlite3"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["plan-move", str(cli_src), str(cli_dst), "--link-mode", "symlink", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["ready"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                ["move", str(cli_src), str(cli_dst), "--link-mode", "symlink", "--ledger", str(ledger_file), "--yes", "--json"]
            )
        self.assertEqual(rc, 0)
        batch_id = json.loads(buf.getvalue())["batch_id"]

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["undo", batch_id, "--ledger", str(ledger_file), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "undone")
        self.assertEqual((cli_src / "item.txt").read_text(encoding="utf-8"), "cli payload")


class TestEditionAndEd25519Licensing(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bytes(range(1, 33))
        self.pub_b64 = base64.b64encode(ed25519.public_key(self.seed)).decode("ascii")
        self.test_keys = {"k1": self.pub_b64}

    def test_builtin_k1_public_key_matches_dingkit_studio(self) -> None:
        self.assertEqual(ds_license.PUBLIC_KEYS.get("k1"), "vqVQ/Uqg6w+0m3Vh34rn3QwR7ZjI2VrmtGJaiY16UEg=")
        raw = base64.b64decode(ds_license.PUBLIC_KEYS["k1"], validate=True)
        self.assertEqual(len(raw), 32)

    def test_ds2_and_dk2_sign_verify_and_tamper_rejection(self) -> None:
        ds2_pro = ds_license.issue(
            self.seed,
            {"ed": "pro", "sub": "pro@example.com", "exp": "20991231", "seats": 1, "id": "lic-pro-1"},
            prefix="DS2",
        )
        self.assertTrue(ds2_pro.startswith("DS2."))
        parsed = ds_license.parse(ds2_pro, keys=self.test_keys)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["ed"], "pro")
        self.assertEqual(parsed["prefix"], "DS2")
        self.assertFalse(parsed["bundle"])

        # DK2 bundle covering dingslim
        dk2_team = ds_license.issue(
            self.seed,
            {
                "ed": "team",
                "sub": "Ops Team",
                "exp": "99991231",
                "seats": 10,
                "products": ["dingcode", "dingwatch", "dingslim"],
            },
            prefix="DK2",
        )
        parsed_dk = ds_license.parse(dk2_team, keys=self.test_keys)
        self.assertIsNotNone(parsed_dk)
        assert parsed_dk is not None
        self.assertEqual(parsed_dk["ed"], "team")
        self.assertTrue(parsed_dk["bundle"])
        self.assertEqual(parsed_dk["seats"], 10)

        # DK2 bundle WITHOUT dingslim must be rejected
        dk2_other = ds_license.issue(
            self.seed,
            {"ed": "pro", "sub": "other@example.com", "exp": "20991231", "products": ["dingwatch"]},
            prefix="DK2",
        )
        self.assertIsNone(ds_license.parse(dk2_other, keys=self.test_keys))

        # DK2 wildcard "*" accepted
        dk2_star = ds_license.issue(
            self.seed,
            {"ed": "pro", "sub": "all@example.com", "exp": "20991231", "products": ["*"]},
            prefix="DK2",
        )
        self.assertIsNotNone(ds_license.parse(dk2_star, keys=self.test_keys))

        # Tampered payload rejected
        parts = ds2_pro.split(".")
        tampered_payload = base64.urlsafe_b64encode(
            json.dumps({"v": 2, "kid": "k1", "ed": "team", "exp": "99991231"}).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        self.assertIsNone(ds_license.parse(f"DS2.{tampered_payload}.{parts[2]}", keys=self.test_keys))

        # Tampered signature rejected
        bad_sig = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        self.assertIsNone(ds_license.parse(f"DS2.{parts[1]}.{bad_sig}", keys=self.test_keys))

        # Wrong prefix rejected
        self.assertIsNone(ds_license.parse(f"DW2.{parts[1]}.{parts[2]}", keys=self.test_keys))

        # Expired key rejected on install and falls back to community on detect
        expired_key = ds_license.issue(
            self.seed,
            {"ed": "pro", "sub": "old@example.com", "exp": "20200101"},
            prefix="DS2",
        )
        parsed_exp = ds_license.parse(expired_key, keys=self.test_keys)
        self.assertIsNotNone(parsed_exp)
        assert parsed_exp is not None
        self.assertTrue(ds_license.expired(parsed_exp))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                ds_license.install(expired_key, data_dir=tmp, keys=self.test_keys)

    def test_three_level_edition_feature_matrix(self) -> None:
        self.assertFalse(edition.ENFORCE_PRO_LICENSE)

        comm = edition.features(edition="community")
        pro = edition.features(edition="pro")
        team = edition.features(edition="team")

        for feat in ("disk_scan", "duplicate_finder", "traffic_light_advice", "migration_plan", "safe_trash_single"):
            self.assertIn(feat, comm)
        for feat in ("safe_mover_execute", "undo_ledger", "batch_dedup_trash", "macos_app", "scheduled_disk_watch"):
            self.assertNotIn(feat, comm)
            self.assertIn(feat, pro)
            self.assertIn(feat, team)
        for feat in ("team_cleanup_policy", "team_audit_report", "multi_host_migration_preset"):
            self.assertNotIn(feat, comm)
            self.assertNotIn(feat, pro)
            self.assertIn(feat, team)

        # Unenforced allows everything; enforced blocks higher-tier features
        self.assertTrue(edition.require("team_audit_report", edition="community", enforce=False))
        with self.assertRaises(edition.EditionError) as ctx_pro:
            edition.require("safe_mover_execute", edition="community", enforce=True)
        self.assertEqual(ctx_pro.exception.minimum, "pro")
        self.assertEqual(ctx_pro.exception.feature, "safe_mover_execute")

        with self.assertRaises(edition.EditionError) as ctx_team:
            edition.require("team_audit_report", edition="pro", enforce=True)
        self.assertEqual(ctx_team.exception.minimum, "team")


class TestLicensingHTTPEnforcement(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.seed = bytes(range(10, 42))
        self.test_keys = {"k1": base64.b64encode(ed25519.public_key(self.seed)).decode("ascii")}
        self.token = "test-license-csrf-token-fixture"
        self.data_dir = self.base / "data"
        self.data_dir.mkdir()

        # Isolate from host env vars and host shared DingKit license file
        self._env_patcher = mock.patch.dict(os.environ, {}, clear=False)
        self._env_patcher.start()
        os.environ.pop("DINGSLIM_LICENSE", None)
        os.environ.pop("DINGKIT_LICENSE", None)
        self._shared_patcher = mock.patch.object(
            ds_license,
            "shared_dingkit_license_path",
            return_value=str(self.base / "nonexistent_shared" / "license.json"),
        )
        self._shared_patcher.start()

        self.server = create_server(
            host="127.0.0.1",
            port=0,
            data_dir=self.data_dir,
            token=self.token,
            trash_dir=self.base / "trash",
            license_keys=self.test_keys,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._shared_patcher.stop()
        self._env_patcher.stop()
        self._tmp.cleanup()

    def _req(self, path: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        headers = {"X-DingSlim-Token": self.token}
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_capabilities_license_install_and_http_402_gating(self) -> None:
        # Prepare workspace fixtures
        work = self.base / "work"
        work.mkdir()
        f1 = work / "one.txt"
        f2 = work / "two.txt"
        f1.write_text("one", encoding="utf-8")
        f2.write_text("two", encoding="utf-8")
        src = work / "folder_a"
        src.mkdir()
        (src / "payload.txt").write_text("move payload", encoding="utf-8")
        dst = self.base / "dest_vol"
        dst.mkdir()

        # Default capabilities & license (community)
        st, cap = self._req("/api/capabilities")
        self.assertEqual(st, 200)
        self.assertEqual(cap["edition"], "community")
        self.assertFalse(cap["enforced"])
        self.assertIn("disk_scan", cap["features"])

        st, lic = self._req("/api/license")
        self.assertEqual(st, 200)
        self.assertEqual(lic["edition"], "community")

        # Invalid license rejected with 400
        st_bad, bad_res = self._req("/api/license", method="POST", body={"license": "DS2.bad.sig"})
        self.assertEqual(st_bad, 400)
        self.assertFalse(bad_res["ok"])

        # Enforce Pro/Team gating -> HTTP 402 on Pro & Team endpoints under community
        with mock.patch.object(edition, "ENFORCE_PRO_LICENSE", True):
            # Community endpoints remain 200
            st_plan, _ = self._req(
                "/api/migrate/plan",
                method="POST",
                body={"source": str(src), "dest": str(dst), "link_mode": "symlink"},
            )
            self.assertEqual(st_plan, 200)

            st_single_trash, _ = self._req(
                "/api/trash",
                method="POST",
                body={"paths": [str(f1)], "dry_run": True},
            )
            self.assertEqual(st_single_trash, 200)

            # Batch trash (2+ items) -> 402 (pro)
            st_batch, batch_res = self._req(
                "/api/trash",
                method="POST",
                body={"paths": [str(f1), str(f2)], "dry_run": True},
            )
            self.assertEqual(st_batch, 402)
            self.assertEqual(batch_res["code"], "edition_required")
            self.assertEqual(batch_res["minimum"], "pro")

            # Safe Mover execute -> 402 (pro)
            st_exec, exec_res = self._req(
                "/api/migrate/execute",
                method="POST",
                body={"source": str(src), "dest": str(dst), "link_mode": "symlink"},
            )
            self.assertEqual(st_exec, 402)
            self.assertEqual(exec_res["feature"], "safe_mover_execute")

            # Team audit report -> 402 (team)
            st_team, team_res = self._req("/api/team/audit-report")
            self.assertEqual(st_team, 402)
            self.assertEqual(team_res["minimum"], "team")

            # Install valid DS2 Pro key -> Pro endpoints become 200, Team stays 402
            pro_key = ds_license.issue(
                self.seed,
                {"ed": "pro", "sub": "dev@example.com", "exp": "20991231", "seats": 1},
                prefix="DS2",
            )
            st_inst, inst_res = self._req("/api/license", method="POST", body={"license": pro_key})
            self.assertEqual(st_inst, 200)
            self.assertEqual(inst_res["edition"], "pro")

            st_exec2, exec2_res = self._req(
                "/api/migrate/execute",
                method="POST",
                body={"source": str(src), "dest": str(dst), "link_mode": "symlink"},
            )
            self.assertEqual(st_exec2, 200)
            batch_id = exec2_res["migration"]["batch_id"]

            st_undo, _ = self._req("/api/migrate/undo", method="POST", body={"batch_id": batch_id})
            self.assertEqual(st_undo, 200)

            st_batch2, _ = self._req(
                "/api/trash",
                method="POST",
                body={"paths": [str(f1), str(f2)], "dry_run": True},
            )
            self.assertEqual(st_batch2, 200)

            st_team2, _ = self._req("/api/team/audit-report")
            self.assertEqual(st_team2, 402)

            # Install valid DK2 Team Bundle key -> Team audit report becomes 200
            team_key = ds_license.issue(
                self.seed,
                {
                    "ed": "team",
                    "sub": "Example Corp",
                    "exp": "99991231",
                    "seats": 25,
                    "products": ["dingcode", "dingwatch", "dingslim"],
                },
                prefix="DK2",
            )
            st_inst_t, inst_t_res = self._req("/api/license", method="POST", body={"license": team_key})
            self.assertEqual(st_inst_t, 200)
            self.assertEqual(inst_t_res["edition"], "team")
            self.assertTrue(inst_t_res["license"]["bundle"])

            st_team3, team3_res = self._req("/api/team/audit-report")
            self.assertEqual(st_team3, 200)
            self.assertTrue(team3_res["ok"])
            self.assertEqual(team3_res["edition"], "team")
            self.assertEqual(team3_res["ledger_summary"]["total_batches"], 1)


if __name__ == "__main__":
    unittest.main()
