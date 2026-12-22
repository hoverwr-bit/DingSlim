"""Unit & HTTP integration tests for manual opt-in DingSlim update checks."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from dingslim.migrator import UndoLedger
from dingslim.server import DingSlimHTTPServer, DingSlimRequestHandler
from dingslim.updater import check_for_updates, is_newer_version, safe_release_url, sanitize_notes


class DingSlimUpdaterTests(unittest.TestCase):
    def test_semver_comparison(self) -> None:
        self.assertTrue(is_newer_version("0.4.0", "0.3.2"))
        self.assertTrue(is_newer_version("v0.3.10", "0.3.2"))
        self.assertFalse(is_newer_version("0.3.2", "0.3.2"))
        self.assertFalse(is_newer_version("0.3.1", "0.3.2"))

    def test_safe_release_url_blocks_untrusted_targets(self) -> None:
        self.assertEqual(
            safe_release_url("https://github.com/hoverwr-bit/DingSlim/releases/tag/v0.3.2"),
            "https://github.com/hoverwr-bit/DingSlim/releases/tag/v0.3.2",
        )
        self.assertEqual(
            safe_release_url("javascript:alert(1)"),
            "https://github.com/hoverwr-bit/DingSlim/releases/latest",
        )
        self.assertEqual(
            safe_release_url("https://evil.example/file"),
            "https://github.com/hoverwr-bit/DingSlim/releases/latest",
        )

    def test_sanitize_notes_truncates(self) -> None:
        notes, truncated = sanitize_notes("Note\n" * 400, max_chars=200)
        self.assertTrue(truncated)
        self.assertLessEqual(len(notes), 205)

    def test_rejects_untrusted_scheme_and_redirect_ssrf(self) -> None:
        with self.assertRaises(ValueError):
            check_for_updates("0.3.2", endpoint="http://169.254.169.254/latest/meta-data/")

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        srv = HTTPServer(("127.0.0.1", 0), RedirectHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with self.assertRaises(RuntimeError):
                check_for_updates("0.3.2", endpoint=f"http://127.0.0.1:{srv.server_address[1]}/latest")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_check_for_updates_mock_endpoint(self) -> None:
        class MockGH(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = json.dumps(
                    {
                        "tag_name": "v0.4.0",
                        "name": "DingSlim v0.4.0",
                        "body": "- Added manual Check Updates button & changelog modal.",
                        "published_at": "2026-12-22T03:00:00Z",
                        "html_url": "https://github.com/hoverwr-bit/DingSlim/releases/tag/v0.4.0",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        srv = HTTPServer(("127.0.0.1", 0), MockGH)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            res = check_for_updates(
                "0.3.2",
                endpoint=f"http://127.0.0.1:{srv.server_address[1]}/releases/latest",
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["update_available"])
            self.assertEqual(res["latest"], "0.4.0")
            self.assertIn("changelog modal", res["notes"])
            self.assertEqual(res["pip_cmd"], "pip install -U dingslim")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_server_updates_check_enforces_csrf_and_returns_notes(self) -> None:
        class MockGH(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = json.dumps(
                    {
                        "tag_name": "v1.0.0",
                        "body": "- Major release",
                        "published_at": "2026-12-22T03:00:00Z",
                        "html_url": "https://github.com/hoverwr-bit/DingSlim/releases/tag/v1.0.0",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        gh_srv = HTTPServer(("127.0.0.1", 0), MockGH)
        gh_th = threading.Thread(target=gh_srv.serve_forever, daemon=True)
        gh_th.start()

        with tempfile.TemporaryDirectory() as tmp:
            old_env = os.environ.get("DINGSLIM_UPDATE_URL")
            os.environ["DINGSLIM_UPDATE_URL"] = f"http://127.0.0.1:{gh_srv.server_address[1]}/releases/latest"
            ledger = UndoLedger(Path(tmp) / "ledger.sqlite3")
            web_dir = Path(__file__).resolve().parent.parent / "web"
            token = "test-csrf-token-123"
            srv = DingSlimHTTPServer(
                ("127.0.0.1", 0),
                DingSlimRequestHandler,
                csrf_token=token,
                ledger=ledger,
                web_dir=web_dir,
                data_dir=Path(tmp),
            )
            app_th = threading.Thread(target=srv.serve_forever, daemon=True)
            app_th.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                req_no_csrf = urllib.request.Request(f"{base}/api/updates/check", data=b"{}", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_csrf, timeout=5)
                self.assertEqual(ctx.exception.code, 403)

                req_ok = urllib.request.Request(
                    f"{base}/api/updates/check",
                    data=b"{}",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-DingSlim-Token": token,
                        "Origin": base,
                    },
                )
                with urllib.request.urlopen(req_ok, timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(payload["ok"])
                self.assertTrue(payload["update_available"])
                self.assertEqual(payload["latest"], "1.0.0")
                self.assertIn("Major release", payload["notes"])
            finally:
                srv.shutdown()
                srv.server_close()
                gh_srv.shutdown()
                gh_srv.server_close()
                if old_env is None:
                    os.environ.pop("DINGSLIM_UPDATE_URL", None)
                else:
                    os.environ["DINGSLIM_UPDATE_URL"] = old_env


if __name__ == "__main__":
    unittest.main()
