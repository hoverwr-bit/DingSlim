"""Manual opt-in update check for DingSlim (zero background requests, zero telemetry).

Only runs when explicitly triggered by the user clicking "Check Updates".
Performs a single read-only GET against the public GitHub Releases API, sends no
device/account identifiers, and never downloads or executes anything.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import __version__

DEFAULT_REPO = "hoverwr-bit/DingSlim"
DEFAULT_API_URL = f"https://api.github.com/repos/{DEFAULT_REPO}/releases/latest"
DEFAULT_RELEASE_URL = f"https://github.com/{DEFAULT_REPO}/releases/latest"
PIP_UPGRADE_CMD = "pip install -U dingslim"
UVX_UPGRADE_CMD = "uvx --refresh dingslim"
_ALLOWED_RELEASE_HOSTS = {"github.com", "dingkit.dev"}
_ALLOWED_API_HOSTS = {"api.github.com", "dingkit.dev"}
_MAX_NOTES_CHARS = 1200


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, allow_localhost: bool = False) -> None:
        self._allow_localhost = allow_localhost

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_endpoint(target, allow_localhost=self._allow_localhost)
        return super().redirect_request(req, fp, code, msg, headers, target)


def _validate_endpoint(url: str, *, allow_localhost: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host in _ALLOWED_API_HOSTS:
        return
    if allow_localhost and parsed.scheme == "http" and host in ("127.0.0.1", "localhost"):
        return
    raise ValueError("Update endpoint must use https:// on an allowed host")


def parse_semver(version: str) -> list[int]:
    clean = str(version or "").strip().lstrip("vV")
    core = clean.split("-", 1)[0]
    parts: list[int] = []
    for seg in core.split("."):
        if not seg:
            continue
        try:
            parts.append(int(seg))
        except ValueError:
            parts.append(0)
    return parts


def is_newer_version(latest: str, current: str) -> bool:
    a = parse_semver(latest)
    b = parse_semver(current)
    n = max(len(a), len(b))
    if n == 0:
        return False
    for i in range(n):
        av = a[i] if i < len(a) else 0
        bv = b[i] if i < len(b) else 0
        if av != bv:
            return av > bv
    return False


def sanitize_notes(raw: Any, max_chars: int = _MAX_NOTES_CHARS) -> tuple[str, bool]:
    text = str(raw or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars].rstrip() + "\n…", True


def safe_release_url(raw: Any, fallback: str = DEFAULT_RELEASE_URL) -> str:
    candidate = str(raw or "").strip()
    if not candidate:
        return fallback
    try:
        parsed = urllib.parse.urlparse(candidate)
    except ValueError:
        return fallback
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _ALLOWED_RELEASE_HOSTS:
        return fallback
    return candidate


def check_for_updates(
    current: str | None = None,
    *,
    endpoint: str | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    cur = str(current if current is not None else __version__).strip().lstrip("vV")
    override = endpoint or os.environ.get("DINGSLIM_UPDATE_URL")
    url = (override or DEFAULT_API_URL).strip()
    allow_local = bool(override)
    _validate_endpoint(url, allow_localhost=allow_local)

    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_localhost=allow_local))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "DingSlim",
            "Accept": "application/vnd.github+json",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except ValueError as exc:
        raise RuntimeError(f"Blocked untrusted redirect: {exc}") from exc
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Release server returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"Unable to reach GitHub Releases: {reason}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Invalid JSON response from release endpoint") from exc
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected release metadata payload")

    latest = str(data.get("tag_name") or data.get("version") or "").strip().lstrip("vV")
    if not latest:
        raise RuntimeError("Release metadata missing version tag")

    notes, truncated = sanitize_notes(data.get("body") or data.get("notes") or "")
    release_url = safe_release_url(data.get("html_url"), DEFAULT_RELEASE_URL)
    return {
        "ok": True,
        "current": cur,
        "latest": latest,
        "update_available": is_newer_version(latest, cur),
        "release_name": str(data.get("name") or f"v{latest}").strip(),
        "published_at": str(data.get("published_at") or "").strip(),
        "notes": notes,
        "notes_truncated": truncated,
        "release_url": release_url,
        "pip_cmd": PIP_UPGRADE_CMD,
        "uvx_cmd": UVX_UPGRADE_CMD,
    }
