"""Safety iron laws for DingSlim: protected path denylist, symlink guards, SHA-256, and OS Trash."""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

# ---------------------------------------------------------------------------
# Exceptions & Data Types
# ---------------------------------------------------------------------------


class SafetyError(PermissionError):
    """Raised when an operation violates DingSlim's safety iron laws."""


@dataclass(frozen=True)
class SafetyVerdict:
    safe: bool
    tier: str  # "ok" | "red"
    reason: str
    path: str
    resolved: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Protected Path Denylist (macOS + Windows + Credentials + Active Git Repos)
# ---------------------------------------------------------------------------

# Exact or prefix POSIX system roots (case-sensitive on Linux, matched case-insensitively on macOS)
_POSIX_PROTECTED_PREFIXES: tuple[str, ...] = (
    "/system",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/library",
    "/applications",
    "/dev",
    "/proc",
    "/sys",
    "/boot",
    "/var/db",
    "/private/var/db",
    "/var/root",
    "/private/var/root",
    "/var/vm",
    "/private/var/vm",
)

# Exact POSIX roots that cannot be deleted/migrated as a whole
_POSIX_PROTECTED_EXACT: frozenset[str] = frozenset(
    {
        "/",
        "/volumes",
        "/users",
        "/home",
        "/var",
        "/private",
        "/private/var",
        "/tmp",
        "/private/tmp",
    }
)

# Windows protected drive-relative prefixes (normalized with forward slashes, lowercase)
_WINDOWS_PROTECTED_PREFIXES: tuple[str, ...] = (
    "windows",
    "program files",
    "program files (x86)",
    "programdata/microsoft",
    "system volume information",
    "$recycle.bin",
    "recovery",
    "boot",
    "perflogs",
    "windows.old",
    "msocache",
)

# Sensitive directory names protected anywhere in the tree
_PROTECTED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".git",
        ".password-store",
        ".1password",
        "keychains",
        "keychain",
        "windowsapps",
    }
)

# Sensitive exact file names protected anywhere
_PROTECTED_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "known_hosts",
        "authorized_keys",
        "credentials",
        "keychain-db",
        "login.keychain-db",
        "ntuser.dat",
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "bootmgr",
    }
)

# Sensitive file suffixes
_PROTECTED_FILE_SUFFIXES: tuple[str, ...] = (
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".kdbx",
    ".keychain",
    ".keychain-db",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite3-wal",
    ".sqlite3-shm",
    ".db-wal",
    ".db-shm",
    ".lck",
)

_WIN_DRIVE_RE = re.compile(r"^(?:\\\\\?\\)?([a-zA-Z]):([\\/].*)?$")


def _normalize_raw_path(raw: str | os.PathLike[str]) -> str:
    s = os.fspath(raw).strip()
    if s.startswith("\\\\?\\"):
        s = s[4:]
    return s


def _split_parts_normalized(raw: str) -> list[str]:
    norm = raw.replace("\\", "/")
    return [p for p in norm.split("/") if p and p != "."]


def _check_windows_denylist(raw: str) -> tuple[bool, str]:
    m = _WIN_DRIVE_RE.match(raw)
    if not m:
        return False, ""
    rest = (m.group(2) or "").replace("\\", "/").strip("/")
    low_rest = rest.lower()
    if not low_rest:
        return True, "Drive root cannot be modified or deleted."
    for prefix in _WINDOWS_PROTECTED_PREFIXES:
        if low_rest == prefix or low_rest.startswith(prefix + "/"):
            return True, f"Protected Windows system path ({prefix})."
    # Protect Windows user root e.g. C:\Users or C:\Users\<name>
    parts = [p for p in low_rest.split("/") if p]
    if parts[0] == "users" and len(parts) <= 2:
        return True, "Protected Windows user profile root."
    return False, ""


def _check_posix_denylist(raw: str) -> tuple[bool, str]:
    norm = raw.replace("\\", "/")
    if not norm.startswith("/"):
        return False, ""
    collapsed = re.sub(r"/+", "/", norm).rstrip("/") or "/"
    low = collapsed.lower()
    if low in _POSIX_PROTECTED_EXACT:
        return True, f"Protected system root ({collapsed})."
    for prefix in _POSIX_PROTECTED_PREFIXES:
        if low == prefix or low.startswith(prefix + "/"):
            return True, f"Protected OS system directory ({prefix})."
    # Protect ~/Library/Keychains explicitly
    if "/library/keychains" in low or low.endswith("/library/keychains"):
        return True, "Protected macOS Keychains directory."
    return False, ""


def _check_sensitive_segments(parts: list[str]) -> tuple[bool, str]:
    if not parts:
        return False, ""
    for part in parts:
        low = part.lower()
        if low in _PROTECTED_DIR_NAMES:
            return True, f"Protected sensitive directory ({part})."
    leaf = parts[-1].lower()
    if leaf in _PROTECTED_FILE_NAMES or leaf.startswith(".env."):
        return True, f"Protected credential or system file ({parts[-1]})."
    for suffix in _PROTECTED_FILE_SUFFIXES:
        if leaf.endswith(suffix):
            return True, f"Protected key, certificate, or active DB lock ({parts[-1]})."
    return False, ""


def is_reparse_or_symlink(path: str | os.PathLike[str]) -> bool:
    """Return True if path is a POSIX symlink or Windows junction/reparse point."""
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(attrs & reparse_flag)
    except OSError:
        return False


def is_protected_path(path: str | os.PathLike[str], *, check_git_root: bool = True) -> tuple[bool, str]:
    """Check whether a path falls under DingSlim's protected denylist.

    Works cross-platform: evaluates both Windows and POSIX rules even on string paths
    from another OS so policy rules stay uniform across platforms.
    """
    raw = _normalize_raw_path(path)
    if not raw:
        return True, "Empty path is not allowed."

    # 1. Check raw string against Windows & POSIX system rules
    hit, reason = _check_windows_denylist(raw)
    if hit:
        return True, reason

    hit, reason = _check_posix_denylist(raw)
    if hit:
        return True, reason

    # 2. Check sensitive path components on raw string
    hit, reason = _check_sensitive_segments(_split_parts_normalized(raw))
    if hit:
        return True, reason

    # If the string is a synthetic Windows drive path on non-Windows host, stop here.
    if _WIN_DRIVE_RE.match(raw) and os.name != "nt":
        return False, ""

    # 3. Check normalized absolute & resolved filesystem path
    p = Path(raw).expanduser()
    try:
        abs_p = Path(os.path.abspath(os.fspath(p)))
    except OSError:
        abs_p = p

    try:
        home_resolved = Path.home().resolve()
        if abs_p == Path.home() or abs_p.resolve() == home_resolved:
            return True, "User home directory root is protected."
    except OSError:
        pass

    for candidate in {os.fspath(abs_p), os.path.realpath(os.fspath(abs_p))}:
        hit, reason = _check_windows_denylist(candidate)
        if hit:
            return True, reason
        hit, reason = _check_posix_denylist(candidate)
        if hit:
            return True, reason
        hit, reason = _check_sensitive_segments(_split_parts_normalized(candidate))
        if hit:
            return True, reason

    # 4. Active Git repository root guard
    if check_git_root:
        try:
            if abs_p.is_dir() and not is_reparse_or_symlink(abs_p):
                if (abs_p / ".git").exists():
                    return True, "Active Git repository root (.git) is protected."
        except OSError:
            pass

    return False, ""


def check_path_safety(
    path: str | os.PathLike[str],
    *,
    allow_symlink: bool = False,
    check_git_root: bool = True,
) -> SafetyVerdict:
    """Evaluate a path against symlink guards and the protected denylist."""
    raw = _normalize_raw_path(path)
    resolved = raw
    if not (_WIN_DRIVE_RE.match(raw) and os.name != "nt"):
        try:
            resolved = os.path.realpath(os.path.expanduser(raw))
        except OSError:
            resolved = raw

    if not allow_symlink and not (_WIN_DRIVE_RE.match(raw) and os.name != "nt"):
        expanded = os.path.expanduser(raw)
        if is_reparse_or_symlink(expanded):
            return SafetyVerdict(
                safe=False,
                tier="red",
                reason="Symlink or NTFS junction target rejected for safety.",
                path=raw,
                resolved=resolved,
            )

    protected, reason = is_protected_path(raw, check_git_root=check_git_root)
    if protected:
        return SafetyVerdict(safe=False, tier="red", reason=reason, path=raw, resolved=resolved)

    return SafetyVerdict(safe=True, tier="ok", reason="", path=raw, resolved=resolved)


def assert_safe_path(
    path: str | os.PathLike[str],
    *,
    allow_symlink: bool = False,
    check_git_root: bool = True,
) -> Path:
    """Raise SafetyError if path violates symlink or protected denylist rules."""
    verdict = check_path_safety(path, allow_symlink=allow_symlink, check_git_root=check_git_root)
    if not verdict.safe:
        raise SafetyError(f"Blocked unsafe path '{path}': {verdict.reason}")
    return Path(os.path.abspath(os.path.expanduser(os.fspath(path))))


# ---------------------------------------------------------------------------
# Streaming SHA-256 & Fast 64KB Head+Tail Partial Hash
# ---------------------------------------------------------------------------


def sha256_file(path: str | os.PathLike[str], chunk_size: int = 1024 * 1024) -> str:
    """Compute full SHA-256 hex digest of a regular file via streaming reads."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def partial_hash_file(path: str | os.PathLike[str], sample_size: int = 65536) -> str:
    """Compute stage-1 partial SHA-256 using file size + first 64KB + last 64KB."""
    st = os.stat(path)
    size = st.st_size
    h = hashlib.sha256()
    h.update(f"size:{size}:".encode("ascii"))
    with open(path, "rb") as fh:
        if size <= sample_size * 2:
            h.update(fh.read())
        else:
            h.update(fh.read(sample_size))
            fh.seek(max(0, size - sample_size))
            h.update(fh.read(sample_size))
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Cross-Platform OS Trash Helper (NEVER rm -rf)
# ---------------------------------------------------------------------------


def _unique_dest_in_dir(dest_dir: Path, name: str) -> Path:
    candidate = dest_dir / name
    if not candidate.exists() and not os.path.islink(candidate):
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    stamp = int(time.time())
    for i in range(1, 10000):
        alt = dest_dir / f"{stem}_{stamp}_{i}{suffix}"
        if not alt.exists() and not os.path.islink(alt):
            return alt
    raise SafetyError(f"Unable to allocate unique trash filename in {dest_dir}")


def _windows_recycle_bin(target: Path) -> None:
    """Move a path to the Windows Recycle Bin using SHFileOperationW (stdlib ctypes)."""
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", wintypes.LPVOID),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    FO_DELETE = 3
    FOF_SILENT = 0x0004
    FOF_NOCONFIRMATION = 0x0010
    FOF_ALLOWUNDO = 0x0040
    FOF_NOERRORUI = 0x0400

    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = os.fspath(target) + "\0\0"
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))  # type: ignore[attr-defined]
    if res != 0 or op.fAnyOperationsAborted:
        raise OSError(f"Windows Recycle Bin operation failed with code {res}")


def _compute_path_size(target: Path) -> int:
    if target.is_file():
        return target.stat().st_size
    total = 0
    for root, _dirs, files in os.walk(target, followlinks=False):
        for fname in files:
            fpath = Path(root) / fname
            try:
                if not os.path.islink(fpath):
                    total += fpath.stat().st_size
            except OSError:
                pass
    return total


def move_to_trash(
    path: str | os.PathLike[str],
    *,
    dry_run: bool = False,
    trash_dir: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Safely move a file or directory to OS Trash / Recycle Bin. Never executes rm -rf."""
    safe_path = assert_safe_path(path, allow_symlink=False, check_git_root=True)
    if not safe_path.exists():
        raise FileNotFoundError(f"Path does not exist: {safe_path}")

    size_bytes = _compute_path_size(safe_path)
    file_sha256 = sha256_file(safe_path) if safe_path.is_file() else ""

    if dry_run:
        return {
            "action": "trash_dry_run",
            "source": os.fspath(safe_path),
            "is_dir": safe_path.is_dir(),
            "size_bytes": size_bytes,
            "sha256": file_sha256,
            "trashed": False,
        }

    # Explicit override trash_dir (used in isolated tests or custom recovery staging)
    if trash_dir is not None:
        tdir = Path(trash_dir)
        tdir.mkdir(parents=True, exist_ok=True)
        dest = _unique_dest_in_dir(tdir, safe_path.name)
        shutil.move(os.fspath(safe_path), os.fspath(dest))
        return {
            "action": "trashed",
            "method": "custom_trash_dir",
            "source": os.fspath(safe_path),
            "trash_path": os.fspath(dest),
            "size_bytes": size_bytes,
            "sha256": file_sha256,
            "trashed": True,
        }

    # Windows Recycle Bin
    if sys.platform == "win32":
        _windows_recycle_bin(safe_path)
        return {
            "action": "trashed",
            "method": "windows_recycle_bin",
            "source": os.fspath(safe_path),
            "trash_path": "Recycle Bin",
            "size_bytes": size_bytes,
            "sha256": file_sha256,
            "trashed": True,
        }

    # macOS Trash
    if sys.platform == "darwin":
        trash_bin = shutil.which("trash")
        if trash_bin and Path(trash_bin).as_posix() == "/usr/bin/trash":
            proc = subprocess.run(
                [trash_bin, os.fspath(safe_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return {
                    "action": "trashed",
                    "method": "macos_trash_cli",
                    "source": os.fspath(safe_path),
                    "trash_path": os.fspath(Path.home() / ".Trash"),
                    "size_bytes": size_bytes,
                    "sha256": file_sha256,
                    "trashed": True,
                }
        mac_trash = Path.home() / ".Trash"
        mac_trash.mkdir(parents=True, exist_ok=True)
        dest = _unique_dest_in_dir(mac_trash, safe_path.name)
        shutil.move(os.fspath(safe_path), os.fspath(dest))
        return {
            "action": "trashed",
            "method": "macos_trash_dir",
            "source": os.fspath(safe_path),
            "trash_path": os.fspath(dest),
            "size_bytes": size_bytes,
            "sha256": file_sha256,
            "trashed": True,
        }

    # Linux / FreeDesktop Trash spec
    xdg_data = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    files_dir = xdg_data / "Trash" / "files"
    info_dir = xdg_data / "Trash" / "info"
    files_dir.mkdir(parents=True, exist_ok=True)
    info_dir.mkdir(parents=True, exist_ok=True)
    dest = _unique_dest_in_dir(files_dir, safe_path.name)
    info_file = info_dir / f"{dest.name}.trashinfo"
    deletion_date = time.strftime("%Y-%m-%dT%H:%M:%S")
    info_file.write_text(
        f"[Trash Info]\nPath={quote(os.fspath(safe_path))}\nDeletionDate={deletion_date}\n",
        encoding="utf-8",
    )
    shutil.move(os.fspath(safe_path), os.fspath(dest))
    return {
        "action": "trashed",
        "method": "freedesktop_trash",
        "source": os.fspath(safe_path),
        "trash_path": os.fspath(dest),
        "size_bytes": size_bytes,
        "sha256": file_sha256,
        "trashed": True,
    }


# ---------------------------------------------------------------------------
# Cross-Platform Volume Discovery
# ---------------------------------------------------------------------------


def list_volumes() -> list[dict[str, Any]]:
    """List mounted writable storage volumes with capacity & headroom stats."""
    volumes: list[dict[str, Any]] = []

    if sys.platform == "win32":
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
        sys_drive = os.environ.get("SystemDrive", "C:").upper()
        for i in range(26):
            if not (bitmask & (1 << i)):
                continue
            letter = chr(ord("A") + i)
            mount = f"{letter}:\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(mount)  # type: ignore[attr-defined]
            # 2 = Removable, 3 = Fixed, 4 = Network
            if drive_type not in (2, 3, 4):
                continue
            try:
                usage = shutil.disk_usage(mount)
            except OSError:
                continue
            used_pct = round((usage.used / usage.total) * 100, 1) if usage.total else 0.0
            volumes.append(
                {
                    "mount": mount,
                    "label": f"Drive {letter}:",
                    "total_bytes": usage.total,
                    "used_bytes": usage.used,
                    "free_bytes": usage.free,
                    "used_pct": used_pct,
                    "is_system": f"{letter}:" == sys_drive,
                    "is_removable": drive_type == 2,
                }
            )
        return volumes

    # POSIX (macOS / Linux)
    candidates: list[tuple[str, str, bool]] = [("/", "System SSD", True)]
    if sys.platform == "darwin":
        vol_root = Path("/Volumes")
        if vol_root.is_dir():
            try:
                for entry in sorted(vol_root.iterdir()):
                    if entry.is_dir() and not entry.name.startswith("."):
                        candidates.append((os.fspath(entry), entry.name, False))
            except OSError:
                pass
    else:
        for base in (Path("/mnt"), Path("/media")):
            if base.is_dir():
                try:
                    for entry in sorted(base.iterdir()):
                        if entry.is_dir():
                            candidates.append((os.fspath(entry), entry.name, False))
                except OSError:
                    pass

    seen_devs: set[int] = set()
    for mount, label, is_sys in candidates:
        try:
            st = os.stat(mount)
            if st.st_dev in seen_devs:
                continue
            seen_devs.add(st.st_dev)
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        if usage.total <= 0:
            continue
        used_pct = round((usage.used / usage.total) * 100, 1)
        volumes.append(
            {
                "mount": mount,
                "label": label,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_pct": used_pct,
                "is_system": is_sys,
                "is_removable": not is_sys,
            }
        )
    return volumes
