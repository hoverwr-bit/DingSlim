"""Safe C-to-D / External Volume Mover with SHA-256 verification, atomic rename, symlink/junction, and SQLite Undo Ledger."""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .safety import SafetyError, assert_safe_path, is_protected_path, is_reparse_or_symlink, sha256_file


class MigrationError(RuntimeError):
    """Base error for migration planning, execution, and rollback."""


class VerificationError(MigrationError):
    """Raised when SHA-256 or byte-size verification fails."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_ledger_path() -> Path:
    env_dir = os.environ.get("DINGSLIM_DATA_DIR", "").strip()
    base = Path(env_dir).expanduser() if env_dir else (Path.home() / ".dingslim")
    return base / "ledger.sqlite3"


def _nearest_existing_dir(path: Path) -> Path:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            break
        cur = cur.parent
    return cur if cur.is_dir() else cur.parent


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _safe_remove_internal_temp(path: Path, expected_prefix: str) -> None:
    """Remove only DingSlim-owned temporary staging/holdback paths."""
    if not path.name.startswith(expected_prefix):
        raise SafetyError(f"Refusing to clean unexpected path without prefix '{expected_prefix}': {path}")
    if not path.exists() and not os.path.islink(path):
        return
    if os.path.islink(path) or path.is_file():
        os.unlink(path)
    else:
        shutil.rmtree(path)


def _remove_link_only(link_path: Path) -> None:
    """Remove a verified symlink or Windows NTFS junction without touching its target."""
    if not is_reparse_or_symlink(link_path):
        raise MigrationError(f"Refusing to remove non-link path during rollback: {link_path}")
    if sys.platform == "win32" and link_path.is_dir() and not os.path.islink(link_path):
        os.rmdir(link_path)
    else:
        os.unlink(link_path)


def _link_points_to(link_path: Path, expected_target: Path) -> bool:
    if not is_reparse_or_symlink(link_path):
        return False
    try:
        if os.path.samefile(link_path, expected_target):
            return True
    except OSError:
        pass
    try:
        raw_target = os.readlink(link_path)
        for prefix in ("\\\\?\\", "\\??\\"):
            if raw_target.startswith(prefix):
                raw_target = raw_target[len(prefix) :]
        resolved_link = Path(raw_target)
        if not resolved_link.is_absolute():
            resolved_link = (link_path.parent / resolved_link).resolve()
        else:
            resolved_link = resolved_link.resolve()
        return resolved_link == expected_target.resolve()
    except OSError:
        try:
            return link_path.resolve() == expected_target.resolve()
        except OSError:
            return False


def _create_link(source_path: Path, dest_path: Path, *, link_mode: str, is_dir: bool) -> bool:
    if link_mode == "none":
        return False
    if link_mode == "junction":
        if sys.platform == "win32" and is_dir:
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", os.fspath(source_path), os.fspath(dest_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise MigrationError(f"Failed to create NTFS junction: {proc.stderr.strip() or proc.stdout.strip()}")
            return True
        # Non-Windows or file fallback to symlink
        os.symlink(os.fspath(dest_path), os.fspath(source_path), target_is_directory=is_dir)
        return True
    if link_mode == "symlink":
        os.symlink(os.fspath(dest_path), os.fspath(source_path), target_is_directory=is_dir)
        return True
    raise MigrationError(f"Unsupported link_mode: {link_mode}")


def _copy_tree_preserving_empty_dirs(src: Path, dst: Path) -> None:
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return

    dst.mkdir(parents=True, exist_ok=False)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        target_root = dst / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (target_root / d).mkdir(parents=True, exist_ok=True)
        for f in files:
            sfile = Path(root) / f
            dfile = target_root / f
            shutil.copy2(sfile, dfile)


# ---------------------------------------------------------------------------
# SQLite Undo Ledger
# ---------------------------------------------------------------------------


class UndoLedger:
    """Persistent local SQLite ledger for verified migrations and 1-click Undo."""

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_ledger_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(os.fspath(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS migration_batches (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    dest_path TEXT NOT NULL,
                    link_mode TEXT NOT NULL,
                    link_created INTEGER NOT NULL DEFAULT 0,
                    is_dir INTEGER NOT NULL DEFAULT 0,
                    file_count INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    manifest_sha256 TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    error_message TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS migration_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    dest_file TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    dest_sha256 TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    FOREIGN KEY(batch_id) REFERENCES migration_batches(batch_id)
                );

                CREATE INDEX IF NOT EXISTS idx_migration_files_batch
                    ON migration_files(batch_id);

                CREATE TABLE IF NOT EXISTS policy_sync_batches (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    language TEXT NOT NULL,
                    file_count INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS policy_sync_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    client TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    existed_before INTEGER NOT NULL DEFAULT 0,
                    before_content TEXT,
                    before_sha256 TEXT NOT NULL DEFAULT '',
                    after_sha256 TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'applied',
                    FOREIGN KEY(batch_id) REFERENCES policy_sync_batches(batch_id)
                );

                CREATE INDEX IF NOT EXISTS idx_policy_sync_files_batch
                    ON policy_sync_files(batch_id);

                CREATE TABLE IF NOT EXISTS disk_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    root_path TEXT NOT NULL,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    logical_bytes INTEGER NOT NULL DEFAULT 0,
                    scanned_files INTEGER NOT NULL DEFAULT 0,
                    scanned_dirs INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS disk_snapshot_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    abs_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    file_count INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(snapshot_id) REFERENCES disk_snapshots(snapshot_id)
                );

                CREATE INDEX IF NOT EXISTS idx_disk_snapshots_root_time
                    ON disk_snapshots(root_path, created_at DESC);

                CREATE INDEX IF NOT EXISTS idx_disk_snapshot_entries_sid
                    ON disk_snapshot_entries(snapshot_id);
                """
            )

    def create_batch(self, plan: dict[str, Any], *, batch_id: str, note: str = "") -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO migration_batches (
                    batch_id, created_at, updated_at, status,
                    source_path, dest_path, link_mode, link_created, is_dir,
                    file_count, total_bytes, manifest_sha256, note, error_message
                ) VALUES (?, ?, ?, 'running', ?, ?, ?, 0, ?, ?, ?, ?, ?, '')
                """,
                (
                    batch_id,
                    now,
                    now,
                    plan["source_path"],
                    plan["dest_path"],
                    plan["effective_link_mode"],
                    1 if plan["is_dir"] else 0,
                    plan["file_count"],
                    plan["total_bytes"],
                    plan["manifest_sha256"],
                    note,
                ),
            )
            conn.executemany(
                """
                INSERT INTO migration_files (
                    batch_id, rel_path, source_file, dest_file,
                    size_bytes, source_sha256, dest_sha256, status
                ) VALUES (?, ?, ?, ?, ?, ?, '', 'planned')
                """,
                [
                    (
                        batch_id,
                        f["rel_path"],
                        f["source_file"],
                        f["dest_file"],
                        f["size_bytes"],
                        f["source_sha256"],
                    )
                    for f in plan["files"]
                ],
            )

    def mark_batch_completed(
        self,
        batch_id: str,
        *,
        link_created: bool,
        verified_hashes: dict[str, str],
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE migration_batches
                SET status = 'completed', link_created = ?, updated_at = ?, error_message = ''
                WHERE batch_id = ?
                """,
                (1 if link_created else 0, now, batch_id),
            )
            for rel_path, dest_sha in verified_hashes.items():
                conn.execute(
                    """
                    UPDATE migration_files
                    SET dest_sha256 = ?, status = 'committed'
                    WHERE batch_id = ? AND rel_path = ?
                    """,
                    (dest_sha, batch_id, rel_path),
                )

    def mark_batch_failed(self, batch_id: str, error_message: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE migration_batches
                SET status = 'failed', updated_at = ?, error_message = ?
                WHERE batch_id = ?
                """,
                (now, error_message[:1000], batch_id),
            )
            conn.execute(
                "UPDATE migration_files SET status = 'failed' WHERE batch_id = ? AND status != 'committed'",
                (batch_id,),
            )

    def mark_batch_undone(self, batch_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE migration_batches
                SET status = 'undone', updated_at = ?, error_message = ''
                WHERE batch_id = ?
                """,
                (now, batch_id),
            )
            conn.execute(
                "UPDATE migration_files SET status = 'undone' WHERE batch_id = ?",
                (batch_id,),
            )

    def list_batches(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM migration_batches
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM migration_batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                return None
            files = conn.execute(
                "SELECT * FROM migration_files WHERE batch_id = ? ORDER BY rel_path ASC",
                (batch_id,),
            ).fetchall()
            out = dict(row)
            out["files"] = [dict(f) for f in files]
            return out

    def record_policy_sync_batch(
        self,
        *,
        batch_id: str,
        policy_sha256: str,
        language: str,
        files: list[dict[str, Any]],
        note: str = "",
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_sync_batches (
                    batch_id, created_at, updated_at, status, policy_sha256, language, file_count, note
                ) VALUES (?, ?, ?, 'applied', ?, ?, ?, ?)
                """,
                (batch_id, now, now, policy_sha256, language, len(files), note),
            )
            conn.executemany(
                """
                INSERT INTO policy_sync_files (
                    batch_id, target_path, client, scope, existed_before,
                    before_content, before_sha256, after_sha256, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'applied')
                """,
                [
                    (
                        batch_id,
                        f["target_path"],
                        f["client"],
                        f["scope"],
                        1 if f["existed_before"] else 0,
                        f["before_content"],
                        f["before_sha256"],
                        f["after_sha256"],
                    )
                    for f in files
                ],
            )

    def list_policy_sync_batches(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM policy_sync_batches
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_policy_sync_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM policy_sync_batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                return None
            files = conn.execute(
                "SELECT * FROM policy_sync_files WHERE batch_id = ? ORDER BY id ASC",
                (batch_id,),
            ).fetchall()
            out = dict(row)
            out["files"] = [dict(f) for f in files]
            return out

    def mark_policy_sync_rolled_back(self, batch_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE policy_sync_batches
                SET status = 'rolled_back', updated_at = ?
                WHERE batch_id = ?
                """,
                (now, batch_id),
            )
            conn.execute(
                "UPDATE policy_sync_files SET status = 'rolled_back' WHERE batch_id = ?",
                (batch_id,),
            )

    def record_disk_snapshot(
        self,
        *,
        snapshot_id: str,
        root_path: str,
        total_bytes: int,
        logical_bytes: int,
        scanned_files: int,
        scanned_dirs: int,
        folders: list[dict[str, Any]],
    ) -> dict[str, Any]:
        now = _utc_now()
        norm_root = os.path.abspath(os.path.expanduser(root_path))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO disk_snapshots (
                    snapshot_id, created_at, root_path, total_bytes, logical_bytes, scanned_files, scanned_dirs
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (snapshot_id, now, norm_root, int(total_bytes), int(logical_bytes), int(scanned_files), int(scanned_dirs)),
            )
            conn.executemany(
                """
                INSERT INTO disk_snapshot_entries (
                    snapshot_id, rel_path, abs_path, size_bytes, file_count
                ) VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        snapshot_id,
                        str(f.get("rel_path", "")),
                        str(f.get("path", "")),
                        int(f.get("size_bytes", 0)),
                        int(f.get("file_count", 0)),
                    )
                    for f in folders[:100]
                ],
            )
        return {
            "snapshot_id": snapshot_id,
            "created_at": now,
            "root_path": norm_root,
            "total_bytes": int(total_bytes),
            "logical_bytes": int(logical_bytes),
            "folder_entries": min(len(folders), 100),
        }

    def list_disk_snapshots(self, root_path: str | None = None, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if root_path:
                norm_root = os.path.abspath(os.path.expanduser(root_path))
                rows = conn.execute(
                    """
                    SELECT * FROM disk_snapshots
                    WHERE root_path = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (norm_root, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM disk_snapshots
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_disk_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM disk_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            if row is None:
                return None
            entries = conn.execute(
                "SELECT * FROM disk_snapshot_entries WHERE snapshot_id = ? ORDER BY size_bytes DESC",
                (snapshot_id,),
            ).fetchall()
            out = dict(row)
            out["entries"] = [dict(e) for e in entries]
            return out


# ---------------------------------------------------------------------------
# Planning (Strictly Read-Only Dry Run)
# ---------------------------------------------------------------------------


def plan_migration(
    source: str | os.PathLike[str],
    dest: str | os.PathLike[str],
    *,
    link_mode: str = "symlink",
    require_free_margin: float = 1.10,
) -> dict[str, Any]:
    """Build a strictly read-only dry-run migration plan with SHA-256 manifest and free-space check."""
    if link_mode not in ("none", "symlink", "junction", "auto"):
        raise MigrationError(f"Invalid link_mode '{link_mode}'. Must be one of: none, symlink, junction, auto.")

    src_path = assert_safe_path(source, allow_symlink=False, check_git_root=True)
    if not src_path.exists():
        raise FileNotFoundError(f"Source path does not exist: {src_path}")

    raw_dest = Path(os.path.abspath(os.path.expanduser(os.fspath(dest))))
    if raw_dest.exists() and raw_dest.is_dir():
        dest_path = raw_dest / src_path.name
    else:
        dest_path = raw_dest

    # Validate destination parent safety (destination itself does not exist yet)
    assert_safe_path(dest_path.parent, allow_symlink=False, check_git_root=False)
    dest_prot, dest_reason = is_protected_path(dest_path, check_git_root=False)
    if dest_prot:
        raise SafetyError(f"Blocked unsafe destination '{dest_path}': {dest_reason}")

    errors: list[str] = []
    warnings: list[str] = []

    if dest_path.exists() or os.path.islink(dest_path):
        errors.append(f"Destination already exists: {dest_path}")

    if src_path.resolve() == dest_path.resolve():
        errors.append("Source and destination resolve to the same path.")
    elif src_path.is_dir() and _is_subpath(dest_path, src_path):
        errors.append("Destination cannot be placed inside the source directory.")

    is_dir = src_path.is_dir()
    effective_link_mode = link_mode
    if link_mode == "auto":
        effective_link_mode = "junction" if (sys.platform == "win32" and is_dir) else "symlink"
    elif link_mode == "junction" and (sys.platform != "win32" or not is_dir):
        effective_link_mode = "symlink"
        warnings.append("NTFS junction is Windows-directory only; falling back to POSIX symlink.")

    # Enumerate files and compute source SHA-256 hashes (strictly read-only)
    files_manifest: list[dict[str, Any]] = []
    total_bytes = 0

    if not is_dir:
        sz = src_path.stat().st_size
        digest = sha256_file(src_path)
        total_bytes = sz
        files_manifest.append(
            {
                "rel_path": src_path.name,
                "source_file": os.fspath(src_path),
                "dest_file": os.fspath(dest_path),
                "size_bytes": sz,
                "source_sha256": digest,
            }
        )
    else:
        for root_str, dirnames, filenames in os.walk(src_path, followlinks=False):
            root_p = Path(root_str)
            for dname in sorted(dirnames):
                dpath = root_p / dname
                if is_reparse_or_symlink(dpath):
                    raise SafetyError(f"Blocked nested symlink/junction inside source: {dpath}")
                prot, reason = is_protected_path(dpath, check_git_root=True)
                if prot:
                    raise SafetyError(f"Blocked protected folder inside source '{dpath}': {reason}")
            for fname in sorted(filenames):
                fpath = root_p / fname
                if is_reparse_or_symlink(fpath):
                    raise SafetyError(f"Blocked nested symlink inside source: {fpath}")
                prot, reason = is_protected_path(fpath, check_git_root=False)
                if prot:
                    raise SafetyError(f"Blocked protected file inside source '{fpath}': {reason}")
                rel = fpath.relative_to(src_path).as_posix()
                sz = fpath.stat().st_size
                digest = sha256_file(fpath)
                total_bytes += sz
                files_manifest.append(
                    {
                        "rel_path": rel,
                        "source_file": os.fspath(fpath),
                        "dest_file": os.fspath(dest_path / rel),
                        "size_bytes": sz,
                        "source_sha256": digest,
                    }
                )

    files_manifest.sort(key=lambda f: f["rel_path"])
    mh = hashlib.sha256()
    for f in files_manifest:
        mh.update(f"{f['rel_path']}|{f['size_bytes']}|{f['source_sha256']}\n".encode("utf-8"))
    manifest_sha256 = mh.hexdigest()

    # Check destination free space
    anchor = _nearest_existing_dir(dest_path.parent)
    usage = shutil.disk_usage(anchor)
    required_bytes = max(total_bytes, int(total_bytes * max(1.0, require_free_margin)))
    has_enough_space = usage.free >= required_bytes
    if not has_enough_space:
        errors.append(
            f"Insufficient free space on destination volume ({usage.free} bytes free, {required_bytes} bytes required)."
        )

    return {
        "ready": len(errors) == 0,
        "dry_run": True,
        "source_path": os.fspath(src_path),
        "dest_path": os.fspath(dest_path),
        "is_dir": is_dir,
        "link_mode": link_mode,
        "effective_link_mode": effective_link_mode,
        "file_count": len(files_manifest),
        "total_bytes": total_bytes,
        "required_bytes": required_bytes,
        "dest_free_bytes": usage.free,
        "has_enough_space": has_enough_space,
        "manifest_sha256": manifest_sha256,
        "warnings": warnings,
        "errors": errors,
        "files": files_manifest,
    }


# ---------------------------------------------------------------------------
# Verified Execution (Copy -> SHA-256 Verify -> Atomic Rename -> Link -> Ledger)
# ---------------------------------------------------------------------------


def execute_migration(
    source: str | os.PathLike[str],
    dest: str | os.PathLike[str],
    *,
    ledger: UndoLedger | None = None,
    link_mode: str = "symlink",
    pre_verify_hook: Callable[[Path, str], None] | None = None,
    note: str = "",
    require_free_margin: float = 1.10,
) -> dict[str, Any]:
    """Execute a verified migration with atomic commit and SQLite Undo Ledger recording."""
    plan = plan_migration(source, dest, link_mode=link_mode, require_free_margin=require_free_margin)
    if not plan["ready"]:
        raise MigrationError("; ".join(plan["errors"]) or "Migration plan is not ready.")

    active_ledger = ledger if ledger is not None else UndoLedger()
    batch_id = f"mig_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
    src_path = Path(plan["source_path"])
    dest_path = Path(plan["dest_path"])
    is_dir = bool(plan["is_dir"])
    effective_link = str(plan["effective_link_mode"])

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    staging_path = dest_path.parent / f".dingslim-staging-{batch_id}"
    holdback_path = src_path.parent / f".dingslim-old-{batch_id}"

    active_ledger.create_batch(plan, batch_id=batch_id, note=note)

    try:
        # Step 1: Copy into isolated staging on destination volume
        _copy_tree_preserving_empty_dirs(src_path, staging_path)

        # Optional test seam for fault injection prior to SHA-256 verification
        if pre_verify_hook is not None:
            pre_verify_hook(staging_path, batch_id)

        # Step 2: Full per-file SHA-256 + byte-size verification
        verified_hashes: dict[str, str] = {}
        for item in plan["files"]:
            staged_file = (staging_path / item["rel_path"]) if is_dir else staging_path
            if not staged_file.exists() or not staged_file.is_file():
                raise VerificationError(f"Staged file missing before commit: {item['rel_path']}")
            actual_size = staged_file.stat().st_size
            if actual_size != item["size_bytes"]:
                raise VerificationError(
                    f"Size mismatch for '{item['rel_path']}': expected {item['size_bytes']}, got {actual_size}"
                )
            actual_sha = sha256_file(staged_file)
            if actual_sha != item["source_sha256"]:
                raise VerificationError(
                    f"SHA-256 mismatch for '{item['rel_path']}': expected {item['source_sha256']}, got {actual_sha}"
                )
            verified_hashes[item["rel_path"]] = actual_sha

        # Step 3: Atomic rename staging -> final destination
        if dest_path.exists() or os.path.islink(dest_path):
            raise MigrationError(f"Destination appeared concurrently before commit: {dest_path}")
        os.rename(staging_path, dest_path)

        # Step 4: Move original source to holdback, then create optional Junction / Symlink
        os.rename(src_path, holdback_path)
        link_created = False
        try:
            link_created = _create_link(src_path, dest_path, link_mode=effective_link, is_dir=is_dir)
        except Exception as link_exc:
            # Rollback immediately if link creation fails
            if src_path.exists() or is_reparse_or_symlink(src_path):
                _remove_link_only(src_path)
            os.rename(holdback_path, src_path)
            if dest_path.is_dir():
                shutil.rmtree(dest_path)
            elif dest_path.exists():
                os.unlink(dest_path)
            raise MigrationError(f"Link creation failed; original source restored: {link_exc}") from link_exc

        # Step 5: Commit ledger entry BEFORE removing temporary verified holdback
        active_ledger.mark_batch_completed(
            batch_id,
            link_created=link_created,
            verified_hashes=verified_hashes,
        )

        # Step 6: Clean verified temporary holdback to reclaim space on source drive
        _safe_remove_internal_temp(holdback_path, ".dingslim-old-")

        return {
            "batch_id": batch_id,
            "status": "completed",
            "source_path": os.fspath(src_path),
            "dest_path": os.fspath(dest_path),
            "link_mode": effective_link,
            "link_created": link_created,
            "file_count": plan["file_count"],
            "total_bytes": plan["total_bytes"],
            "manifest_sha256": plan["manifest_sha256"],
            "verified_files": len(verified_hashes),
        }

    except Exception as exc:
        # Clean staging if it still exists; source remains 100% intact
        if staging_path.exists() or os.path.islink(staging_path):
            _safe_remove_internal_temp(staging_path, ".dingslim-staging-")
        active_ledger.mark_batch_failed(batch_id, str(exc))
        raise


# ---------------------------------------------------------------------------
# 1-Click Verified Undo Rollback
# ---------------------------------------------------------------------------


def undo_migration(
    batch_id: str,
    *,
    ledger: UndoLedger | None = None,
    pre_verify_hook: Callable[[Path, str], None] | None = None,
) -> dict[str, Any]:
    """Restore a completed migration back to its original source path with SHA-256 verification."""
    active_ledger = ledger if ledger is not None else UndoLedger()
    batch = active_ledger.get_batch(batch_id)
    if batch is None:
        raise MigrationError(f"Migration batch not found in Undo Ledger: {batch_id}")
    if batch["status"] != "completed":
        raise MigrationError(f"Batch '{batch_id}' cannot be undone (current status: {batch['status']}).")

    src_path = Path(batch["source_path"])
    dest_path = Path(batch["dest_path"])
    is_dir = bool(batch["is_dir"])
    link_created = bool(batch["link_created"])
    files: list[dict[str, Any]] = batch["files"]

    if not dest_path.exists():
        raise MigrationError(f"Migrated destination no longer exists: {dest_path}")

    # Refuse to overwrite any occupied original path!
    src_is_our_link = False
    if src_path.exists() or is_reparse_or_symlink(src_path):
        if link_created and _link_points_to(src_path, dest_path):
            src_is_our_link = True
        else:
            raise MigrationError(
                f"Refusing to overwrite occupied original path '{src_path}'. "
                "Move or rename the existing item first before running Undo."
            )

    # Pre-verify migrated copy at dest_path matches ledger SHA-256 before copying back
    for item in files:
        dfile = (dest_path / item["rel_path"]) if is_dir else dest_path
        if not dfile.exists() or not dfile.is_file():
            raise VerificationError(f"Migrated file missing at destination: {item['rel_path']}")
        if sha256_file(dfile) != item["source_sha256"]:
            raise VerificationError(f"Destination file hash diverged before Undo: {item['rel_path']}")

    # Check free space on original source parent volume
    src_path.parent.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(_nearest_existing_dir(src_path.parent))
    if usage.free < int(batch["total_bytes"]):
        raise MigrationError(
            f"Insufficient free space on original volume for Undo ({usage.free} bytes free, {batch['total_bytes']} needed)."
        )

    undo_staging = src_path.parent / f".dingslim-undo-{batch_id}"
    try:
        # Step 1: Copy destination back into undo staging on original volume
        _copy_tree_preserving_empty_dirs(dest_path, undo_staging)

        if pre_verify_hook is not None:
            pre_verify_hook(undo_staging, batch_id)

        # Step 2: Verify every restored file SHA-256 against ledger
        for item in files:
            ufile = (undo_staging / item["rel_path"]) if is_dir else undo_staging
            if not ufile.exists() or not ufile.is_file():
                raise VerificationError(f"Restored staging file missing during Undo: {item['rel_path']}")
            if ufile.stat().st_size != item["size_bytes"]:
                raise VerificationError(f"Restored size mismatch during Undo: {item['rel_path']}")
            if sha256_file(ufile) != item["source_sha256"]:
                raise VerificationError(f"Restored SHA-256 mismatch during Undo: {item['rel_path']}")

        # Step 3: Remove our verified symlink/junction (if present) and atomically restore original path
        if src_is_our_link:
            _remove_link_only(src_path)
        elif src_path.exists() or is_reparse_or_symlink(src_path):
            raise MigrationError(f"Original path became occupied concurrently: {src_path}")

        os.rename(undo_staging, src_path)

        # Step 4: Mark ledger undone and remove now-redundant destination copy
        active_ledger.mark_batch_undone(batch_id)
        if dest_path.is_dir() and not is_reparse_or_symlink(dest_path):
            shutil.rmtree(dest_path)
        elif dest_path.exists():
            os.unlink(dest_path)

        return {
            "batch_id": batch_id,
            "status": "undone",
            "restored_path": os.fspath(src_path),
            "removed_dest_path": os.fspath(dest_path),
            "files_verified": len(files),
            "total_bytes": batch["total_bytes"],
        }
    except Exception:
        if undo_staging.exists() or os.path.islink(undo_staging):
            _safe_remove_internal_temp(undo_staging, ".dingslim-undo-")
        raise
