"""Disk Doctor scanner, two-stage SHA-256 duplicate finder, traffic-light advisor, and volume headroom advisor."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .safety import (
    detect_cloud_roots,
    is_cloud_placeholder,
    is_in_cloud_sync_path,
    is_protected_path,
    is_reparse_or_symlink,
    list_volumes,
    partial_hash_file,
    sha256_file,
)

# Known regenerable cache directory names
_CACHE_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "deriveddata",
        "npm-cache",
        ".parcel-cache",
        ".turbo",
        ".next",
        ".nuxt",
        "caches",
    }
)

# Relative path fragments that identify safe developer/package caches
_CACHE_PATH_FRAGMENTS: tuple[str, ...] = (
    "/library/caches/",
    "/pip/http",
    "/pip/wheels",
    "/.cache/pip",
    "/.cache/uv",
    "/.cache/huggingface/tmp",
    "/.gradle/caches",
    "/target/debug",
    "/appdata/local/temp",
    "/appdata/local/pip/cache",
)

_INSTALLER_EXTS: frozenset[str] = frozenset({".dmg", ".pkg", ".msi", ".msix", ".exe", ".deb", ".rpm"})
_MEDIA_ARCHIVE_EXTS: frozenset[str] = frozenset(
    {".mp4", ".mov", ".mkv", ".avi", ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".iso", ".bak"}
)
_JUNK_META_FILES: frozenset[str] = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
_PYTHON_VENV_DIRS: frozenset[str] = frozenset({".venv", "venv", ".conda"})
_CLOUD_DEV_BLOAT_DIRS: frozenset[str] = frozenset(
    {"node_modules", ".venv", "venv", ".conda", "__pycache__", "deriveddata", "target", ".next", ".nuxt", ".turbo"}
)
_CLOUD_SQLITE_SUFFIXES: tuple[str, ...] = ("-wal", "-shm", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm")
_CLOUD_BULK_BINARY_EXTS: frozenset[str] = frozenset({".gguf", ".safetensors", ".vmdk", ".vhdx", ".qcow2", ".vdi"})
_GIT_BAK_SPRAWL_RE = re.compile(r"(?:\.bak(?:[-_.][\w-]+)?|_copy(?:[-_.]\d+)?)(?:\.[^./\\]+)?$", re.I)


def format_bytes(num_bytes: int) -> str:
    """Human-readable IEC/SI-friendly byte formatter for CLI & logs."""
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    val = float(max(0, num_bytes))
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


def _rel_posix(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root).as_posix()
        return rel if rel else "."
    except ValueError:
        return path.as_posix()


def scan_directory(
    root_path: str | os.PathLike[str],
    *,
    max_depth: int = 8,
    max_entries: int = 50000,
    top_n: int = 25,
    large_file_mb: int = 100,
) -> dict[str, Any]:
    """Perform a bounded, symlink-safe directory scan for largest folders & files."""
    t0 = time.monotonic()
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(root_path))))
    if not root.exists():
        raise FileNotFoundError(f"Scan root does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Scan root is not a directory: {root}")

    large_threshold = max(1, large_file_mb) * 1024 * 1024
    folder_sizes: dict[str, int] = defaultdict(int)
    folder_logical_sizes: dict[str, int] = defaultdict(int)
    folder_counts: dict[str, int] = defaultdict(int)
    ext_bytes: dict[str, int] = defaultdict(int)
    ext_counts: dict[str, int] = defaultdict(int)
    all_files: list[dict[str, Any]] = []
    seen_dirs: list[str] = [os.fspath(root)]
    seen_inodes: set[tuple[int, int]] = set()

    scanned_files = 0
    scanned_dirs = 0
    total_bytes = 0
    logical_bytes = 0
    skipped_symlinks = 0
    skipped_hardlinks = 0
    skipped_cloud_placeholders = 0
    skipped_errors = 0
    truncated = False
    root_in_cloud, _ = is_in_cloud_sync_path(root)

    # Iterative DFS stack: (dir_path_str, depth)
    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]
    root_str = os.fspath(root)
    folder_sizes[root_str] = 0
    folder_logical_sizes[root_str] = 0
    folder_counts[root_str] = 0

    while stack:
        current_dir, depth = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    if (scanned_files + scanned_dirs) >= max_entries:
                        truncated = True
                        break
                    entry_path = entry.path
                    try:
                        if entry.is_symlink() or is_reparse_or_symlink(entry_path):
                            skipped_symlinks += 1
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            scanned_dirs += 1
                            seen_dirs.append(entry_path)
                            folder_sizes.setdefault(entry_path, 0)
                            folder_counts.setdefault(entry_path, 0)
                            if depth < max_depth:
                                stack.append((entry_path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if os.name == "nt" and getattr(st, "st_ino", 0) == 0:
                                st = os.lstat(entry_path)
                            if is_cloud_placeholder(entry_path, st, in_cloud_root=root_in_cloud):
                                skipped_cloud_placeholders += 1
                                continue
                            ino = getattr(st, "st_ino", 0)
                            dev = getattr(st, "st_dev", 0)
                            is_dup_hardlink = False
                            if ino and getattr(st, "st_nlink", 1) > 1:
                                inode_key = (dev, ino)
                                if inode_key in seen_inodes:
                                    is_dup_hardlink = True
                                    skipped_hardlinks += 1
                                else:
                                    seen_inodes.add(inode_key)

                            logical_size = int(st.st_size)
                            blocks = getattr(st, "st_blocks", None)
                            alloc_size = min(logical_size, int(blocks) * 512) if (blocks is not None and blocks > 0) else logical_size
                            size = 0 if is_dup_hardlink else alloc_size
                            scanned_files += 1
                            total_bytes += size
                            if not is_dup_hardlink:
                                logical_bytes += logical_size

                            ext = Path(entry.name).suffix.lower() or "(no ext)"
                            ext_bytes[ext] += size
                            ext_counts[ext] += 1

                            # Propagate byte total up ancestor directories to root
                            cur = current_dir
                            while True:
                                folder_sizes[cur] += size
                                if not is_dup_hardlink:
                                    folder_logical_sizes[cur] += logical_size
                                folder_counts[cur] += 1
                                if cur == root_str:
                                    break
                                parent = os.path.dirname(cur)
                                if not parent or parent == cur:
                                    break
                                cur = parent

                            all_files.append(
                                {
                                    "path": entry_path,
                                    "rel_path": _rel_posix(Path(entry_path), root),
                                    "name": entry.name,
                                    "size_bytes": size,
                                    "logical_bytes": logical_size,
                                    "is_sparse": logical_size > alloc_size * 1.5 and logical_size >= 1024 * 1024,
                                    "mtime": int(st.st_mtime),
                                    "ext": ext,
                                }
                            )
                    except OSError:
                        skipped_errors += 1
                        continue
        except OSError:
            skipped_errors += 1
            continue

        if truncated:
            break

    # Build top largest folders (excluding root itself unless it's the only folder)
    folder_rows: list[dict[str, Any]] = []
    for dpath in seen_dirs:
        if dpath == root_str and len(seen_dirs) > 1:
            continue
        prot, prot_reason = is_protected_path(dpath, check_git_root=True)
        folder_rows.append(
            {
                "path": dpath,
                "rel_path": _rel_posix(Path(dpath), root),
                "size_bytes": folder_sizes.get(dpath, 0),
                "logical_bytes": folder_logical_sizes.get(dpath, 0),
                "file_count": folder_counts.get(dpath, 0),
                "protected": prot,
                "protected_reason": prot_reason,
            }
        )
    folder_rows.sort(key=lambda x: (-x["size_bytes"], x["rel_path"]))

    all_files.sort(key=lambda x: (-x["size_bytes"], x["rel_path"]))
    largest_files = []
    for f in all_files[:top_n]:
        prot, prot_reason = is_protected_path(f["path"], check_git_root=False)
        largest_files.append(
            {
                **f,
                "is_large": f["size_bytes"] >= large_threshold,
                "protected": prot,
                "protected_reason": prot_reason,
            }
        )

    large_over_threshold = sum(1 for f in all_files if f["size_bytes"] >= large_threshold)

    extensions = [
        {"ext": ext, "size_bytes": sz, "file_count": ext_counts[ext]}
        for ext, sz in sorted(ext_bytes.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    ]

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "root": root_str,
        "scanned_files": scanned_files,
        "scanned_dirs": scanned_dirs,
        "total_bytes": total_bytes,
        "logical_bytes": logical_bytes,
        "large_file_threshold_bytes": large_threshold,
        "large_files_count": large_over_threshold,
        "skipped_symlinks": skipped_symlinks,
        "skipped_hardlinks": skipped_hardlinks,
        "skipped_cloud_placeholders": skipped_cloud_placeholders,
        "skipped_errors": skipped_errors,
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
        "largest_folders": folder_rows[:top_n],
        "largest_files": largest_files,
        "extension_breakdown": extensions,
    }


def find_duplicates(
    root_path: str | os.PathLike[str],
    *,
    min_size_bytes: int = 1024,
    max_entries: int = 50000,
    max_depth: int = 10,
    sample_size: int = 65536,
) -> dict[str, Any]:
    """Two-stage SHA-256 exact duplicate finder (size -> 64KB head+tail -> full SHA-256)."""
    t0 = time.monotonic()
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(root_path))))
    if not root.exists():
        raise FileNotFoundError(f"Duplicate scan root does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Duplicate scan root is not a directory: {root}")

    by_size: dict[int, list[dict[str, Any]]] = defaultdict(list)
    seen_inodes: set[tuple[int, int]] = set()
    total_files_scanned = 0
    skipped_hardlinks = 0
    skipped_cloud_placeholders = 0
    skipped_errors = 0
    truncated = False
    root_in_cloud, _ = is_in_cloud_sync_path(root)

    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]
    while stack:
        current_dir, depth = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                entries = list(it)
        except OSError:
            skipped_errors += 1
            continue

        for entry in entries:
            if total_files_scanned >= max_entries:
                truncated = True
                break
            epath = entry.path
            try:
                if entry.is_symlink() or is_reparse_or_symlink(epath):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    # Do not descend into .git internals during duplicate scanning
                    if entry.name.lower() == ".git":
                        continue
                    if depth < max_depth:
                        stack.append((epath, depth + 1))
                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    if os.name == "nt" and getattr(st, "st_ino", 0) == 0:
                        st = os.lstat(epath)
                    if is_cloud_placeholder(epath, st, in_cloud_root=root_in_cloud):
                        skipped_cloud_placeholders += 1
                        continue
                    ino = getattr(st, "st_ino", 0)
                    dev = getattr(st, "st_dev", 0)
                    if ino and getattr(st, "st_nlink", 1) > 1:
                        inode_key = (dev, ino)
                        if inode_key in seen_inodes:
                            skipped_hardlinks += 1
                            continue
                        seen_inodes.add(inode_key)
                    total_files_scanned += 1
                    if st.st_size < min_size_bytes:
                        continue
                    prot, prot_reason = is_protected_path(epath, check_git_root=False)
                    by_size[st.st_size].append(
                        {
                            "path": epath,
                            "rel_path": _rel_posix(Path(epath), root),
                            "size_bytes": st.st_size,
                            "mtime": int(st.st_mtime),
                            "protected": prot,
                            "protected_reason": prot_reason,
                        }
                    )
            except OSError:
                skipped_errors += 1
                continue
        if truncated:
            break

    # Stage 0 -> Stage 1: filter size groups with >= 2 files, then compute 64KB head+tail partial hash
    size_candidate_files = [files for files in by_size.values() if len(files) >= 2]
    size_candidates_count = sum(len(g) for g in size_candidate_files)

    by_partial: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for group in size_candidate_files:
        for item in group:
            try:
                phash = partial_hash_file(item["path"], sample_size=sample_size)
                by_partial[(item["size_bytes"], phash)].append(item)
            except OSError:
                skipped_errors += 1

    # Stage 1 -> Stage 2: compute full SHA-256 only for partial-hash collisions
    partial_candidate_groups = [files for files in by_partial.values() if len(files) >= 2]
    partial_candidates_count = sum(len(g) for g in partial_candidate_groups)

    by_full_hash: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    full_hash_computed = 0
    for group in partial_candidate_groups:
        for item in group:
            try:
                digest = sha256_file(item["path"])
                full_hash_computed += 1
                by_full_hash[(item["size_bytes"], digest)].append(item)
            except OSError:
                skipped_errors += 1

    confirmed_groups: list[dict[str, Any]] = []
    reclaimable_files = 0
    reclaimable_bytes = 0

    for (size_bytes, digest), items in by_full_hash.items():
        if len(items) < 2:
            continue
        # Keep rule: prefer protected files first, then shortest path, then newest mtime, then lexical path
        ordered = sorted(
            items,
            key=lambda x: (
                0 if x["protected"] else 1,
                len(x["rel_path"]),
                -x["mtime"],
                x["rel_path"],
            ),
        )
        keep_item = ordered[0]
        copies_out: list[dict[str, Any]] = []
        group_reclaimable = 0
        for idx, item in enumerate(ordered):
            is_keep = idx == 0 or item["protected"]
            if not is_keep:
                reclaimable_files += 1
                reclaimable_bytes += size_bytes
                group_reclaimable += size_bytes
            copies_out.append(
                {
                    **item,
                    "role": "keep" if is_keep else "duplicate",
                    "can_trash": not is_keep,
                }
            )
        confirmed_groups.append(
            {
                "sha256": digest,
                "size_bytes": size_bytes,
                "count": len(ordered),
                "reclaimable_bytes": group_reclaimable,
                "keep_path": keep_item["path"],
                "files": copies_out,
            }
        )

    confirmed_groups.sort(key=lambda g: (-g["reclaimable_bytes"], -g["size_bytes"], g["sha256"]))
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "root": os.fspath(root),
        "min_size_bytes": min_size_bytes,
        "truncated": truncated,
        "skipped_hardlinks": skipped_hardlinks,
        "skipped_cloud_placeholders": skipped_cloud_placeholders,
        "skipped_errors": skipped_errors,
        "elapsed_ms": elapsed_ms,
        "stage_stats": {
            "total_files_scanned": total_files_scanned,
            "size_candidates": size_candidates_count,
            "partial_hash_candidates": partial_candidates_count,
            "full_hash_computed": full_hash_computed,
            "confirmed_groups": len(confirmed_groups),
            "reclaimable_files": reclaimable_files,
            "reclaimable_bytes": reclaimable_bytes,
        },
        "groups": confirmed_groups,
    }


def analyze_cleanup(
    root_path: str | os.PathLike[str],
    *,
    duplicate_result: dict[str, Any] | None = None,
    stale_days: int = 90,
    amber_days: int = 180,
    large_amber_mb: int = 500,
    installer_age_days: int = 14,
    max_depth: int = 8,
    max_entries: int = 50000,
) -> dict[str, Any]:
    """Classify cleanup candidates into Green (Safe), Amber (Review), and Red (Locked)."""
    t0 = time.monotonic()
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(root_path))))
    if not root.exists():
        raise FileNotFoundError(f"Cleanup root does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Cleanup root is not a directory: {root}")

    now = time.time()
    stale_cutoff = now - stale_days * 86400
    amber_cutoff = now - amber_days * 86400
    installer_cutoff = now - installer_age_days * 86400
    large_amber_bytes = max(1, large_amber_mb) * 1024 * 1024

    items: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    def _add_item(
        *,
        path: str,
        tier: str,
        category: str,
        size_bytes: int,
        reason: str,
        action_hint: str,
        sha256: str = "",
        is_dir: bool = False,
        locked: bool = False,
    ) -> None:
        if path in seen_paths:
            return
        seen_paths.add(path)
        items.append(
            {
                "path": path,
                "rel_path": _rel_posix(Path(path), root),
                "tier": tier,  # green | amber | red
                "category": category,
                "size_bytes": size_bytes,
                "reason": reason,
                "action_hint": action_hint,
                "sha256": sha256,
                "is_dir": is_dir,
                "locked": locked,
                "auto_selected": tier == "green" and not locked,
            }
        )

    # 1. Include exact SHA-256 duplicates as Green (reclaimable copies only)
    if duplicate_result is None:
        duplicate_result = find_duplicates(root, max_depth=max_depth, max_entries=max_entries)

    for grp in duplicate_result.get("groups", []):
        keep_rel = _rel_posix(Path(grp["keep_path"]), root)
        for f in grp["files"]:
            if f["role"] == "duplicate" and f["can_trash"]:
                _add_item(
                    path=f["path"],
                    tier="green",
                    category="exact_duplicate",
                    size_bytes=f["size_bytes"],
                    reason=f"Exact SHA-256 duplicate of '{keep_rel}'.",
                    action_hint="Move duplicate copy to OS Trash (primary copy stays untouched).",
                    sha256=grp["sha256"],
                    is_dir=False,
                    locked=False,
                )

    # 2. Walk directory tree for caches, installers, empty dirs, large stale media/archives, and Red protected items
    entries_seen = 0
    skipped_cloud_placeholders = 0
    root_in_cloud, _ = is_in_cloud_sync_path(root)
    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]

    def _dir_size(target: str) -> int:
        nonlocal skipped_cloud_placeholders
        total = 0
        for r, _d, files in os.walk(target, followlinks=False):
            for fn in files:
                fp = os.path.join(r, fn)
                try:
                    if not os.path.islink(fp):
                        fst = os.lstat(fp)
                        if is_cloud_placeholder(fp, fst, in_cloud_root=root_in_cloud):
                            skipped_cloud_placeholders += 1
                            continue
                        total += fst.st_size
                except OSError:
                    pass
        return total

    while stack:
        current_dir, depth = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                entries = list(it)
        except OSError:
            continue

        # Check if directory itself is empty (excluding root)
        if not entries and current_dir != os.fspath(root):
            prot, prot_reason = is_protected_path(current_dir, check_git_root=True)
            if prot:
                _add_item(
                    path=current_dir,
                    tier="red",
                    category="protected_path",
                    size_bytes=0,
                    reason=prot_reason,
                    action_hint="Locked by DingSlim safety rules.",
                    is_dir=True,
                    locked=True,
                )
            else:
                _add_item(
                    path=current_dir,
                    tier="green",
                    category="empty_folder",
                    size_bytes=0,
                    reason="Empty folder with zero files inside.",
                    action_hint="Safe to move to OS Trash.",
                    is_dir=True,
                    locked=False,
                )
            continue

        for entry in entries:
            if entries_seen >= max_entries:
                break
            entries_seen += 1
            epath = entry.path
            ename = entry.name
            elow = ename.lower()
            eposix_low = epath.replace("\\", "/").lower()

            try:
                if entry.is_symlink() or is_reparse_or_symlink(epath):
                    continue

                if entry.is_dir(follow_symlinks=False):
                    # Check protected paths & active Git repo roots -> Red (Locked)
                    prot, prot_reason = is_protected_path(epath, check_git_root=True)
                    if prot:
                        _add_item(
                            path=epath,
                            tier="red",
                            category="protected_repo" if ".git" in prot_reason.lower() else "protected_path",
                            size_bytes=0,
                            reason=prot_reason,
                            action_hint="Never auto-selected. Protected by DingSlim.",
                            is_dir=True,
                            locked=True,
                        )
                        continue

                    # Safe build/package caches -> Green (don't descend into already-classified cache dir)
                    st = entry.stat(follow_symlinks=False)
                    root_posix_low = root.as_posix().lower()
                    frag_hit = any(
                        frag in eposix_low and frag not in root_posix_low
                        for frag in _CACHE_PATH_FRAGMENTS
                    )
                    if elow in _CACHE_DIR_NAMES or frag_hit:
                        sz = _dir_size(epath)
                        _add_item(
                            path=epath,
                            tier="green",
                            category="build_cache",
                            size_bytes=sz,
                            reason=f"Regenerable build/package cache folder ({ename}).",
                            action_hint="Safe to move to OS Trash; tools regenerate it automatically.",
                            is_dir=True,
                            locked=False,
                        )
                        continue

                    if elow == "node_modules" and st.st_mtime < stale_cutoff:
                        sz = _dir_size(epath)
                        _add_item(
                            path=epath,
                            tier="green",
                            category="stale_node_modules",
                            size_bytes=sz,
                            reason=f"Untouched node_modules folder (> {stale_days} days old).",
                            action_hint="Safe to move to OS Trash; restore anytime with npm/pnpm install.",
                            is_dir=True,
                            locked=False,
                        )
                        continue

                    if elow in _PYTHON_VENV_DIRS and st.st_mtime < stale_cutoff:
                        sz = _dir_size(epath)
                        _add_item(
                            path=epath,
                            tier="green",
                            category="stale_python_venv",
                            size_bytes=sz,
                            reason=f"Untouched Python virtual environment ({ename}, > {stale_days} days old).",
                            action_hint="Safe to move to OS Trash; recreate cleanly via uv/pip.",
                            is_dir=True,
                            locked=False,
                        )
                        continue

                    if depth < max_depth:
                        stack.append((epath, depth + 1))

                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    if os.name == "nt" and getattr(st, "st_ino", 0) == 0:
                        st = os.lstat(epath)
                    if is_cloud_placeholder(epath, st, in_cloud_root=root_in_cloud):
                        skipped_cloud_placeholders += 1
                        continue
                    size = st.st_size
                    ext = Path(ename).suffix.lower()

                    prot, prot_reason = is_protected_path(epath, check_git_root=False)
                    if prot:
                        _add_item(
                            path=epath,
                            tier="red",
                            category="protected_file",
                            size_bytes=size,
                            reason=prot_reason,
                            action_hint="Locked credential, key, or system file.",
                            is_dir=False,
                            locked=True,
                        )
                        continue

                    if elow in _JUNK_META_FILES:
                        _add_item(
                            path=epath,
                            tier="green",
                            category="os_metadata",
                            size_bytes=size,
                            reason=f"OS folder thumbnail/view metadata ({ename}).",
                            action_hint="Safe to move to OS Trash.",
                            is_dir=False,
                            locked=False,
                        )
                        continue

                    if _GIT_BAK_SPRAWL_RE.search(elow) and (
                        (Path(current_dir) / ".git").exists() or (root / ".git").exists()
                    ):
                        _add_item(
                            path=epath,
                            tier="green",
                            category="git_bak_sprawl",
                            size_bytes=size,
                            reason=f"Backup copy sprawl ({ename}) inside a Git repository.",
                            action_hint="Git tracks history; move redundant .bak/*_copy file to OS Trash.",
                            is_dir=False,
                            locked=False,
                        )
                        continue

                    if ext in _INSTALLER_EXTS and (
                        st.st_mtime < installer_cutoff or "/downloads/" in eposix_low or "/installers/" in eposix_low
                    ):
                        _add_item(
                            path=epath,
                            tier="green",
                            category="old_installer",
                            size_bytes=size,
                            reason=f"Installer package ({ext}) that can usually be trashed after installation.",
                            action_hint="Verify app is installed, then move installer to OS Trash.",
                            is_dir=False,
                            locked=False,
                        )
                        continue

                    if ext in _MEDIA_ARCHIVE_EXTS and (
                        size >= large_amber_bytes or (st.st_mtime < amber_cutoff and size >= 10 * 1024 * 1024)
                    ):
                        _add_item(
                            path=epath,
                            tier="amber",
                            category="large_stale_media_or_archive",
                            size_bytes=size,
                            reason=f"Large/older media or archive ({ext}, {format_bytes(size)}). Review before trashing or moving.",
                            action_hint="Consider moving to D: or an external SSD instead of deleting.",
                            is_dir=False,
                            locked=False,
                        )
                        continue
            except OSError:
                continue

    tier_order = {"green": 0, "amber": 1, "red": 2}
    items.sort(key=lambda x: (tier_order.get(x["tier"], 9), -x["size_bytes"], x["rel_path"]))

    summary = {
        "green_count": sum(1 for i in items if i["tier"] == "green"),
        "green_bytes": sum(i["size_bytes"] for i in items if i["tier"] == "green"),
        "amber_count": sum(1 for i in items if i["tier"] == "amber"),
        "amber_bytes": sum(i["size_bytes"] for i in items if i["tier"] == "amber"),
        "red_count": sum(1 for i in items if i["tier"] == "red"),
        "red_bytes": sum(i["size_bytes"] for i in items if i["tier"] == "red"),
    }

    return {
        "root": os.fspath(root),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "skipped_cloud_placeholders": skipped_cloud_placeholders,
        "summary": summary,
        "items": items,
    }


def _safe_dir_size_no_hydrate(target: Path, *, in_cloud: bool = False, max_files: int = 20000) -> tuple[int, int]:
    """Compute local allocated disk bytes of a directory without hydrating cloud placeholders."""
    alloc_b, _logical_b, skipped = _safe_dir_usage_no_hydrate(target, in_cloud=in_cloud, max_files=max_files)
    return alloc_b, skipped


def _safe_dir_usage_no_hydrate(
    target: Path, *, in_cloud: bool = False, max_files: int = 20000
) -> tuple[int, int, int]:
    """Return (allocated_bytes, logical_bytes, skipped_placeholders) with hardlink inode dedup & sparse awareness."""
    allocated = 0
    logical = 0
    skipped_placeholders = 0
    seen_inodes: set[tuple[int, int]] = set()
    seen = 0
    for r, _dirs, files in os.walk(target, followlinks=False):
        for fn in files:
            seen += 1
            if seen > max_files:
                return allocated, logical, skipped_placeholders
            fp = os.path.join(r, fn)
            try:
                if os.path.islink(fp):
                    continue
                st = os.lstat(fp)
                if is_cloud_placeholder(fp, st, in_cloud_root=in_cloud):
                    skipped_placeholders += 1
                    continue
                ino = getattr(st, "st_ino", 0)
                dev = getattr(st, "st_dev", 0)
                if ino and getattr(st, "st_nlink", 1) > 1:
                    key = (dev, ino)
                    if key in seen_inodes:
                        continue
                    seen_inodes.add(key)
                sz = int(st.st_size)
                logical += sz
                blocks = getattr(st, "st_blocks", None)
                if blocks is not None and blocks > 0:
                    allocated += min(sz, int(blocks) * 512)
                else:
                    allocated += sz
            except OSError:
                pass
    return allocated, logical, skipped_placeholders


def detect_apfs_local_snapshots() -> list[str]:
    """Read-only check for macOS APFS local Time Machine snapshots that can hide free space."""
    if sys.platform != "darwin":
        return []
    try:
        proc = subprocess.run(
            ["tmutil", "listlocalsnapshots", "/"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("com.apple.TimeMachine.")]
    except (OSError, subprocess.SubprocessError):
        return []


def audit_ai_bloat(
    *,
    home: str | os.PathLike[str] | None = None,
    workspace_roots: list[str] | tuple[str, ...] | None = None,
    stale_days: int = 60,
    max_items: int = 50,
) -> dict[str, Any]:
    """Read-only Dry-Run audit of AI-era disk bloat (sparse-aware physical bytes, macOS/Windows/Linux)."""
    t0 = time.monotonic()
    base_home = Path(home).expanduser() if home is not None else Path.home()
    findings: list[dict[str, Any]] = []
    skipped_placeholders = 0

    hotspots: list[tuple[str, str, str, str, str]] = [
        # Cross-platform AI models & caches
        (".ollama/models", "ai_model_weights", "amber", "migrate_to_external", "Local Ollama LLM weights on boot SSD."),
        (".cache/huggingface/hub", "ai_model_weights", "amber", "migrate_to_external", "HuggingFace model hub cache."),
        (".cache/huggingface/tmp", "ai_cache_tmp", "green", "trash_in_webui", "Temporary HuggingFace download staging."),
        (".lmstudio/models", "ai_model_weights", "amber", "migrate_to_external", "LM Studio local model weights."),
        (".cache/lm-studio", "ai_cache_tmp", "green", "trash_in_webui", "LM Studio cache folder."),
        (".cache/uv", "pkg_cache", "green", "trash_in_webui", "Regenerable uv Python package cache."),
        (".cache/pip", "pkg_cache", "green", "trash_in_webui", "Regenerable pip wheel/http cache."),
        (".cache/ms-playwright", "browser_cache", "green", "trash_in_webui", "Regenerable Playwright browser binaries."),
        (".pnpm-store", "pkg_cache", "amber", "trash_in_webui", "Global pnpm content-addressable store (prune via `pnpm store prune`)."),
        (".npm/_cacache", "pkg_cache", "green", "trash_in_webui", "Regenerable npm package cache."),
        (".cargo/registry/cache", "pkg_cache", "green", "trash_in_webui", "Regenerable Cargo crate download cache."),
        # macOS hotspots
        ("Library/Caches/pip", "pkg_cache", "green", "trash_in_webui", "Regenerable macOS pip cache."),
        ("Library/Developer/Xcode/DerivedData", "build_cache", "green", "trash_in_webui", "Regenerable Xcode DerivedData build cache."),
        ("Library/Developer/Xcode/Archives", "cold_archive", "amber", "migrate_to_external", "Historical Xcode build archives."),
        ("Library/Containers/com.docker.docker/Data/vms", "vm_disk_image", "amber", "migrate_to_external", "Docker Desktop VM disk image storage."),
        (".colima", "vm_disk_image", "amber", "migrate_to_external", "Colima container VM disk storage."),
        (".orbstack/data", "vm_disk_image", "amber", "migrate_to_external", "OrbStack container/VM disk storage."),
        # Windows hotspots
        ("AppData/Local/pip/cache", "pkg_cache", "green", "trash_in_webui", "Regenerable Windows pip cache."),
        ("AppData/Local/uv/cache", "pkg_cache", "green", "trash_in_webui", "Regenerable Windows uv cache."),
        ("AppData/Local/ms-playwright", "browser_cache", "green", "trash_in_webui", "Regenerable Windows Playwright browser binaries."),
        ("AppData/Roaming/npm-cache", "pkg_cache", "green", "trash_in_webui", "Regenerable Windows npm cache."),
        ("AppData/Local/Docker/wsl/disk", "vm_disk_image", "amber", "migrate_to_external", "Docker Desktop WSL2 virtual disk image."),
    ]

    for rel, category, tier, action, reason in hotspots:
        cand = base_home / rel
        if not cand.exists() or is_reparse_or_symlink(cand):
            continue
        alloc_b, logical_b, sk = _safe_dir_usage_no_hydrate(cand, in_cloud=False)
        skipped_placeholders += sk
        if alloc_b < 4096 and logical_b < 4096:
            continue
        alloc_mb = round(alloc_b / (1024 * 1024), 1)
        logical_mb = round(logical_b / (1024 * 1024), 1)
        note = reason
        if logical_b > alloc_b * 1.5 and logical_mb >= 100.0:
            note = f"{reason} (actual on-disk: {alloc_mb} MB; sparse logical cap: {logical_mb} MB)."
        findings.append(
            {
                "path": os.fspath(cand),
                "category": category,
                "tier": tier,
                "size_mb": alloc_mb,
                "size_bytes": alloc_b,
                "logical_mb": logical_mb,
                "logical_bytes": logical_b,
                "reason": note,
                "suggested_action": action,
            }
        )

    now = time.time()
    cutoff = now - stale_days * 86400
    for wroot in workspace_roots or ():
        wp = Path(os.path.expanduser(str(wroot)))
        if not wp.is_dir():
            continue
        stack: list[tuple[str, int]] = [(os.fspath(wp), 0)]
        while stack and len(findings) < max_items * 2:
            cur, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue
            has_git = (Path(cur) / ".git").exists()
            for entry in entries:
                epath = entry.path
                elow = entry.name.lower()
                try:
                    if entry.is_symlink() or is_reparse_or_symlink(epath):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if elow == ".git":
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if elow in _PYTHON_VENV_DIRS and st.st_mtime < cutoff:
                            sz, sk = _safe_dir_size_no_hydrate(Path(epath))
                            skipped_placeholders += sk
                            findings.append(
                                {
                                    "path": epath,
                                    "category": "stale_python_venv",
                                    "tier": "green",
                                    "size_mb": round(sz / (1024 * 1024), 1),
                                    "size_bytes": sz,
                                    "reason": f"Stale Python virtualenv ({entry.name}, >{stale_days}d untouched).",
                                    "suggested_action": "trash_in_webui",
                                }
                            )
                            continue
                        if elow == "node_modules" and st.st_mtime < cutoff:
                            sz, sk = _safe_dir_size_no_hydrate(Path(epath))
                            skipped_placeholders += sk
                            findings.append(
                                {
                                    "path": epath,
                                    "category": "stale_node_modules",
                                    "tier": "green",
                                    "size_mb": round(sz / (1024 * 1024), 1),
                                    "size_bytes": sz,
                                    "reason": f"Stale node_modules (>{stale_days}d untouched).",
                                    "suggested_action": "trash_in_webui",
                                }
                            )
                            continue
                        if depth < 4:
                            stack.append((epath, depth + 1))
                    elif entry.is_file(follow_symlinks=False) and has_git and _GIT_BAK_SPRAWL_RE.search(elow):
                        st = entry.stat(follow_symlinks=False)
                        if is_cloud_placeholder(epath, st):
                            skipped_placeholders += 1
                            continue
                        findings.append(
                            {
                                "path": epath,
                                "category": "git_bak_sprawl",
                                "tier": "green",
                                "size_mb": round(st.st_size / (1024 * 1024), 2),
                                "size_bytes": st.st_size,
                                "reason": f"Redundant backup file '{entry.name}' inside a Git repo.",
                                "suggested_action": "trash_in_webui",
                            }
                        )
                except OSError:
                    continue

    findings.sort(key=lambda x: (-x["size_bytes"], x["path"]))
    trimmed = findings[:max_items]
    green_mb = round(sum(x["size_bytes"] for x in trimmed if x["tier"] == "green") / (1024 * 1024), 1)
    amber_mb = round(sum(x["size_bytes"] for x in trimmed if x["tier"] == "amber") / (1024 * 1024), 1)
    total_mb = round(sum(x["size_bytes"] for x in trimmed) / (1024 * 1024), 1)

    apfs_snapshots = detect_apfs_local_snapshots() if home is None else []

    return {
        "dry_run": True,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "skipped_cloud_placeholders": skipped_placeholders,
        "apfs_local_snapshots": apfs_snapshots,
        "summary": {
            "reclaimable_green_mb": green_mb,
            "review_amber_mb": amber_mb,
            "ai_bloat_mb": total_mb,
            "finding_count": len(trimmed),
            "apfs_snapshot_count": len(apfs_snapshots),
        },
        "findings": trimmed,
    }


def audit_cloud_misplacements(
    cloud_roots: list[str] | tuple[str, ...] | list[dict[str, str]] | None = None,
    *,
    max_depth: int = 5,
    max_entries: int = 25000,
    max_items: int = 50,
) -> dict[str, Any]:
    """Read-only Dry-Run audit detecting forbidden dev artifacts inside cloud-synced folders.

    Strictly skips dataless cloud placeholders (never triggers hydration downloads).
    """
    t0 = time.monotonic()
    roots_info: list[dict[str, str]] = []
    if cloud_roots is None:
        roots_info = detect_cloud_roots()
    else:
        for item in cloud_roots:
            if isinstance(item, dict):
                p = os.path.expanduser(str(item.get("path", "")))
                prov = str(item.get("provider", "cloud_sync"))
            else:
                p = os.path.expanduser(str(item))
                _, prov = is_in_cloud_sync_path(p)
                prov = prov or "cloud_sync"
            if p and Path(p).is_dir():
                roots_info.append({"provider": prov, "path": os.path.abspath(p)})

    findings: list[dict[str, Any]] = []
    skipped_placeholders = 0
    entries_seen = 0
    truncated = False

    for rinfo in roots_info:
        root_path = rinfo["path"]
        provider = rinfo["provider"]
        stack: list[tuple[str, int]] = [(root_path, 0)]

        while stack:
            if entries_seen >= max_entries:
                truncated = True
                break
            cur, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue

            for entry in entries:
                if entries_seen >= max_entries:
                    truncated = True
                    break
                entries_seen += 1
                epath = entry.path
                ename = entry.name
                elow = ename.lower()

                try:
                    if entry.is_symlink() or is_reparse_or_symlink(epath):
                        continue

                    if entry.is_dir(follow_symlinks=False):
                        if elow == ".git":
                            sz, sk = _safe_dir_size_no_hydrate(Path(epath), in_cloud=True, max_files=5000)
                            skipped_placeholders += sk
                            findings.append(
                                {
                                    "path": cur,
                                    "provider": provider,
                                    "category": "cloud_git_repo",
                                    "tier": "red",
                                    "size_mb": round(sz / (1024 * 1024), 1),
                                    "size_bytes": sz,
                                    "reason": f"Active Git repository (.git) inside {provider}; cloud sync causes ref/index.lock corruption.",
                                    "suggested_action": "move_out_of_cloud",
                                }
                            )
                            continue

                        if elow in _CLOUD_DEV_BLOAT_DIRS:
                            sz, sk = _safe_dir_size_no_hydrate(Path(epath), in_cloud=True, max_files=5000)
                            skipped_placeholders += sk
                            findings.append(
                                {
                                    "path": epath,
                                    "provider": provider,
                                    "category": "cloud_dev_bloat",
                                    "tier": "amber",
                                    "size_mb": round(sz / (1024 * 1024), 1),
                                    "size_bytes": sz,
                                    "reason": f"Dev dependency/build directory '{ename}' inside {provider} causes fileproviderd/sync loops.",
                                    "suggested_action": "move_out_of_cloud",
                                }
                            )
                            continue

                        if depth < max_depth:
                            stack.append((epath, depth + 1))

                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        if is_cloud_placeholder(epath, st, in_cloud_root=True):
                            skipped_placeholders += 1
                            continue
                        size_b = st.st_size
                        ext = Path(ename).suffix.lower()

                        if any(elow.endswith(suf) for suf in _CLOUD_SQLITE_SUFFIXES):
                            findings.append(
                                {
                                    "path": epath,
                                    "provider": provider,
                                    "category": "cloud_active_sqlite",
                                    "tier": "red",
                                    "size_mb": round(size_b / (1024 * 1024), 2),
                                    "size_bytes": size_b,
                                    "reason": f"Active SQLite WAL/SHM sidecar '{ename}' inside {provider}; risks SQLITE_CORRUPT.",
                                    "suggested_action": "move_out_of_cloud",
                                }
                            )
                            continue

                        if ext in _CLOUD_BULK_BINARY_EXTS or elow == "docker.raw":
                            findings.append(
                                {
                                    "path": epath,
                                    "provider": provider,
                                    "category": "cloud_bulk_binary",
                                    "tier": "amber",
                                    "size_mb": round(size_b / (1024 * 1024), 1),
                                    "size_bytes": size_b,
                                    "reason": f"Large model/VM binary '{ename}' inside {provider}; move to external SSD.",
                                    "suggested_action": "migrate_to_external",
                                }
                            )
                            continue
                except OSError:
                    continue

    tier_order = {"red": 0, "amber": 1, "green": 2}
    findings.sort(key=lambda x: (tier_order.get(x["tier"], 9), -x["size_bytes"], x["path"]))
    trimmed = findings[:max_items]
    total_mb = round(sum(x["size_bytes"] for x in trimmed) / (1024 * 1024), 1)

    return {
        "dry_run": True,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "cloud_roots": roots_info,
        "truncated": truncated,
        "skipped_cloud_placeholders": skipped_placeholders,
        "summary": {
            "cloud_misplacement_count": len(trimmed),
            "red_count": sum(1 for x in trimmed if x["tier"] == "red"),
            "amber_count": sum(1 for x in trimmed if x["tier"] == "amber"),
            "total_mb": total_mb,
        },
        "findings": trimmed,
    }


def advise_volumes(volumes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Analyze mounted volumes and generate C-to-D / external SSD migration advice."""
    vols = list_volumes() if volumes is None else list(volumes)
    enriched: list[dict[str, Any]] = []
    pressured: list[dict[str, Any]] = []
    targets: list[dict[str, Any]] = []

    for v in vols:
        used_pct = float(v.get("used_pct", 0.0))
        if used_pct >= 90.0:
            health = "critical"
        elif used_pct >= 80.0:
            health = "warning"
        else:
            health = "healthy"
        row = {**v, "health": health}
        enriched.append(row)
        if used_pct >= 80.0:
            pressured.append(row)
        elif used_pct < 75.0 and int(v.get("free_bytes", 0)) > 0:
            targets.append(row)

    targets.sort(key=lambda x: -int(x.get("free_bytes", 0)))

    # Platform-aware migration presets
    is_win = sys.platform == "win32" or any(str(v.get("mount", "")).endswith(":\\") for v in enriched)
    home = Path.home()
    if is_win:
        presets = [
            {"id": "downloads", "label": "Downloads", "rel": "Downloads", "recommended_link": "junction"},
            {"id": "documents", "label": "Documents", "rel": "Documents", "recommended_link": "junction"},
            {"id": "videos", "label": "Videos", "rel": "Videos", "recommended_link": "junction"},
            {"id": "pictures", "label": "Pictures", "rel": "Pictures", "recommended_link": "junction"},
            {"id": "ollama", "label": "Ollama Models", "rel": ".ollama/models", "recommended_link": "junction"},
        ]
    else:
        presets = [
            {"id": "downloads", "label": "Downloads", "rel": "Downloads", "recommended_link": "symlink"},
            {"id": "movies", "label": "Movies", "rel": "Movies", "recommended_link": "symlink"},
            {"id": "ollama", "label": "Ollama Models", "rel": ".ollama/models", "recommended_link": "symlink"},
            {"id": "hf_cache", "label": "HuggingFace Cache", "rel": ".cache/huggingface", "recommended_link": "symlink"},
            {
                "id": "xcode_archives",
                "label": "Xcode Archives",
                "rel": "Library/Developer/Xcode/Archives",
                "recommended_link": "symlink",
            },
        ]

    resolved_presets = []
    for preset in presets:
        candidate = home / preset["rel"]
        resolved_presets.append(
            {
                **preset,
                "path": os.fspath(candidate),
                "exists": candidate.exists(),
            }
        )

    recommendation = None
    if pressured and targets:
        src_v = pressured[0]
        dst_v = targets[0]
        recommendation = {
            "needed": True,
            "source_mount": src_v["mount"],
            "source_used_pct": src_v["used_pct"],
            "target_mount": dst_v["mount"],
            "target_free_bytes": dst_v["free_bytes"],
            "message": (
                f"{src_v['mount']} is at {src_v['used_pct']}% capacity while "
                f"{dst_v['mount']} has {format_bytes(int(dst_v['free_bytes']))} free. "
                "Consider migrating large folders with SHA-256 verification and 1-click Undo."
            ),
        }
    elif pressured:
        src_v = pressured[0]
        recommendation = {
            "needed": True,
            "source_mount": src_v["mount"],
            "source_used_pct": src_v["used_pct"],
            "target_mount": "",
            "target_free_bytes": 0,
            "message": (
                f"{src_v['mount']} is at {src_v['used_pct']}% capacity. "
                "Connect an external SSD or run Disk Checkup to reclaim Green cache/duplicate space."
            ),
        }
    else:
        recommendation = {
            "needed": False,
            "source_mount": "",
            "source_used_pct": 0.0,
            "target_mount": targets[0]["mount"] if targets else "",
            "target_free_bytes": int(targets[0]["free_bytes"]) if targets else 0,
            "message": "All mounted volumes currently have healthy free headroom (< 80% used).",
        }

    return {
        "volumes": enriched,
        "recommendation": recommendation,
        "presets": resolved_presets,
    }
