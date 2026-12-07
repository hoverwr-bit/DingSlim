"""Disk Doctor scanner, two-stage SHA-256 duplicate finder, traffic-light advisor, and volume headroom advisor."""

from __future__ import annotations

import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .safety import (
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
    folder_counts: dict[str, int] = defaultdict(int)
    ext_bytes: dict[str, int] = defaultdict(int)
    ext_counts: dict[str, int] = defaultdict(int)
    all_files: list[dict[str, Any]] = []
    seen_dirs: list[str] = [os.fspath(root)]

    scanned_files = 0
    scanned_dirs = 0
    total_bytes = 0
    skipped_symlinks = 0
    skipped_errors = 0
    truncated = False

    # Iterative DFS stack: (dir_path_str, depth)
    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]
    root_str = os.fspath(root)
    folder_sizes[root_str] = 0
    folder_counts[root_str] = 0

    while stack:
        current_dir, depth = stack.pop()
        try:
            with os.scandir(current_dir) as it:
                entries = list(it)
        except OSError:
            skipped_errors += 1
            continue

        for entry in entries:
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
                    size = st.st_size
                    scanned_files += 1
                    total_bytes += size

                    ext = Path(entry.name).suffix.lower() or "(no ext)"
                    ext_bytes[ext] += size
                    ext_counts[ext] += 1

                    # Propagate byte total up ancestor directories to root
                    cur = current_dir
                    while True:
                        folder_sizes[cur] += size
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
                            "mtime": int(st.st_mtime),
                            "ext": ext,
                        }
                    )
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
        "large_file_threshold_bytes": large_threshold,
        "large_files_count": large_over_threshold,
        "skipped_symlinks": skipped_symlinks,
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
    total_files_scanned = 0
    skipped_errors = 0
    truncated = False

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
                    total_files_scanned += 1
                    st = entry.stat(follow_symlinks=False)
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
    stack: list[tuple[str, int]] = [(os.fspath(root), 0)]

    def _dir_size(target: str) -> int:
        total = 0
        for r, _d, files in os.walk(target, followlinks=False):
            for fn in files:
                fp = os.path.join(r, fn)
                try:
                    if not os.path.islink(fp):
                        total += os.stat(fp).st_size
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
                    if elow in _CACHE_DIR_NAMES or any(frag in eposix_low for frag in _CACHE_PATH_FRAGMENTS):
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

                    if depth < max_depth:
                        stack.append((epath, depth + 1))

                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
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
        "summary": summary,
        "items": items,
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
