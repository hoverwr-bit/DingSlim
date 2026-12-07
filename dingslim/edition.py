#!/usr/bin/env python3
"""DingSlim 3-level editions: community (Simple Free / MIT), pro (DS2 / DK2), team (DS2 ed=team / DK2).

Community is the public MIT edition (Disk Doctor, Duplicate Finder, Traffic-Light Advice, Dry-Run Plan).
Pro unlocks Safe Mover execution, 1-Click Undo Ledger, Batch Duplicate Trash, macOS App & Scheduled Watch.
Team unlocks Team Cleanup Policy, Team Audit Report, and Multi-Host Migration Presets.
"""

from __future__ import annotations

from typing import Any

# PRO-BEGIN
from . import license as _license
# PRO-END

EDITIONS = ("community", "pro", "team")

# In private local development this remains False so internal workflows & tests run freely.
# The commercial Pro-Global export flips this to True to enforce signed DS2/DK2 keys at runtime.
ENFORCE_PRO_LICENSE = False  # PRO-GLOBAL-REPLACE: ENFORCE_PRO_LICENSE = True

# feature -> minimum edition
FEATURE_MIN: dict[str, str] = {
    # Community (Simple Free / MIT)
    "disk_scan": "community",
    "duplicate_finder": "community",
    "traffic_light_advice": "community",
    "migration_plan": "community",
    "safe_trash_single": "community",
    # Pro (One-Time DS2 / DingKit Bundle DK2 Ed25519)
    "safe_mover_execute": "pro",
    "undo_ledger": "pro",
    "batch_dedup_trash": "pro",
    "macos_app": "pro",
    "scheduled_disk_watch": "pro",
    # Team (DS2 ed=team / DingKit Bundle DK2 Ed25519)
    "team_cleanup_policy": "team",
    "team_audit_report": "team",
    "multi_host_migration_preset": "team",
}

_RANK = {name: i for i, name in enumerate(EDITIONS)}


class EditionError(Exception):
    """Raised when a requested feature requires a higher DingSlim edition (Pro or Team)."""

    def __init__(self, message: str, feature: str = "", minimum: str = "pro") -> None:
        super().__init__(message)
        self.message = message
        self.feature = feature
        self.minimum = minimum


def detect(
    data_dir: str = "",
    keys: dict[str, Any] | None = None,
    now: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Return (edition, info) from the installed DS2/DK2 license."""
    # PRO-BEGIN
    return _license.detect(data_dir=data_dir, keys=keys, now=now)
    # PRO-END
    # COMMUNITY: return "community", {"reason": "community-build"}


def features(
    edition: str | None = None,
    data_dir: str = "",
    keys: dict[str, Any] | None = None,
    now: float | None = None,
) -> set[str]:
    if edition is None:
        edition = detect(data_dir=data_dir, keys=keys, now=now)[0]
    rank = _RANK.get(edition, 0)
    return {name for name, minimum in FEATURE_MIN.items() if rank >= _RANK[minimum]}


def enabled(
    feature: str,
    edition: str | None = None,
    data_dir: str = "",
    keys: dict[str, Any] | None = None,
    now: float | None = None,
) -> bool:
    return feature in features(edition=edition, data_dir=data_dir, keys=keys, now=now)


def require(
    feature: str,
    edition: str | None = None,
    data_dir: str = "",
    *,
    enforce: bool | None = None,
    keys: dict[str, Any] | None = None,
    now: float | None = None,
) -> bool:
    should_enforce = ENFORCE_PRO_LICENSE if enforce is None else enforce
    if not should_enforce:
        return True
    cur = edition if edition is not None else detect(data_dir=data_dir, keys=keys, now=now)[0]
    if not enabled(feature, edition=cur, data_dir=data_dir, keys=keys, now=now):
        minimum = FEATURE_MIN.get(feature, "pro")
        raise EditionError(
            f"'{feature}' requires DingSlim {minimum.capitalize()} (current: {cur}). "
            "Activate an offline DS2 or DingKit Bundle DK2 key via Plans & License or: dingslim license install <key>",
            feature=feature,
            minimum=minimum,
        )
    return True


def tier_matrix() -> dict[str, list[str]]:
    """Return feature keys grouped by the tier where each feature is introduced."""
    return {
        tier: [name for name, minimum in FEATURE_MIN.items() if minimum == tier]
        for tier in EDITIONS
    }


def describe(
    data_dir: str = "",
    keys: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    ed, info = detect(data_dir=data_dir, keys=keys, now=now)
    return {
        "edition": ed,
        "enforced": ENFORCE_PRO_LICENSE,
        "features": sorted(features(edition=ed, data_dir=data_dir, keys=keys, now=now)),
        "tiers": tier_matrix(),
        "license": info,
    }
