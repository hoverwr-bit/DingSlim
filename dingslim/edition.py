#!/usr/bin/env python3
"""DingSlim edition & capability descriptor (v0.2+ is 100% MIT Open Source with zero runtime feature locks).

All v2 capabilities (AI bloat & cloud misplacement audit, 4-in-1 policy compiler & multi-client sync,
read-only dingslim mcp guardrail, SHA-256 Safe Mover, and 1-Click SQLite Undo Ledger) are unlocked by default.
"""

from __future__ import annotations

from typing import Any

# PRO-BEGIN
from . import license as _license
# PRO-END

EDITIONS = ("community", "pro", "team")

# Full MIT open-source build: runtime feature gating stays permanently disabled (False).
ENFORCE_PRO_LICENSE = False

# feature -> minimum edition (kept compatible for capability introspection; all features run unlocked when ENFORCE_PRO_LICENSE=False)
FEATURE_MIN: dict[str, str] = {
    # Community / Open-Source Core (MIT)
    "disk_scan": "community",
    "duplicate_finder": "community",
    "traffic_light_advice": "community",
    "migration_plan": "community",
    "safe_trash_single": "community",
    "ai_bloat_audit": "community",
    "cloud_misplacement_audit": "community",
    "policy_compiler": "community",
    "policy_sync": "community",
    "mcp_guardrail": "community",
    # Extended execution capabilities (unlocked by default in open-source build)
    "safe_mover_execute": "pro",
    "undo_ledger": "pro",
    "batch_dedup_trash": "pro",
    "macos_app": "pro",
    "scheduled_disk_watch": "pro",
    # Team capabilities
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
    effective_features = sorted(FEATURE_MIN.keys()) if not ENFORCE_PRO_LICENSE else sorted(
        features(edition=ed, data_dir=data_dir, keys=keys, now=now)
    )
    return {
        "edition": ed,
        "open_source": not ENFORCE_PRO_LICENSE,
        "enforced": ENFORCE_PRO_LICENSE,
        "features": effective_features,
        "tiers": tier_matrix(),
        "license": info,
    }
