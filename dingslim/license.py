#!/usr/bin/env python3
"""DingSlim & DingKit Bundle offline Ed25519 license verification (DS2 / DK2).

Supported key formats (100% offline, zero telemetry):
    DS2.<base64url(payload JSON)>.<base64url(Ed25519 signature)>   # DingSlim Pro/Team
    DK2.<base64url(payload JSON)>.<base64url(Ed25519 signature)>   # DingKit Bundle (requires products)

The Ed25519 signature covers the ASCII bytes "<PREFIX>.<base64url(payload JSON)>".
Payload fields:
    v         2
    kid       key id selecting the vendor public key in PUBLIC_KEYS
    ed        "pro" or "team"
    sub       buyer email (pro) or organization (team)
    exp       "yyyymmdd" last valid day, "99991231" for lifetime
    seats     integer >= 1
    id        license id (uuid)
    iat       "yyyymmdd" issue date
    src       "polar" | "stripe" | "manual"
    products  optional list of product slugs for DS2, REQUIRED for DK2
              (must contain "dingslim", "*", or "all")

Key lookup order (first valid prefix wins):
    1. env DINGSLIM_LICENSE (fallback DINGKIT_LICENSE for DingKit Bundle)
    2. <data_dir>/license.json                  {"license": "DS2..." | "DK2..."}
    3. Shared DingKit family bundle license.json

There is deliberately no environment variable or JSON flag that unlocks an
edition without a cryptographically verified Ed25519 signature.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from datetime import date, datetime
from typing import Any

from . import ed25519

PRODUCT_SLUG = "dingslim"
PREFIX_SINGLE = "DS2"
PREFIX_BUNDLE = "DK2"
VALID_PREFIXES = (PREFIX_SINGLE, PREFIX_BUNDLE)
EDITIONS = ("pro", "team")

# kid -> base64 (standard) 32-byte Ed25519 public key.
# Shared DingKit studio public key (same k1 keypair managed in Cloudflare Worker dingcode-licenses)
# so DS2 single-product keys and DK2 DingKit Bundle keys verify offline across the family.
PUBLIC_KEYS: dict[str, str] = {
    "k1": "vqVQ/Uqg6w+0m3Vh34rn3QwR7ZjI2VrmtGJaiY16UEg=",
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    s = str(text)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _public_key(kid: str, keys: dict[str, Any] | None = None) -> bytes | None:
    table = PUBLIC_KEYS if keys is None else keys
    value = table.get(kid)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value) if len(value) == 32 else None
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (ValueError, TypeError):
        return None
    return raw if len(raw) == 32 else None


def _allows_product(prefix: str, payload: dict[str, Any], product: str = PRODUCT_SLUG) -> bool:
    products = payload.get("products")
    if prefix == PREFIX_BUNDLE:
        if not isinstance(products, list) or not products:
            return False
        norm = {str(p or "").strip().lower() for p in products}
        return product in norm or "*" in norm or "all" in norm
    # DS2 single-product key: allowed by default unless explicitly scoped elsewhere
    if products is None:
        return True
    if not isinstance(products, list):
        return False
    norm = {str(p or "").strip().lower() for p in products}
    return product in norm or "*" in norm or "all" in norm


def issue(secret: bytes, payload: dict[str, Any], kid: str = "k1", prefix: str = PREFIX_SINGLE) -> str:
    """Vendor side: sign payload with a 32-byte Ed25519 seed (tests / vendor tool only)."""
    if prefix not in VALID_PREFIXES:
        raise ValueError(f"Unsupported license prefix: {prefix}")
    body = dict(payload)
    body.setdefault("v", 2)
    body["kid"] = kid
    if prefix == PREFIX_BUNDLE and "products" not in body:
        body["products"] = ["dingcode", "dingwatch", "dingslim"]
    encoded = _b64url_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signed = f"{prefix}.{encoded}"
    sig = _b64url_encode(ed25519.sign(secret, signed.encode("ascii")))
    return f"{signed}.{sig}"


def parse(key: str, keys: dict[str, Any] | None = None, product: str = PRODUCT_SLUG) -> dict[str, Any] | None:
    """Return verified payload dict for a valid DS2/DK2 key covering DingSlim, else None."""
    if not key:
        return None
    parts = str(key).strip().split(".")
    if len(parts) != 3 or parts[0] not in VALID_PREFIXES:
        return None
    prefix = parts[0]
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        signature = _b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("v") != 2:
        return None
    if not _allows_product(prefix, payload, product=product):
        return None
    public = _public_key(str(payload.get("kid") or ""), keys)
    if public is None:
        return None
    if not ed25519.verify(public, f"{parts[0]}.{parts[1]}".encode("ascii"), signature):
        return None
    edition = str(payload.get("ed") or "").lower()
    expiry = str(payload.get("exp") or "")
    if edition not in EDITIONS or not (expiry.isdigit() and len(expiry) == 8):
        return None
    payload["ed"] = edition
    payload["prefix"] = prefix
    payload["bundle"] = prefix == PREFIX_BUNDLE
    try:
        payload["seats"] = max(1, int(payload.get("seats") or 1))
    except (TypeError, ValueError):
        payload["seats"] = 1
    return payload


def expired(payload: dict[str, Any], now: float | None = None) -> bool:
    expiry = str(payload.get("exp") or "")
    if len(expiry) != 8 or not expiry.isdigit():
        return True
    try:
        exp_date = date(int(expiry[:4]), int(expiry[4:6]), int(expiry[6:8]))
    except ValueError:
        return True
    cur_ts = time.time() if now is None else now
    cur_date = datetime.fromtimestamp(cur_ts).date()
    return cur_date > exp_date


def default_data_home() -> str:
    env_dir = (os.environ.get("DINGSLIM_DATA_DIR") or os.environ.get("DINGSLIM_HOME") or "").strip()
    if env_dir:
        return os.path.expanduser(env_dir)
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/DingSlim")
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(appdata, "DingSlim")
    return os.path.expanduser("~/.dingslim")


def shared_dingkit_license_path() -> str:
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/DingKit/license.json")
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(appdata, "DingKit", "license.json")
    return os.path.expanduser("~/.config/dingkit/license.json")


def license_path(data_dir: str = "") -> str:
    root = os.fspath(data_dir) if data_dir else default_data_home()
    return os.path.join(root, "license.json")


def _has_valid_prefix(raw: str) -> bool:
    return any(raw.startswith(p + ".") for p in VALID_PREFIXES)


def _read_key_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return ""
    if isinstance(data, dict):
        return str(data.get("license") or data.get("key") or "").strip()
    return ""


def find_key(data_dir: str = "") -> str:
    """Locate a raw DS2/DK2 key from env, DingSlim data dir, or shared DingKit bundle file."""
    for env_name in ("DINGSLIM_LICENSE", "DINGKIT_LICENSE"):
        raw = (os.environ.get(env_name) or "").strip()
        if _has_valid_prefix(raw):
            return raw
    for path in (license_path(data_dir), shared_dingkit_license_path()):
        raw = _read_key_file(path)
        if _has_valid_prefix(raw):
            return raw
    return ""


def install(key: str, data_dir: str = "", keys: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate and atomically persist a verified DS2/DK2 key into <data_dir>/license.json."""
    clean_key = str(key or "").strip()
    payload = parse(clean_key, keys=keys)
    if payload is None:
        raise ValueError("Not a valid DingSlim (DS2) or DingKit Bundle (DK2) license key")
    if expired(payload):
        raise ValueError(f"License key expired on {payload['exp']}")
    target = license_path(data_dir)
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    tmp = f"{target}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"license": clean_key}, fh, indent=2)
    os.replace(tmp, target)
    return payload


def detect(data_dir: str = "", keys: dict[str, Any] | None = None, now: float | None = None) -> tuple[str, dict[str, Any]]:
    """Return (edition, info) where edition is 'community', 'pro', or 'team'."""
    key = find_key(data_dir)
    if not key:
        return "community", {"reason": "no-license"}
    payload = parse(key, keys=keys)
    if payload is None:
        return "community", {"reason": "invalid-license"}
    if expired(payload, now=now):
        return "community", {"reason": "expired", "exp": payload["exp"]}
    info: dict[str, Any] = {
        "id": payload.get("id"),
        "sub": payload.get("sub"),
        "exp": payload["exp"],
        "seats": payload["seats"],
        "bundle": bool(payload.get("bundle")),
        "prefix": payload.get("prefix"),
    }
    if payload.get("products"):
        info["products"] = payload["products"]
    return payload["ed"], info
