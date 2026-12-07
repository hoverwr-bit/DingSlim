#!/usr/bin/env python3
"""Generate a clean 1024x1024 PNG app icon for DingSlim using stdlib only (zlib + struct)."""

import math
import struct
import sys
import zlib


def write_png(path: str, width: int, height: int, rgba: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def _in_rounded_rect(x: float, y: float, left: float, top: float, right: float, bottom: float, radius: float) -> bool:
    cx = (left + right) / 2.0
    cy = (top + bottom) / 2.0
    hw = (right - left) / 2.0
    hh = (bottom - top) / 2.0
    dx = max(abs(x - cx) - (hw - radius), 0.0)
    dy = max(abs(y - cy) - (hh - radius), 0.0)
    return math.hypot(dx, dy) <= radius


def render_icon(size: int = 1024) -> bytes:
    buf = bytearray(size * size * 4)
    s = float(size)
    # Outer squircle bounds
    pad = s * 0.06
    outer_r = s * 0.22
    # Inner SSD body matching web/icon.svg proportions
    drive_l, drive_r = s * 0.21, s * 0.79
    drive_t, drive_b = s * 0.31, s * 0.69
    drive_r_corner = s * 0.09
    # Status bar pill inside SSD
    bar_l, bar_r = s * 0.30, s * 0.54
    bar_t, bar_b = s * 0.45, s * 0.55
    bar_corner = s * 0.048
    # LED dot inside SSD
    dot_cx, dot_cy, dot_r = s * 0.66, s * 0.50, s * 0.048

    for y in range(size):
        for x in range(size):
            if not _in_rounded_rect(x, y, pad, pad, s - pad, s - pad, outer_r):
                continue
            t = (x + y) / (2.0 * s)
            # Apple Blue (#0071E3 -> #0055B8)
            r = int(0 * (1 - t) + 12 * t)
            g = int(122 * (1 - t) + 88 * t)
            b = int(235 * (1 - t) + 196 * t)

            if _in_rounded_rect(x, y, drive_l, drive_t, drive_r, drive_b, drive_r_corner):
                r, g, b = 255, 255, 255
                if math.hypot(x - dot_cx, y - dot_cy) <= dot_r:
                    r, g, b = 0, 113, 227
                elif _in_rounded_rect(x, y, bar_l, bar_t, bar_r, bar_b, bar_corner):
                    r, g, b = 191, 219, 254

            idx = (y * size + x) * 4
            buf[idx : idx + 4] = bytes((r, g, b, 255))
    return bytes(buf)


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "DingSlim.png"
    write_png(out, 1024, 1024, render_icon(1024))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
