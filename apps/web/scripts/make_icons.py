"""Generate the Home Screen icons (stdlib only): a teal orbit ring on navy.

    python3 -I apps/web/scripts/make_icons.py
"""

import math
import struct
import zlib
from pathlib import Path

NAVY = (0x13, 0x21, 0x3A)
TEAL = (0x0E, 0x80, 0x80)
LIGHT = (0xE6, 0xED, 0xF5)
OUT = Path(__file__).resolve().parent.parent / "public"


def chunk(kind: bytes, data: bytes) -> bytes:
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def blend(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b, strict=True))


def icon(size: int) -> bytes:
    c = (size - 1) / 2
    ring_r, ring_w = size * 0.30, size * 0.055
    dot_r = size * 0.075
    dot = (c + ring_r * math.cos(-math.pi / 4), c + ring_r * math.sin(-math.pi / 4))
    rows = []
    for y in range(size):
        row = bytearray(b"\x00")  # filter: none
        for x in range(size):
            colour = NAVY
            d = math.hypot(x - c, y - c)
            ring = max(0.0, min(1.0, ring_w / 2 + 0.5 - abs(d - ring_r)))
            colour = blend(colour, TEAL, ring)
            dd = math.hypot(x - dot[0], y - dot[1])
            colour = blend(colour, LIGHT, max(0.0, min(1.0, dot_r + 0.5 - dd)))
            row += bytes(colour)
        rows.append(bytes(row))
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)  # 8-bit RGB
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        + chunk(b"IEND", b"")
    )


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, size in [("icon-192.png", 192), ("icon-512.png", 512), ("apple-touch-icon.png", 180)]:
        (OUT / name).write_bytes(icon(size))
        print(f"wrote public/{name} ({size}x{size})")
