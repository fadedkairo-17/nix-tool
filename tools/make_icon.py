#!/usr/bin/env python3
"""Draws the Nix Tool snowflake into assets/logo.ico (and assets/logo-256.png).

Pure standard library: a tiny scanline rasteriser, so no Pillow is needed.
Run from anywhere: python tools/make_icon.py
"""
import math
import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# One lambda of the snowflake, centred on the origin (same numbers as assets/logo.svg).
LAMBDA = [(-97.75, 5.46), (24.45, 217.14), (-31.71, 217.66), (-64.33, 160.79), (-97.19, 217.36),
          (-125.09, 217.35), (-139.38, 192.66), (-92.57, 112.17), (-125.8, 54.34)]
VIEW = 250.0                                   # the artwork spans -250..250
GRAD = ((-125.0, 20.0), (-20.0, 225.0))        # gradient axis inside one lambda
FROST = [(0.0, (255, 255, 255)), (0.55, (226, 244, 255)), (1.0, (160, 216, 246))]
GLACIER = [(0.0, (214, 240, 255)), (0.5, (150, 210, 245)), (1.0, (84, 172, 228))]
SIZES = [16, 24, 32, 48, 64, 128, 256]


def _lerp(stops, t):
    t = min(1.0, max(0.0, t))
    for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
        if t <= t1:
            f = (t - t0) / (t1 - t0) if t1 > t0 else 0.0
            return tuple(c0[i] + (c1[i] - c0[i]) * f for i in range(3))
    return stops[-1][1]


def _coverage(points, size, ss):
    """Anti-aliased coverage (0..1) of a polygon on a size x size grid, by supersampled scanlines."""
    big = size * ss
    scale = big / (2 * VIEW)
    pts = [((x + VIEW) * scale, (y + VIEW) * scale) for x, y in points]
    rows = [bytearray(big) for _ in range(big)]
    for row in range(big):
        yc = row + 0.5
        xs = []
        for (x0, y0), (x1, y1) in zip(pts, pts[1:] + pts[:1]):
            if (y0 <= yc < y1) or (y1 <= yc < y0):
                xs.append(x0 + (yc - y0) * (x1 - x0) / (y1 - y0))
        xs.sort()
        for a, b in zip(xs[::2], xs[1::2]):
            lo, hi = max(0, int(math.ceil(a - 0.5))), min(big, int(math.floor(b - 0.5)) + 1)
            if hi > lo:
                rows[row][lo:hi] = b"\x01" * (hi - lo)
    out = [[0.0] * size for _ in range(size)]
    norm = 1.0 / (ss * ss)
    for y in range(size):
        block = rows[y * ss:(y + 1) * ss]
        line = out[y]
        for x in range(size):
            total = 0
            for r in block:
                total += sum(r[x * ss:(x + 1) * ss])
            line[x] = total * norm
    return out


def render(size):
    """Return size*size RGBA pixels (top row first) as a bytearray."""
    ss = 8 if size <= 32 else 4
    rgb = [[0.0, 0.0, 0.0] for _ in range(size * size)]
    alpha = [0.0] * (size * size)
    (gx0, gy0), (gx1, gy1) = GRAD
    glen = (gx1 - gx0) ** 2 + (gy1 - gy0) ** 2
    for k in range(6):
        ang = math.radians(60 * k)
        ca, sa = math.cos(ang), math.sin(ang)
        cov = _coverage([(x * ca - y * sa, x * sa + y * ca) for x, y in LAMBDA], size, ss)
        stops = FROST if k % 2 == 0 else GLACIER
        for py in range(size):
            for px in range(size):
                a = cov[py][px]
                if a <= 0.0:
                    continue
                ux = (px + 0.5) * 2 * VIEW / size - VIEW          # back into artwork units
                uy = (py + 0.5) * 2 * VIEW / size - VIEW
                lx, ly = ux * ca + uy * sa, -ux * sa + uy * ca     # undo this arm's rotation
                colour = _lerp(stops, ((lx - gx0) * (gx1 - gx0) + (ly - gy0) * (gy1 - gy0)) / glen)
                i = py * size + px
                keep = 1.0 - a
                for c in range(3):
                    rgb[i][c] = colour[c] * a + rgb[i][c] * keep
                alpha[i] = a + alpha[i] * keep
    out = bytearray()
    for i in range(size * size):
        a = alpha[i]
        r, g, b = (rgb[i][c] / a if a > 0 else 0 for c in range(3))
        out += bytes((int(r + 0.5), int(g + 0.5), int(b + 0.5), int(a * 255 + 0.5)))
    return out


def png(size, rgba):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + bytes(rgba[y * size * 4:(y + 1) * size * 4]) for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def dib(size, rgba):
    """32-bit BMP payload as stored inside an .ico (bottom-up BGRA plus a 1-bit mask)."""
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    pixels, mask = bytearray(), bytearray()
    stride = ((size + 31) // 32) * 4
    for y in range(size - 1, -1, -1):
        row = rgba[y * size * 4:(y + 1) * size * 4]
        bits = bytearray(stride)
        for x in range(size):
            r, g, b, a = row[x * 4:x * 4 + 4]
            pixels += bytes((b, g, r, a))
            if a == 0:
                bits[x // 8] |= 0x80 >> (x % 8)
        mask += bits
    return header + bytes(pixels) + bytes(mask)


def main():
    images = []
    for size in SIZES:
        rgba = render(size)
        images.append((size, png(size, rgba) if size >= 256 else dib(size, rgba)))
        if size == 256:
            with open(os.path.join(ROOT, "assets", "logo-256.png"), "wb") as fh:
                fh.write(png(size, rgba))
    offset = 6 + 16 * len(images)
    directory, blobs = b"", b""
    for size, data in images:
        directory += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs += data
    path = os.path.join(ROOT, "assets", "logo.ico")
    with open(path, "wb") as fh:
        fh.write(struct.pack("<HHH", 0, 1, len(images)) + directory + blobs)
    print("wrote %s (%d bytes, sizes %s)" % (path, os.path.getsize(path), SIZES))


if __name__ == "__main__":
    main()
