#!/usr/bin/env python3
"""Writes the Nix Tool icon files from the snowflake renderer (standard library only, no Pillow).

    python tools/make_icon.py

Produces assets/logo.ico (the exe icon: the glowing snowflake on a dark rounded square),
assets/logo-256.png, and the copies the app loads at run time in nixtool/data/.
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from nixtool import snowflake  # noqa: E402

SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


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


def write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def main():
    images = []
    for size in SIZES:
        rgba = snowflake.render(size, tile=True)
        images.append((size, snowflake.png(size, rgba) if size >= 256 else dib(size, rgba)))
        if size == 256:
            for target in (os.path.join(ROOT, "assets", "logo-256.png"), os.path.join(ROOT, "nixtool", "data", "logo.png")):
                write(target, snowflake.png(size, rgba))
    offset = 6 + 16 * len(images)
    directory, blobs = b"", b""
    for size, data in images:
        directory += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs += data
    ico = struct.pack("<HHH", 0, 1, len(images)) + directory + blobs
    for target in (os.path.join(ROOT, "assets", "logo.ico"), os.path.join(ROOT, "nixtool", "data", "logo.ico")):
        write(target, ico)
    print("wrote logo.ico (%d bytes, sizes %s) and logo PNGs" % (len(ico), SIZES))


if __name__ == "__main__":
    main()
