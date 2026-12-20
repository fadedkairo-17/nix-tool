"""Draws the Nix Tool snowflake as pixels, using only the standard library.

It is the same artwork as assets/logo.svg: six ice arms with a gradient, a thin blue edge,
white ridge lines and a soft glow. The window uses it for its logo and tools/make_icon.py
uses it for the .ico, so no image library is needed anywhere.
"""
import math
import struct
import zlib

VIEW = 250.0                                   # the artwork spans -250..250
# One arm, centred on the origin. The other five are this one rotated in 60 degree steps.
LAMBDA = [(-97.75, 5.46), (24.45, 217.14), (-31.71, 217.66), (-64.33, 160.79), (-97.19, 217.36),
          (-125.09, 217.35), (-139.38, 192.66), (-92.57, 112.17), (-125.8, 54.34)]
RIDGES = [((-108.6, 35.4), (-12.0, 202.6)), ((-80.5, 139.9), (-113.0, 196.2))]
GRAD = ((-125.0, 20.0), (-20.0, 225.0))        # gradient axis inside one arm
FROST = {"stops": [(0.0, (255, 255, 255)), (0.55, (234, 247, 255)), (1.0, (191, 230, 251))],
         "edge": (143, 208, 242), "ridge": 0.9}
GLACIER = {"stops": [(0.0, (228, 245, 255)), (0.5, (181, 224, 248)), (1.0, (124, 198, 238))],
           "edge": (105, 185, 230), "ridge": 0.7}
GLOW = (108, 195, 240)
TILE_TOP, TILE_BOTTOM = (9, 22, 37), (14, 36, 58)   # the dark square behind the app icon


def _lerp(stops, t):
    t = min(1.0, max(0.0, t))
    for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
        if t <= t1:
            f = (t - t0) / (t1 - t0) if t1 > t0 else 0.0
            return (c0[0] + (c1[0] - c0[0]) * f, c0[1] + (c1[1] - c0[1]) * f, c0[2] + (c1[2] - c0[2]) * f)
    return stops[-1][1]


def _coverage(pts, size, ss):
    """Anti-aliased coverage of a polygon given in pixel units. Returns (x0, y0, rows of floats)."""
    x0 = max(0, int(math.floor(min(p[0] for p in pts))))
    x1 = min(size, int(math.ceil(max(p[0] for p in pts))) + 1)
    y0 = max(0, int(math.floor(min(p[1] for p in pts))))
    y1 = min(size, int(math.ceil(max(p[1] for p in pts))) + 1)
    if x1 <= x0 or y1 <= y0:
        return 0, 0, []
    width = (x1 - x0) * ss
    edges = list(zip(pts, pts[1:] + pts[:1]))
    norm = 1.0 / (ss * ss)
    out = []
    for py in range(y0, y1):
        counts = [0] * (x1 - x0)
        for sub in range(ss):
            yc = py + (sub + 0.5) / ss
            xs = []
            for (ax, ay), (bx, by) in edges:
                if (ay <= yc < by) or (by <= yc < ay):
                    xs.append(ax + (yc - ay) * (bx - ax) / (by - ay))
            xs.sort()
            for a, b in zip(xs[::2], xs[1::2]):
                lo = max(0, int(math.ceil((a - x0) * ss - 0.5)))
                hi = min(width, int(math.floor((b - x0) * ss - 0.5)) + 1)
                for sx in range(lo, hi):
                    counts[sx // ss] += 1
        out.append([c * norm for c in counts])
    return x0, y0, out


class _Canvas:
    def __init__(self, size):
        self.size = size
        self.rgb = [[0.0, 0.0, 0.0] for _ in range(size * size)]
        self.alpha = [0.0] * (size * size)

    def paint(self, pts, ss, colour, opacity=1.0):
        """Composite a polygon. colour is an (r, g, b) tuple or a function of (px, py)."""
        x0, y0, rows = _coverage(pts, self.size, ss)
        flat = None if callable(colour) else colour
        for dy, row in enumerate(rows):
            base = (y0 + dy) * self.size + x0
            for dx, cover in enumerate(row):
                a = cover * opacity
                if a <= 0.0:
                    continue
                c = flat or colour(x0 + dx, y0 + dy)
                i = base + dx
                keep = 1.0 - a
                old_a = self.alpha[i]
                new_a = a + old_a * keep
                px = self.rgb[i]
                for k in range(3):
                    px[k] = (c[k] * a + px[k] * old_a * keep) / new_a
                self.alpha[i] = new_a

    def glow(self, radius, colour, strength):
        """Put a blurred, coloured copy of the shape behind it."""
        size, blurred = self.size, list(self.alpha)
        for _ in range(3):                       # three box blurs are close to a gaussian
            for horizontal in (True, False):
                src, blurred = blurred, [0.0] * (size * size)
                for line in range(size):
                    total, window = 0.0, 2 * radius + 1
                    get = (lambda j: src[line * size + j]) if horizontal else (lambda j: src[j * size + line])
                    for j in range(-radius, radius + 1):
                        if 0 <= j < size:
                            total += get(j)
                    for j in range(size):
                        blurred[line * size + j if horizontal else j * size + line] = total / window
                        if j - radius >= 0:
                            total -= get(j - radius)
                        if j + radius + 1 < size:
                            total += get(j + radius + 1)
        for i in range(size * size):
            a, g = self.alpha[i], blurred[i] * strength
            new_a = a + g * (1.0 - a)
            if new_a > 0.0:
                px = self.rgb[i]
                for k in range(3):
                    px[k] = (px[k] * a + colour[k] * g * (1.0 - a)) / new_a
            self.alpha[i] = new_a

    def under(self, other):
        """Put another canvas behind this one."""
        for i in range(self.size * self.size):
            a, b = self.alpha[i], other.alpha[i]
            new_a = a + b * (1.0 - a)
            if new_a > 0.0:
                px, bg = self.rgb[i], other.rgb[i]
                for k in range(3):
                    px[k] = (px[k] * a + bg[k] * b * (1.0 - a)) / new_a
            self.alpha[i] = new_a

    def rgba(self):
        out = bytearray()
        for i in range(self.size * self.size):
            r, g, b = self.rgb[i]
            out += bytes((int(r + 0.5), int(g + 0.5), int(b + 0.5), int(min(1.0, self.alpha[i]) * 255 + 0.5)))
        return out


def _strip(a, b, half):
    """A thin rectangle around the segment a-b (used for edges and ridge lines)."""
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = math.hypot(dx, dy) or 1.0
    nx, ny = -dy / length * half, dx / length * half
    return [(a[0] + nx, a[1] + ny), (b[0] + nx, b[1] + ny), (b[0] - nx, b[1] - ny), (a[0] - nx, a[1] - ny)]


def render(size, tile=False):
    """Return size*size RGBA bytes. tile=True adds the dark rounded square used for the app icon."""
    ss = 8 if size <= 32 else 4
    fill = 0.80 if tile else 1.0                       # leave room inside the tile
    scale = size / (2 * VIEW) * fill
    detail = size * fill >= 40                         # edges and ridges vanish at tiny sizes anyway
    (gx0, gy0), (gx1, gy1) = GRAD
    glen = (gx1 - gx0) ** 2 + (gy1 - gy0) ** 2
    canvas = _Canvas(size)
    for k in range(6):
        style = FROST if k % 2 == 0 else GLACIER
        ang = math.radians(60 * k)
        ca, sa = math.cos(ang), math.sin(ang)

        def place(pt, ca=ca, sa=sa):
            return ((pt[0] * ca - pt[1] * sa) * scale + size / 2.0, (pt[0] * sa + pt[1] * ca) * scale + size / 2.0)

        def gradient(px, py, ca=ca, sa=sa, stops=style["stops"]):
            ux, uy = (px + 0.5 - size / 2.0) / scale, (py + 0.5 - size / 2.0) / scale
            lx, ly = ux * ca + uy * sa, -ux * sa + uy * ca            # undo this arm's rotation
            return _lerp(stops, ((lx - gx0) * (gx1 - gx0) + (ly - gy0) * (gy1 - gy0)) / glen)

        arm = [place(p) for p in LAMBDA]
        canvas.paint(arm, ss, gradient)
        if detail:
            half = max(0.8 * scale, 0.35)
            for a, b in zip(arm, arm[1:] + arm[:1]):
                canvas.paint(_strip(a, b, half), ss, style["edge"], 0.9)
            for a, b in RIDGES:
                canvas.paint(_strip(place(a), place(b), max(1.2 * scale, 0.4)), ss, (255, 255, 255), style["ridge"])
    if size * fill >= 40:
        canvas.glow(max(1, int(round(6.0 * scale))), GLOW, 0.55)
    if tile:
        back = _Canvas(size)
        r, n = size * 0.2, 10
        pts = []
        for cx, cy, start in ((size - r, r, -90), (size - r, size - r, 0), (r, size - r, 90), (r, r, 180)):
            for step in range(n + 1):
                a = math.radians(start + 90.0 * step / n)
                pts.append((cx + math.cos(a) * r, cy + math.sin(a) * r))
        back.paint(pts, ss, lambda px, py: _lerp([(0.0, TILE_TOP), (1.0, TILE_BOTTOM)], py / float(size)))
        canvas.under(back)
    return canvas.rgba()


def png(size, rgba):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + bytes(rgba[y * size * 4:(y + 1) * size * 4]) for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def png_bytes(size, tile=False):
    return png(size, render(size, tile))
