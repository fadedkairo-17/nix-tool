"""The main screen: a small animated window with two choices, drawn in the icy style.

Uses tkinter only (part of Python's standard library), so the Windows exe needs nothing else.
Everything that moves is driven by one frame loop (see App._frame).
"""
import base64
import math
import os
import pathlib
import queue
import random
import threading
import time
import webbrowser

from . import __version__, cli, report, signatures, snowflake
from .core import Context
from .signatures import DATA_DIR

W, H = 940, 640
BG_TOP, BG_BOTTOM = (6, 15, 26), (13, 43, 68)
CARD, CARD_HOVER, LINE = "#0f2a42", "#17405f", "#24506f"
FROST, ICE, GLACIER, DIM = "#eef8ff", "#b6daef", "#6cc3f0", "#7f9fb5"
PANEL = "#0a1c2e"
SEVERITY = {"detected": ("#ff8496", "#3a1622"), "suspicious": ("#ffcf70", "#35290f"), "info": ("#8fd0f2", "#102a3d"),
            "clean": ("#7fe0b4", "#0f2e23"), "nogame": ("#8fd0f2", "#102a3d"), "error": ("#ff8496", "#3a1622")}

CARDS = [
    {"scope": "game", "title": "Scan current game", "button": "Scan game", "time": "takes a few seconds",
     "text": "Checks the Minecraft that is running right now for injected, hidden and loaded clients.",
     "points": ["Java agents and injected DLLs", "Mods the game has loaded", "The current game log"]},
    {"scope": "pc", "title": "Scan whole PC", "button": "Scan PC", "time": "takes under a minute",
     "text": "Checks every launcher and game folder, plus leftovers a cheat leaves behind.",
     "points": ["All mods, fake or scrambled jars, logs", "Downloads, Desktop and temp files", "Recycle bin and recently run programs"]},
]
CONSENT = ("Read-only: nothing is changed, deleted or uploaded. Starting a scan means you agree to Nix Tool reading "
           "running and recently started programs, your Minecraft folders, and file names in Downloads, Desktop and the recycle bin.")


def _hex(rgb):
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(v + 0.5))) for v in rgb)


def _rgb(colour):
    return tuple(int(colour[i:i + 2], 16) for i in (1, 3, 5))


def _mix(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def ease_out(t):
    return 1.0 - (1.0 - t) ** 3


def ease_in_out(t):
    return 4 * t * t * t if t < 0.5 else 1 - (-2 * t + 2) ** 3 / 2.0


def default_out_dir(home):
    docs = os.path.join(home, "Documents")
    return os.path.join(docs if os.path.isdir(docs) else home, "Nix Tool reports")


class App:
    def __init__(self, root, home=None, out_dir=None):
        import tkinter as tk
        import tkinter.font as tkfont
        self.tk = tk
        self.root = root
        self.home = os.path.abspath(home or os.path.expanduser("~"))
        self.out_dir = out_dir or default_out_dir(self.home)
        self.s = max(1.0, root.winfo_fpixels("1i") / 96.0)
        self.w, self.h = self.px(W), self.px(H)
        self.queue = queue.Queue()
        self.zones, self.hot = [], None       # clickable areas and the one under the pointer
        self.tweens = []                      # running animations
        self.ice, self.last_ice = [], (0, 0)  # particles that trail the mouse
        self.snow = []                        # slow background snowfall
        self.png, self.images = {}, {}        # logo pictures by pixel size
        self.spinner = None                   # the turning snowflake on the scanning screen
        self.busy = False
        self.deep, self.deep_level = False, 0.0
        self.bar, self.bar_level, self.bar_target = None, 0.0, 0.0
        self.text = None
        self.report_path = ""
        self.clock = time.perf_counter()
        try:
            self.signature_version = signatures.load().version
        except Exception:
            self.signature_version = "?"

        families = set(tkfont.families())
        base = next((f for f in ("Segoe UI", "Inter", "Cantarell", "Noto Sans", "DejaVu Sans") if f in families), "TkDefaultFont")
        light = "Segoe UI Light" if "Segoe UI Light" in families else base
        semi = "Segoe UI Semibold" if "Segoe UI Semibold" in families else base
        mono = next((f for f in ("Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Liberation Mono") if f in families), "TkFixedFont")
        bold = "bold" if semi == base else "normal"
        self.f = {"title": (light, 30), "h1": (light, 22), "h2": (semi, 15, bold), "h3": (semi, 12, bold),
                  "body": (base, 10), "small": (base, 9), "button": (semi, 11, bold), "mono": (mono, 9),
                  "verdict": (semi, 20, bold)}

        root.title("Nix Tool")
        root.configure(bg=_hex(BG_TOP))
        root.resizable(False, False)
        x = max(0, (root.winfo_screenwidth() - self.w) // 2)
        y = max(0, (root.winfo_screenheight() - self.h) // 3)
        root.geometry("%dx%d+%d+%d" % (self.w, self.h, x, y))
        self._set_icon()
        root.update_idletasks()
        self._blend_titlebar()
        root.after(120, self._blend_titlebar)
        self.canvas = tk.Canvas(root, width=self.w, height=self.h, highlightthickness=0, bd=0, bg=_hex(BG_TOP))
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Motion>", self._motion)
        self.canvas.bind("<Leave>", lambda e: self._set_hot(None))
        self.canvas.bind("<Button-1>", self._click)
        for _ in range(30):
            self.snow.append({"x": random.uniform(0, self.w), "y": random.uniform(0, self.h),
                              "r": random.uniform(1.0, 2.6) * self.s, "vy": random.uniform(9, 26) * self.s,
                              "phase": random.uniform(0, 6.28), "sway": random.uniform(6, 20) * self.s,
                              "shade": random.uniform(0.16, 0.42)})
        # draw the small header logo in the background so the next screen opens without a hitch
        threading.Thread(target=lambda: self.png.setdefault(self.px(60), snowflake.png_bytes(self.px(60))),
                         daemon=True).start()
        self.show_home()
        self._frame()

    # ------------------------------------------------------------ window chrome
    def px(self, n):
        return int(round(n * self.s))

    def _set_icon(self):
        try:
            if os.name == "nt":
                self.root.iconbitmap(os.path.join(DATA_DIR, "logo.ico"))
            else:
                self._icon = self.tk.PhotoImage(file=os.path.join(DATA_DIR, "logo.png"))
                self.root.iconphoto(True, self._icon)
        except Exception:
            pass

    def _blend_titlebar(self):
        """Windows: paint the title bar in the window's own dark colour instead of the default white."""
        if os.name != "nt":
            return
        try:
            import ctypes
            user32, dwm = ctypes.windll.user32, ctypes.windll.dwmapi
            user32.GetParent.restype = ctypes.c_void_p
            user32.GetParent.argtypes = [ctypes.c_void_p]
            hwnd = user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()

            def attribute(number, value):
                data = ctypes.c_int(value)
                dwm.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), number, ctypes.byref(data), ctypes.sizeof(data))

            def colorref(rgb):
                return int(rgb[0]) | (int(rgb[1]) << 8) | (int(rgb[2]) << 16)

            attribute(20, 1)                          # dark title bar (Windows 10 and later)
            attribute(35, colorref(BG_TOP))           # caption colour (Windows 11)
            attribute(34, colorref(BG_TOP))           # window border colour (Windows 11)
            attribute(36, colorref((238, 248, 255)))  # title text colour (Windows 11)
        except Exception:
            pass

    # ------------------------------------------------------------ the frame loop
    def _frame(self):
        now = time.perf_counter()
        dt = min(0.05, now - self.clock)
        self.clock = now
        try:
            self._step_tweens(now)
            self._step_hover(dt)
            self._step_toggle(dt)
            self._step_scan(now, dt)
            self._step_snow(now, dt)
            self._step_ice(dt)
        except self.tk.TclError:
            pass   # an item vanished because the screen changed mid-frame
        self.root.after(15, self._frame)

    def animate(self, fn, duration=0.35, delay=0.0, ease=ease_out):
        self.tweens.append({"start": time.perf_counter() + delay, "duration": duration, "fn": fn, "ease": ease})
        fn(0.0)

    def _step_tweens(self, now):
        alive = []
        for tw in self.tweens:
            t = (now - tw["start"]) / tw["duration"]
            if t < 0:
                alive.append(tw)
                continue
            tw["fn"](tw["ease"](min(1.0, t)))
            if t < 1.0:
                alive.append(tw)
        self.tweens = alive

    def slide_in(self, tag, distance, delay=0.0, duration=0.45):
        """Start `tag` shifted by `distance` pixels and glide it into place."""
        state = {"offset": 0.0}

        def place(e):
            target = distance * (1.0 - e)
            self.canvas.move(tag, 0, target - state["offset"])
            state["offset"] = target

        self.animate(place, duration, delay)

    def fade_text(self, item, colour, start, duration=0.4, delay=0.0):
        a, b = _rgb(start), _rgb(colour)
        self.animate(lambda e: self.canvas.itemconfigure(item, fill=_hex(_mix(a, b, e))), duration, delay)

    def _step_hover(self, dt):
        for zone in self.zones:
            target = 1.0 if zone is self.hot else 0.0
            level = zone["level"]
            if abs(level - target) < 0.004:
                continue
            level += (target - level) * min(1.0, dt * 13)
            if abs(level - target) < 0.004:
                level = target
            zone["level"] = level
            for item, normal, hover in zone["items"]:
                self.canvas.itemconfigure(item, fill=_hex(_mix(normal, hover, level)))
            for item, normal, hover in zone["outlines"]:
                self.canvas.itemconfigure(item, outline=_hex(_mix(normal, hover, level)))
            if zone["tag"]:
                lift = -self.px(5) * ease_out(level)
                self.canvas.move(zone["tag"], 0, lift - zone["lift"])
                zone["lift"] = lift

    def _step_toggle(self, dt):
        target = 1.0 if self.deep else 0.0
        if abs(self.deep_level - target) > 0.004:
            self.deep_level += (target - self.deep_level) * min(1.0, dt * 14)
            if abs(self.deep_level - target) <= 0.004:
                self.deep_level = target
            self._draw_toggle()

    def _step_scan(self, now, dt):
        sp = self.spinner
        if not sp:
            return
        sp["angle"] = (sp["angle"] + dt * (46 + 26 * math.sin(now * 1.7))) % 360
        self._place_snowflake(sp["items"], sp["cx"], sp["cy"], sp["size"] * (1.0 + 0.025 * math.sin(now * 2.4)), sp["angle"])
        pulse = 0.5 + 0.5 * math.sin(now * 2.4)
        behind = _mix(BG_TOP, BG_BOTTOM, sp["cy"] / float(self.h))
        self.canvas.itemconfigure(sp["halo"], outline=_hex(_mix(behind, _rgb(GLACIER), 0.12 + 0.3 * pulse)))
        grow = sp["size"] * (0.59 + 0.05 * pulse)
        self.canvas.coords(sp["halo"], sp["cx"] - grow, sp["cy"] - grow, sp["cx"] + grow, sp["cy"] + grow)
        if abs(self.bar_level - self.bar_target) > 0.001:
            self.bar_level += (self.bar_target - self.bar_level) * min(1.0, dt * 4.5)
            x0, y0, x1, y1 = self.bar
            end = x0 + max(self.px(8), int((x1 - x0) * self.bar_level))
            self.canvas.coords(sp["fill"], *self._pill_points(x0, y0, end, y1))

    def _step_snow(self, now, dt):
        for flake in self.snow:
            flake["y"] += flake["vy"] * dt
            if flake["y"] > self.h + 6:
                flake["y"], flake["x"] = -6, random.uniform(0, self.w)
            x = flake["x"] + math.sin(now * 0.6 + flake["phase"]) * flake["sway"]
            r = flake["r"]
            behind = _mix(BG_TOP, BG_BOTTOM, min(1.0, max(0.0, flake["y"] / self.h)))
            self.canvas.coords(flake["item"], x - r, flake["y"] - r, x + r, flake["y"] + r)
            self.canvas.itemconfigure(flake["item"], fill=_hex(_mix(behind, _rgb(ICE), flake["shade"])))

    # ------------------------------------------------------------ ice particles
    def _spawn_ice(self, x, y):
        lx, ly = self.last_ice
        if abs(x - lx) + abs(y - ly) < self.px(5) or len(self.ice) >= 110:
            return
        self.last_ice = (x, y)
        for _ in range(2):
            angle, speed = random.uniform(0, 2 * math.pi), random.uniform(8, 60) * self.s
            kind = random.choice(("flake", "flake", "shard", "dot"))
            part = {"x": x + random.uniform(-5, 5) * self.s, "y": y + random.uniform(-5, 5) * self.s,
                    "vx": math.cos(angle) * speed, "vy": math.sin(angle) * speed - 14 * self.s,
                    "life": 1.0, "decay": random.uniform(0.8, 1.6), "size": random.uniform(2.5, 6.0) * self.s,
                    "kind": kind, "spin": random.uniform(0, math.pi), "turn": random.uniform(-3, 3),
                    "colour": random.choice(((238, 248, 255), (182, 218, 239), (108, 195, 240)))}
            if kind == "dot":
                part["item"] = self.canvas.create_oval(0, 0, 0, 0, outline="", tags="ice")
            elif kind == "shard":
                part["item"] = self.canvas.create_polygon(0, 0, 0, 0, 0, 0, outline="", tags="ice")
            else:
                part["item"] = self.canvas.create_line(0, 0, 0, 0, width=max(1, self.px(1)), tags="ice")
            self.ice.append(part)

    def _step_ice(self, dt):
        c = self.canvas
        alive = []
        for part in self.ice:
            part["life"] -= part["decay"] * dt
            if part["life"] <= 0:
                c.delete(part["item"])
                continue
            part["x"] += part["vx"] * dt
            part["y"] += part["vy"] * dt
            part["vx"] *= 1.0 - min(1.0, dt * 1.8)        # air drag
            part["vy"] += 70 * self.s * dt                 # ice drifts down
            part["spin"] += part["turn"] * dt
            fade = ease_out(part["life"])
            x, y, r = part["x"], part["y"], part["size"] * (0.35 + 0.65 * fade)
            behind = _mix(BG_TOP, BG_BOTTOM, min(1.0, max(0.0, y / self.h)))
            colour = _hex(_mix(behind, part["colour"], fade))   # fades into the background
            if part["kind"] == "dot":
                c.coords(part["item"], x - r / 2, y - r / 2, x + r / 2, y + r / 2)
            elif part["kind"] == "shard":
                a = part["spin"]
                c.coords(part["item"], x + math.cos(a) * r, y + math.sin(a) * r,
                         x + math.cos(a + 1.57) * r * 0.45, y + math.sin(a + 1.57) * r * 0.45,
                         x - math.cos(a) * r, y - math.sin(a) * r,
                         x - math.cos(a + 1.57) * r * 0.45, y - math.sin(a + 1.57) * r * 0.45)
            else:   # a six-armed flake drawn as one line through the centre
                pts = []
                for k in range(6):
                    a = part["spin"] + k * math.pi / 3
                    pts += [x, y, x + math.cos(a) * r, y + math.sin(a) * r]
                c.coords(part["item"], *pts)
            c.itemconfigure(part["item"], fill=colour)
            alive.append(part)
        self.ice = alive
        if alive:
            c.tag_raise("ice")

    # ------------------------------------------------------------ drawing helpers
    def _pill_points(self, x0, y0, x1, y1, r=None):
        r = (y1 - y0) // 2 if r is None else r
        return [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1, x1 - r, y1,
                x0 + r, y1, x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]

    def rrect(self, x0, y0, x1, y1, r, **kw):
        return self.canvas.create_polygon(self._pill_points(x0, y0, x1, y1, r), smooth=True, **kw)

    def _snowflake_points(self, cx, cy, size, angle):
        """Coordinates for the six arms and their two ridge lines each."""
        scale = size / 500.0
        arms, ridges = [], []
        for k in range(6):
            a = math.radians(60 * k + angle)
            ca, sa = math.cos(a), math.sin(a)

            def at(pt, ca=ca, sa=sa):
                return [cx + (pt[0] * ca - pt[1] * sa) * scale, cy + (pt[0] * sa + pt[1] * ca) * scale]

            arms.append([v for pt in snowflake.LAMBDA for v in at(pt)])
            ridges += [at(p0) + at(p1) for p0, p1 in snowflake.RIDGES]
        return arms, ridges

    def snowflake_items(self, cx, cy, size, c1, c2, angle=0.0, tag="", ridge=None):
        arms, ridges = self._snowflake_points(cx, cy, size, angle)
        items = {"arms": [], "ridges": []}
        for k, pts in enumerate(arms):
            items["arms"].append(self.canvas.create_polygon(pts, fill=c1 if k % 2 == 0 else c2, outline="", tags=tag))
        if ridge:
            for pts in ridges:
                items["ridges"].append(self.canvas.create_line(pts, fill=ridge, width=max(1, self.px(1)), tags=tag))
        return items

    def _place_snowflake(self, items, cx, cy, size, angle):
        arms, ridges = self._snowflake_points(cx, cy, size, angle)
        for item, pts in zip(items["arms"], arms):
            self.canvas.coords(item, *pts)
        for item, pts in zip(items["ridges"], ridges):
            self.canvas.coords(item, *pts)

    def logo(self, cx, cy, size, tag):
        """The glowing logo as a picture (falls back to flat shapes if the picture cannot be made)."""
        try:
            if size not in self.images:
                data = self.png.get(size) or snowflake.png_bytes(size)
                self.images[size] = self.tk.PhotoImage(data=base64.b64encode(data))
            self.canvas.create_image(cx, cy, image=self.images[size], tags=tag)
        except Exception:
            self.snowflake_items(cx, cy, size * 0.88, FROST, "#8fd0f2", tag=tag, ridge="#ffffff")

    def backdrop(self):
        c = self.canvas
        if self.text is not None:
            self.text.destroy()
            self.text = None
        c.delete("all")
        self.tweens, self.ice, self.zones, self.hot, self.spinner = [], [], [], None, None
        c.configure(cursor="")
        band = self.px(4)
        for y in range(0, self.h, band):
            c.create_rectangle(0, y, self.w, y + band, fill=_hex(_mix(BG_TOP, BG_BOTTOM, y / self.h)), outline="")
        self.snowflake_items(self.w - self.px(110), self.h - self.px(70), self.px(560), "#0e2b45", "#0c2740")
        for flake in self.snow:
            flake["item"] = c.create_oval(0, 0, 0, 0, outline="", tags="snow")

    def header(self, compact=False):
        c, p = self.canvas, self.px
        if compact:
            self.logo(p(58), p(46), p(60), "hdr")
            c.create_text(p(96), p(46), text="nix tool", anchor="w", font=self.f["h1"], fill=FROST, tags="hdr")
        else:
            self.logo(p(86), p(82), p(104), "hdr")
            c.create_text(p(146), p(68), text="nix tool", anchor="w", font=self.f["title"], fill=FROST, tags="hdr")
            c.create_text(p(149), p(106), text="M I N E C R A F T    S C R E E N S H A R E    S C A N N E R", anchor="w",
                          font=self.f["small"], fill=GLACIER, tags="hdr")
        c.create_text(self.w - p(48), p(46 if compact else 68), anchor="e", font=self.f["small"], fill=DIM, tags="hdr",
                      text="v%s   signatures %s" % (__version__, self.signature_version))

    def zone(self, box, action, items=(), outlines=(), tag=None, name=None):
        entry = {"box": box, "action": action, "level": 0.0, "lift": 0.0, "tag": tag, "name": name,
                 "items": [(i, _rgb(a), _rgb(b)) for i, a, b in items],
                 "outlines": [(i, _rgb(a), _rgb(b)) for i, a, b in outlines]}
        self.zones.append(entry)
        return entry

    def pill(self, x0, y0, x1, y1, label, action, primary=True, tag="btns"):
        fill, hover, fg = (GLACIER, "#b4e3fb", "#06202f") if primary else (CARD, CARD_HOVER, FROST)
        item = self.rrect(x0, y0, x1, y1, (y1 - y0) // 2, fill=fill, outline="" if primary else LINE, tags=tag)
        self.canvas.create_text((x0 + x1) // 2, (y0 + y1) // 2, text=label, font=self.f["button"], fill=fg, tags=tag)
        self.zone((x0, y0, x1, y1), action, [(item, fill, hover)])

    # ------------------------------------------------------------ pointer handling
    def _zone_at(self, x, y):
        for zone in reversed(self.zones):
            x0, y0, x1, y1 = zone["box"]
            if x0 <= x <= x1 and y0 <= y <= y1:
                return zone
        return None

    def _set_hot(self, zone):
        if zone is not self.hot:
            self.hot = zone
            self.canvas.configure(cursor="hand2" if zone else "")

    def _motion(self, event):
        self._set_hot(self._zone_at(event.x, event.y))
        self._spawn_ice(event.x, event.y)

    def _click(self, event):
        zone = self._zone_at(event.x, event.y)
        if zone:
            zone["action"]()

    # ------------------------------------------------------------ screen 1: home
    def show_home(self):
        c, p = self.canvas, self.px
        self.backdrop()
        self.header()
        c.create_text(p(48), p(170), text="What do you want to check?", anchor="w", font=self.f["h2"], fill=FROST, tags="ask")
        gap, left, top, bottom = p(24), p(48), p(196), p(484)
        width = (self.w - 2 * left - gap) // 2
        for i, card in enumerate(CARDS):
            tag = "card%d" % i
            x0 = left + i * (width + gap)
            x1 = x0 + width
            box = self.rrect(x0, top, x1, bottom, p(22), fill=CARD, outline=LINE, width=1, tags=tag)
            self._card_icon(card["scope"], x0 + p(54), top + p(50), tag)
            c.create_text(x0 + p(28), top + p(100), text=card["title"], anchor="w", font=self.f["h2"], fill=FROST, tags=tag)
            c.create_text(x0 + p(28), top + p(120), text=card["text"], anchor="nw", width=width - p(56),
                          font=self.f["body"], fill=ICE, tags=tag)
            for n, point in enumerate(card["points"]):
                yy = top + p(172) + n * p(20)
                c.create_oval(x0 + p(30), yy - p(2), x0 + p(35), yy + p(3), fill=GLACIER, outline="", tags=tag)
                c.create_text(x0 + p(44), yy, text=point, anchor="w", font=self.f["small"], fill=DIM, tags=tag)
            by1 = bottom - p(22)
            button = self.rrect(x0 + p(28), by1 - p(38), x0 + p(168), by1, p(19), fill=GLACIER, outline="", tags=tag)
            c.create_text(x0 + p(98), by1 - p(19), text=card["button"], font=self.f["button"], fill="#06202f", tags=tag)
            c.create_text(x1 - p(28), by1 - p(19), text=card["time"], anchor="e", font=self.f["small"], fill=DIM, tags=tag)
            self.zone((x0, top, x1, bottom), lambda s=card["scope"]: self.start(s),
                      [(box, CARD, CARD_HOVER), (button, GLACIER, "#b4e3fb")], [(box, LINE, GLACIER)], tag=tag)
            self.slide_in(tag, p(34), delay=0.10 + 0.09 * i, duration=0.55)
        self.deep_level = 1.0 if self.deep else 0.0
        self._draw_toggle()
        self.zone((p(48), p(502), self.w - p(48), p(534)), self._toggle_deep, name="deep")
        c.create_text(p(48), p(560), text=CONSENT, anchor="nw", width=self.w - p(96), font=self.f["small"], fill=DIM, tags="foot")
        self.slide_in("hdr", -p(18), duration=0.5)
        self.slide_in("ask", p(14), delay=0.05)
        self.slide_in("deep", p(20), delay=0.26)
        self.slide_in("foot", p(20), delay=0.32)

    def _card_icon(self, scope, cx, cy, tag):
        c, p = self.canvas, self.px
        c.create_oval(cx - p(26), cy - p(26), cx + p(26), cy + p(26), fill="#123653", outline=LINE, tags=tag)
        if scope == "game":   # a crosshair
            c.create_oval(cx - p(11), cy - p(11), cx + p(11), cy + p(11), outline=GLACIER, width=p(2), tags=tag)
            c.create_oval(cx - p(3), cy - p(3), cx + p(3), cy + p(3), fill=FROST, outline="", tags=tag)
            for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0)):
                c.create_line(cx + dx * p(8), cy + dy * p(8), cx + dx * p(17), cy + dy * p(17), fill=GLACIER,
                              width=p(2), tags=tag)
        else:                 # a monitor
            c.create_rectangle(cx - p(14), cy - p(11), cx + p(14), cy + p(6), outline=GLACIER, width=p(2), tags=tag)
            c.create_line(cx, cy + p(6), cx, cy + p(12), fill=GLACIER, width=p(2), tags=tag)
            c.create_line(cx - p(8), cy + p(13), cx + p(8), cy + p(13), fill=GLACIER, width=p(2), tags=tag)
            c.create_line(cx - p(8), cy - p(3), cx + p(8), cy - p(3), fill=FROST, width=p(2), tags=tag)

    def _draw_toggle(self):
        """The deep-scan switch; self.deep_level (0..1) is where the knob currently is."""
        c, p = self.canvas, self.px
        moved = c.coords("deeplabel")
        dy = (moved[1] - (p(506) + p(12))) if moved else 0   # keep any slide-in offset while redrawing
        c.delete("deepswitch")
        x0, y0 = p(48), p(506) + dy
        x1, y1 = x0 + p(44), y0 + p(24)
        level = self.deep_level
        c.create_polygon(self._pill_points(x0, y0, x1, y1), smooth=True, outline="", tags=("deep", "deepswitch"),
                         fill=_hex(_mix(_rgb("#1b3f5c"), _rgb(GLACIER), level)))
        knob = x0 + p(3) + (p(44) - p(24)) * ease_in_out(level)
        c.create_oval(knob, y0 + p(3), knob + p(18), y1 - p(3), fill=FROST, outline="", tags=("deep", "deepswitch"))
        if not moved:
            c.create_text(x1 + p(12), y0 + p(12), anchor="w", font=self.f["body"], fill=ICE, tags=("deep", "deeplabel"),
                          text="Deep scan: also search inside every class file for cheat names (slower, catches obfuscated jars)")

    def _toggle_deep(self):
        self.deep = not self.deep

    # ------------------------------------------------------------ screen 2: scanning
    def start(self, scope):
        if self.busy:
            return
        self.busy = True
        c, p = self.canvas, self.px
        self.backdrop()
        self.header(compact=True)
        cx, cy = self.w // 2, p(236)
        halo = c.create_oval(0, 0, 0, 0, outline=LINE, width=p(2), tags="spin")
        items = self.snowflake_items(cx, cy, p(200), FROST, "#8fd0f2", tag="spin", ridge="#d5edfb")
        title = "Scanning the running game" if scope == "game" else "Scanning this PC"
        head = c.create_text(self.w // 2, p(400), text=title, font=self.f["h1"], fill=FROST, tags="scan")
        self.step_text = c.create_text(self.w // 2, p(440), text="Starting...", font=self.f["body"], fill=ICE, tags="scan")
        self.bar = (self.w // 2 - p(170), p(472), self.w // 2 + p(170), p(480))
        self.rrect(*self.bar, p(4), fill="#143652", outline="", tags="scan")
        fill = c.create_polygon(self._pill_points(self.bar[0], self.bar[1], self.bar[0] + p(8), self.bar[3]),
                                smooth=True, fill=GLACIER, outline="", tags="scan")
        c.create_text(self.w // 2, p(520), font=self.f["small"], fill=DIM, tags="scan",
                      text="Read-only. Keep Minecraft open until the scan finishes.")
        self.bar_level, self.bar_target = 0.0, 0.04
        spinner = {"items": items, "halo": halo, "fill": fill, "cx": cx, "cy": cy, "size": p(200) * 0.4, "angle": 0.0}
        self.spinner = spinner

        def grow(e):     # the snowflake grows in from small
            spinner["size"] = p(200) * (0.4 + 0.6 * e)

        self.animate(grow, 0.6)
        self.slide_in("hdr", -p(18), duration=0.45)
        self.slide_in("scan", p(26), delay=0.06, duration=0.5)
        self.fade_text(head, FROST, _hex(_mix(BG_TOP, BG_BOTTOM, 0.6)), 0.5)
        threading.Thread(target=self._worker, args=(scope, self.deep), daemon=True).start()
        self.root.after(60, self._poll)

    def _worker(self, scope, deep):
        try:
            ctx = Context(signatures.load(), home=self.home, deep=deep)
            system, found, games, seconds = cli.run_scan(
                ctx, scope=scope, progress=lambda i, total, text: self.queue.put(("step", i, total, text)))
            data = report.build(ctx, system, found, games, seconds, scope)
            try:
                html_path = report.save(data, self.out_dir)[0]
            except OSError as exc:
                html_path = ""
                data["notes"].append("The report file could not be saved: %s" % exc)
            self.queue.put(("done", data, html_path))
        except Exception as exc:   # show it rather than dying silently in a windowed exe
            self.queue.put(("error", "%s: %s" % (type(exc).__name__, exc)))

    def _poll(self):
        try:
            while True:
                message = self.queue.get_nowait()
                if message[0] == "step":
                    _, index, total, text = message
                    self.canvas.itemconfigure(self.step_text, text="%s  (%d of %d)" % (text, index, total))
                    self.fade_text(self.step_text, ICE, _hex(_mix(BG_TOP, BG_BOTTOM, 0.7)), 0.3)
                    self.bar_target = (index - 0.4) / float(total)
                elif message[0] == "done":
                    self.busy = False
                    self.show_results(message[1], message[2])
                    return
                else:
                    self.busy = False
                    self.show_results({"verdict": "error", "error": message[1], "findings": [], "client_traces": {},
                                       "notes": [], "counts": {"detected": 0, "suspicious": 0, "info": 0},
                                       "scope": "pc", "duration_seconds": 0, "games": []}, "")
                    return
        except queue.Empty:
            pass
        self.root.after(60, self._poll)

    # ------------------------------------------------------------ screen 3: results
    def show_results(self, data, html_path):
        tk, c, p = self.tk, self.canvas, self.px
        self.backdrop()
        self.header(compact=True)
        self.report_path = html_path
        verdict = data["verdict"]
        colour, tint = SEVERITY[verdict]
        if verdict == "error":
            word, sentence = "SCAN FAILED", data["error"]
        else:
            word, sentence = report.VERDICTS[verdict]
        x0, x1, y0, y1 = p(48), self.w - p(48), p(88), p(176)
        self.rrect(x0, y0, x1, y1, p(18), fill=tint, outline=colour, width=1, tags="banner")
        big = c.create_text(x0 + p(26), y0 + p(30), text=word, anchor="w", font=self.f["verdict"], fill=colour, tags="banner")
        c.create_text(x0 + p(26), y0 + p(62), text=sentence, anchor="w", width=x1 - x0 - p(52), font=self.f["body"],
                      fill=FROST, tags="banner")
        counts = data["counts"]
        tally = c.create_text(x1 - p(26), y0 + p(30), anchor="e", font=self.f["small"], fill=ICE, tags="banner")
        scope = "current game" if data["scope"] == "game" else "whole PC"

        def count_up(e):
            c.itemconfigure(tally, text="%d detected   %d suspicious   %d info   |   %s, %.1fs" % (
                round(counts["detected"] * e), round(counts["suspicious"] * e), round(counts["info"] * e),
                scope, data["duration_seconds"]))

        self.animate(count_up, 0.9, 0.15)
        self.fade_text(big, colour, tint, 0.6, 0.05)

        ty0, ty1 = p(192), self.h - p(78)
        self.text = text = tk.Text(c, bg=PANEL, fg=FROST, relief="flat", bd=0, highlightthickness=1,
                                   highlightbackground=LINE, highlightcolor=LINE, wrap="word", padx=p(18), pady=p(12),
                                   font=self.f["body"], cursor="arrow", insertwidth=0, spacing1=1, spacing3=1)
        c.create_window(x0, ty0, anchor="nw", window=text, width=x1 - x0, height=ty1 - ty0, tags="panel")
        self._fill_results(text, data)
        text.configure(state="disabled")

        by0, by1 = self.h - p(58), self.h - p(20)
        if html_path:
            self.pill(x0, by0, x0 + p(190), by1, "Open full report", self._open_report)
            self.pill(x0 + p(202), by0, x0 + p(392), by1, "Open report folder", self._open_folder, primary=False)
        self.pill(x1 - p(160), by0, x1, by1, "Back to start", self.show_home, primary=False)
        self.slide_in("hdr", -p(18), duration=0.45)
        self.slide_in("banner", -p(26), delay=0.04, duration=0.5)
        self.slide_in("panel", p(30), delay=0.10, duration=0.55)
        self.slide_in("btns", p(24), delay=0.18, duration=0.5)

    def _fill_results(self, text, data):
        f, p = self.f, self.px
        text.tag_configure("h", font=f["h3"], foreground=GLACIER, spacing1=p(12), spacing3=p(6))
        text.tag_configure("title", font=f["h3"], foreground=FROST)
        text.tag_configure("where", foreground=ICE, lmargin1=p(24), lmargin2=p(24))
        text.tag_configure("path", font=f["mono"], foreground="#cfe9f8", lmargin1=p(24), lmargin2=p(24))
        text.tag_configure("dim", foreground=DIM, lmargin1=p(24), lmargin2=p(24))
        text.tag_configure("plain", foreground=ICE)
        for name in ("detected", "suspicious", "info"):
            text.tag_configure(name, font=f["h3"], foreground=SEVERITY[name][0])

        def put(value, tag="plain"):
            text.insert("end", value, tag)

        findings = data["findings"]
        if data["verdict"] == "nogame":
            put("Start Minecraft, join the server you were asked to join, then press Back to start and scan again.\n")
        if data["client_traces"]:
            put("Where client traces were found\n", "h")
            for client, items in data["client_traces"].items():
                put(client, "title")
                put("   %d place%s\n" % (len(items), "" if len(items) == 1 else "s"), "plain")
                for item in items:
                    put("\u25cf ", item["severity"])
                    put("%s\n" % item["location"], "where")
                    put("%s\n" % item["path"], "path")
        game_only = data["scope"] == "game"
        main = [x for x in findings if x["severity"] != "info" or (game_only and x["category"] == "process")]
        rest = [x for x in findings if x not in main]
        for heading, items in (("Findings", main), ("Background info (%d)" % len(rest), rest)):
            if not items and heading != "Findings":
                continue
            put(heading + "\n", "h")
            if not items:
                put("Nothing was flagged.\n")
            for item in items:
                put({"detected": "DETECTED  ", "suspicious": "SUSPICIOUS  ", "info": "INFO  "}[item["severity"]], item["severity"])
                put(item["title"] + "\n", "title")
                if item["location"] or item["path"]:
                    put("Found in: %s\n" % item["location"], "where")
                    if item["path"]:
                        put(item["path"] + "\n", "path")
                if item["detail"]:
                    put(item["detail"] + "\n", "dim")
                for evidence in item["evidence"]:
                    put(evidence + "\n", "path")
                put("\n")
        if data["notes"]:
            put("Not checked / notes\n", "h")
            for note in data["notes"]:
                put(note + "\n", "dim")
        if self.report_path:
            put("Report file\n", "h")
            put(self.report_path + "\n", "path")
            if data.get("fingerprint"):
                put("fingerprint %s\n" % data["fingerprint"], "dim")

    def _open_report(self):
        try:
            webbrowser.open(pathlib.Path(self.report_path).as_uri())
        except Exception:
            pass

    def _open_folder(self):
        try:
            webbrowser.open(pathlib.Path(os.path.dirname(self.report_path)).as_uri())
        except Exception:
            pass


def _dpi_aware():
    if os.name != "nt":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main(home=None, out_dir=None, auto=None):
    """Open the window. auto="game" or "pc" starts that scan straight away."""
    try:
        import tkinter as tk
    except ImportError:
        import sys
        print("nix-tool: the window needs tkinter, which this Python does not have. Install it "
              "(Debian/Ubuntu: python3-tk, Arch: tk, Fedora: python3-tkinter, NixOS: python3Packages.tkinter) "
              "or run without --gui.", file=sys.stderr)
        return 3
    _dpi_aware()
    root = tk.Tk()
    app = App(root, home=home, out_dir=out_dir)
    if auto in ("game", "pc"):
        root.after(700, lambda: app.start(auto))
    root.mainloop()
    return 0
