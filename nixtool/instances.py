"""Finds Minecraft game folders ("instances") for the launchers people actually use."""
import glob
import os
from dataclasses import dataclass, field

MARKERS = ("mods", "versions", "logs", "resourcepacks", "saves", "options.txt")


@dataclass
class Instance:
    path: str
    launcher: str
    running: list = field(default_factory=list)   # Proc objects using this folder
    mods: list = field(default_factory=list)      # JarInfo for every jar in mods/

    @property
    def started(self):
        starts = [p.start for p in self.running if p.start]
        return min(starts) if starts else 0.0

    @property
    def name(self):
        base = os.path.basename(self.path.rstrip("/\\"))
        if base.lower() in (".minecraft", "minecraft"):
            parent = os.path.basename(os.path.dirname(self.path.rstrip("/\\")))
            if parent.lower() not in ("roaming", "", os.path.basename(os.path.expanduser("~")).lower()) and \
                    not parent.startswith("."):
                return parent
        return base


def is_instance(path):
    return os.path.isdir(path) and any(os.path.exists(os.path.join(path, m)) for m in MARKERS)


def _patterns(ctx):
    h, j = ctx.home, os.path.join
    out = []
    if ctx.is_windows:
        roaming = os.environ.get("APPDATA") if ctx.home == os.path.abspath(os.path.expanduser("~")) else None
        roaming = roaming or j(h, "AppData", "Roaming")
        out += [
            ("Minecraft Launcher", j(roaming, ".minecraft")),
            ("Prism Launcher", j(roaming, "PrismLauncher", "instances", "*", ".minecraft")),
            ("Prism Launcher", j(roaming, "PrismLauncher", "instances", "*", "minecraft")),
            ("PolyMC", j(roaming, "PolyMC", "instances", "*", ".minecraft")),
            ("ATLauncher", j(roaming, "ATLauncher", "instances", "*")),
            ("Modrinth App", j(roaming, "ModrinthApp", "profiles", "*")),
            ("Modrinth App", j(roaming, "com.modrinth.theseus", "profiles", "*")),
            ("CurseForge", j(h, "curseforge", "minecraft", "Instances", "*")),
            ("GDLauncher", j(roaming, "gdlauncher_next", "instances", "*")),
            ("Technic", j(roaming, ".technic", "modpacks", "*")),
            ("TLauncher", j(roaming, ".tlauncher")),
            ("Lunar Client", j(h, ".lunarclient", "offline", "multiver")),
            ("Feather", j(roaming, ".feather")),
            ("Badlion", j(roaming, ".minecraft_bl")),
        ]
    else:
        share = j(h, ".local", "share")
        flat = j(h, ".var", "app")
        out += [
            ("Minecraft Launcher", j(h, ".minecraft")),
            ("Minecraft Launcher (Flatpak)", j(flat, "com.mojang.Minecraft", ".minecraft")),
            ("Prism Launcher", j(share, "PrismLauncher", "instances", "*", ".minecraft")),
            ("Prism Launcher", j(share, "PrismLauncher", "instances", "*", "minecraft")),
            ("Prism Launcher (Flatpak)", j(flat, "org.prismlauncher.PrismLauncher", "data", "PrismLauncher", "instances", "*", ".minecraft")),
            ("Prism Launcher (Flatpak)", j(flat, "org.prismlauncher.PrismLauncher", "data", "PrismLauncher", "instances", "*", "minecraft")),
            ("PolyMC", j(share, "PolyMC", "instances", "*", ".minecraft")),
            ("PolyMC (Flatpak)", j(flat, "org.polymc.PolyMC", "data", "PolyMC", "instances", "*", ".minecraft")),
            ("MultiMC", j(share, "multimc", "instances", "*", ".minecraft")),
            ("MultiMC", j(h, ".multimc", "instances", "*", ".minecraft")),
            ("ATLauncher", j(share, "atlauncher", "instances", "*")),
            ("ATLauncher (Flatpak)", j(flat, "com.atlauncher.ATLauncher", "data", "instances", "*")),
            ("Modrinth App", j(share, "ModrinthApp", "profiles", "*")),
            ("Modrinth App", j(share, "com.modrinth.theseus", "profiles", "*")),
            ("Modrinth App (Flatpak)", j(flat, "com.modrinth.ModrinthApp", "data", "ModrinthApp", "profiles", "*")),
            ("GDLauncher", j(share, "gdlauncher_next", "instances", "*")),
            ("GDLauncher", j(h, ".config", "gdlauncher_next", "instances", "*")),
            ("CurseForge", j(h, "Documents", "curseforge", "minecraft", "Instances", "*")),
            ("Technic", j(h, ".technic", "modpacks", "*")),
            ("TLauncher", j(h, ".tlauncher")),
            ("Lunar Client", j(h, ".lunarclient", "offline", "multiver")),
            ("Feather", j(h, ".feather")),
        ]
        if ctx.system == "Darwin":
            support = j(h, "Library", "Application Support")
            out += [("Minecraft Launcher", j(support, "minecraft")),
                    ("Prism Launcher", j(support, "PrismLauncher", "instances", "*", ".minecraft")),
                    ("Prism Launcher", j(support, "PrismLauncher", "instances", "*", "minecraft"))]
    return out


def discover(ctx, games=()):
    found, seen = [], {}

    def add(path, launcher):
        key = os.path.normcase(os.path.realpath(path))
        if key in seen:
            return seen[key]
        inst = Instance(path=os.path.abspath(path), launcher=launcher)
        seen[key] = inst
        found.append(inst)
        return inst

    for launcher, pattern in _patterns(ctx):
        for path in sorted(glob.glob(pattern)):
            if is_instance(path):
                add(path, launcher)
    for extra in ctx.extra_paths:
        hits = [c for c in (extra, os.path.join(extra, ".minecraft"), os.path.join(extra, "minecraft")) if is_instance(c)]
        if hits:
            for path in hits:
                add(path, "custom path")
        elif os.path.isdir(extra):
            add(extra, "custom path")
        else:
            ctx.note("--path %s is not a folder; skipped." % extra)
    for p in games:
        game_dir = p.arg("--gameDir") or p.cwd
        if game_dir and os.path.isdir(game_dir):
            add(game_dir, "running game").running.append(p)
    return found
