"""Scans each game folder: mods, versions, libraries, leftover config folders, resource packs."""
import os
import re

from . import jars
from .core import fmt_time

_XRAY_RE = re.compile(r"(?<![a-z])x[-_ ]?ray(?![a-z])", re.I)
_OK_NON_JAR = (".zip", ".litemod", ".disabled", ".old", ".bak", ".off")


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def scan(ctx, inst):
    label = "%s (%s)" % (inst.launcher, inst.name)
    for what, fn in (("mods", _scan_mods), ("versions", _scan_versions), ("leftover settings", _scan_leftovers),
                     ("resource packs", _scan_resourcepacks), ("settings files", _scan_settings_text)):
        ctx.guard("%s of %s" % (what, inst.path), fn, ctx, inst, label)


TEXT_EXT = (".json", ".json5", ".toml", ".txt", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".ini", ".xml")


def _scan_settings_text(ctx, inst, label):
    """Settings files that mention cheat features (clients store one entry per module)."""
    seen = 0
    for sub, depth in (("config", 4), ("", 1)):
        folder = os.path.join(inst.path, sub) if sub else inst.path
        base = folder.rstrip("/\\").count(os.sep)
        for root, dirs, files in os.walk(folder):
            if root.count(os.sep) - base >= depth - 1:
                dirs[:] = []
            for fname in sorted(files):
                if not fname.lower().endswith(TEXT_EXT):
                    continue
                seen += 1
                if seen > 3000:
                    return
                full = os.path.join(root, fname)
                try:
                    if os.path.getsize(full) > 2 * 1024 * 1024:
                        continue
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
                terms = ctx.sigs.terms_in(text)
                if not terms:
                    continue
                first = next(ctx.sigs.term_spans(text), ("", 0))[1]
                start = text.rfind("\n", 0, first) + 1
                end = text.find("\n", first)
                line = text[start: end if end >= 0 else len(text)].strip()[:200]
                ctx.add("detected" if len(terms) >= 4 else "suspicious", "trace",
                        "Settings file mentions cheat features: %s" % fname,
                        "mentions %s" % ", ".join(terms), full, [line],
                        location="%s %s" % (label, "config folder" if sub else "game folder"))


def _scan_mods(ctx, inst, label):
    mods_dir = os.path.join(inst.path, "mods")
    where = "%s mods folder" % label
    started = inst.started
    base_depth = mods_dir.rstrip("/\\").count(os.sep)
    for root, dirs, files in os.walk(mods_dir):
        if root.count(os.sep) - base_depth >= 3:
            dirs[:] = []
        for fname in sorted(files):
            full = os.path.join(root, fname)
            if not jars.is_zip(full):
                continue
            info = jars.analyze(full, ctx.sigs, ctx.deep)
            inst.mods.append(info)
            ctx.guard(full, jars.report, info, ctx, "mod", where)
            low = fname.lower()
            if info.error:
                ctx.note("Could not fully read %s: %s" % (full, info.error))
            if not low.endswith(".jar") and info.class_count:
                if low.endswith(_OK_NON_JAR):
                    ctx.add("info", "mod", "Disabled or renamed mod: %s" % fname,
                            "it is not loaded right now, but it was scanned anyway", full, location=where)
                else:
                    ctx.add("suspicious", "mod", "Jar hidden under another file extension: %s" % fname,
                            "the file contains Java classes but is not named .jar", full, location=where)
            if started and info.mtime > started + 5:
                ctx.add("suspicious", "mod", "Mod file changed after the game started: %s" % fname,
                        "game started %s, file modified %s" % (fmt_time(started), fmt_time(info.mtime)),
                        full, location=where)
            if low.endswith(".jar") and info.class_count and not info.has_metadata and not info.error:
                ctx.add("info", "mod", "Jar without mod metadata: %s" % fname,
                        "no fabric.mod.json / mods.toml inside; most real mods have one", full, location=where)
            if info.class_count and info.packages == [jars.DEFAULT_PACKAGE]:
                ctx.add("suspicious", "mod", "Mod with every class in the default package: %s" % fname,
                        "%d classes and no package names; real mods are not built like this, "
                        "small obfuscated loaders are" % info.class_count, full, location=where)
            if info.is_agent:
                ctx.add("info", "mod", "Jar declares a Java agent: %s" % fname,
                        "its manifest has an Agent-Class or Premain-Class entry", full, location=where)


def _scan_versions(ctx, inst, label):
    versions = os.path.join(inst.path, "versions")
    where = "%s versions folder" % label
    for name in _listdir(versions):
        vdir = os.path.join(versions, name)
        if not os.path.isdir(vdir):
            continue
        for client, token in ctx.sigs.by_version_name(name):
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "mod",
                    "%s game version installed" % client["name"],
                    'a version folder named "%s" exists (matched "%s")' % (name, token), vdir,
                    client=client["name"], location=where)
        for fname in _listdir(vdir):
            full = os.path.join(vdir, fname)
            if fname.lower().endswith(".jar") and jars.is_zip(full):
                jars.report(jars.analyze(full, ctx.sigs, ctx.deep), ctx, "mod", where)
    libs = os.path.join(inst.path, "libraries")
    if os.path.isdir(libs):
        for rel, client in ctx.sigs.libraries:
            path = os.path.join(libs, *rel.split("/"))
            if os.path.isdir(path):
                ctx.add("suspicious", "mod", "%s library folder" % client["name"],
                        "launcher libraries for this client are installed", path,
                        client=client["name"], location="%s libraries folder" % label)


def _scan_leftovers(ctx, inst, label):
    for sub, what in (("", "game folder"), ("config", "config folder")):
        folder = os.path.join(inst.path, sub) if sub else inst.path
        for name in _listdir(folder):
            stem = name if sub == "" else os.path.splitext(name)[0]
            client = ctx.sigs.by_config_dir(name) or ctx.sigs.by_config_dir(stem)
            if not client:
                continue
            full = os.path.join(folder, name)
            if sub == "" and not os.path.isdir(full):
                continue
            try:
                when = fmt_time(os.path.getmtime(full))
            except OSError:
                when = "unknown"
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                    "%s settings left behind" % client["name"],
                    "this client writes its settings here, so it was used in this game folder "
                    "(last changed %s)" % when, full, client=client["name"], location="%s %s" % (label, what))


def _scan_resourcepacks(ctx, inst, label):
    enabled = ""
    try:
        with open(os.path.join(inst.path, "options.txt"), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("resourcePacks:"):
                    enabled = line.lower()
                    break
    except OSError:
        pass
    packs = os.path.join(inst.path, "resourcepacks")
    for name in _listdir(packs):
        if _XRAY_RE.search(name):
            active = name.lower() in enabled
            ctx.add("suspicious", "mod", "X-ray resource pack" + (" (enabled)" if active else ""),
                    "enabled in options.txt" if active else "installed but not currently enabled",
                    os.path.join(packs, name), client="X-ray mod", location="%s resourcepacks folder" % label)
