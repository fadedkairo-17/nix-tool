"""Reads game logs: which mods were loaded, and cheat client names in log lines."""
import gzip
import os
import re

from .core import fmt_time

MAX_LOG_BYTES = 16 * 1024 * 1024
_LIST_START = re.compile(r"Loading \d+ mods?:(.*)$")
_LIST_ITEM = re.compile(r"^[\s|]*(?:\\--|\|--|-) ([A-Za-z0-9_.\-]+) (\S+)")


def read_log(path):
    try:
        opener = gzip.open if path.lower().endswith(".gz") else open
        with opener(path, "rb") as fh:
            return fh.read(MAX_LOG_BYTES).decode("utf-8", "replace")
    except (OSError, EOFError, ValueError):
        return ""


def loaded_mod_ids(text):
    """Mod ids from the Fabric / Quilt "Loading N mods:" block (both old and new formats)."""
    ids, lines = [], text.splitlines()
    for i, line in enumerate(lines):
        m = _LIST_START.search(line)
        if not m:
            continue
        rest = m.group(1).strip()
        if rest:
            for item in rest.split(","):
                token = item.strip().split("@")[0].split(" ")[0]
                if token:
                    ids.append(token)
            continue
        for follow in lines[i + 1:]:
            item = _LIST_ITEM.match(follow)
            if not item:
                break
            ids.append(item.group(1))
    return ids


def _line_at(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start: end if end >= 0 else len(text)].strip()


def scan(ctx, inst):
    logs_dir = os.path.join(inst.path, "logs")
    label = "%s (%s)" % (inst.launcher, inst.name)
    try:
        names = os.listdir(logs_dir)
    except OSError:
        return
    paths = []
    latest = os.path.join(logs_dir, "latest.log")
    if os.path.isfile(latest):
        paths.append(latest)
    older = []
    for name in names:
        if name.lower().endswith(".log.gz") and not name.lower().startswith("debug"):
            full = os.path.join(logs_dir, name)
            try:
                mtime = os.path.getmtime(full)
            except OSError:
                continue
            if ctx.recent(mtime):
                older.append((mtime, full))
    paths += [full for _, full in sorted(older, reverse=True)[:5]]

    present = set()
    for info in inst.mods:
        present |= {i.lower() for i in info.all_ids}

    for path in paths:
        text = read_log(path)
        if not text:
            continue
        try:
            when = fmt_time(os.path.getmtime(path))
        except OSError:
            when = "unknown"
        where = "%s game log" % label
        ids = loaded_mod_ids(text)
        for mod_id in ids:
            client = ctx.sigs.by_id(mod_id)
            if client:
                ctx.add(client.get("severity", "detected"), "log", "%s was loaded by the game" % client["name"],
                        'the log lists mod id "%s" as loaded (log last written %s)' % (mod_id, when), path,
                        client=client["name"], location=where)
            for d in ctx.sigs.disguises:
                if d.get("standalone"):
                    continue
                if mod_id.lower() in [i.lower() for i in d.get("ids", [])]:
                    ctx.add("info", "log", "%s was loaded by the game" % d["name"],
                            "listed in the log's loaded mods; normal when it comes from %s"
                            % d.get("normal_parent", "its parent mod"), path, client=d["name"], location=where)
        low = text.lower()
        reported = set()
        for client, token, pos in ctx.sigs.name_spans(low):
            if client["name"] in reported:
                continue
            line = _line_at(text, pos)
            around = low[max(0, pos - 1):pos] + low[pos + len(token):pos + len(token) + 1]
            if "[CHAT]" in line or "_" in around:
                continue  # said in chat, or part of a longer identifier such as a scoreboard team name
            reported.add(client["name"])
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "log",
                    "%s mentioned in the game log" % client["name"],
                    'a log line contains "%s" (log last written %s)' % (token, when), path,
                    [line[:240]], client=client["name"], location=where)
        mentioned, example = [], ""
        for term, pos in ctx.sigs.term_spans(text):
            line = _line_at(text, pos)
            if "[CHAT]" in line:
                continue  # people talk about cheats in chat; that is not a trace
            if term not in mentioned:
                mentioned.append(term)
                example = example or line[:240]
        if mentioned:
            ctx.add("suspicious", "log", "Game log mentions cheat features",
                    "outside of chat, the log mentions: %s (log last written %s)" % (", ".join(sorted(mentioned)), when),
                    path, [example], location=where)
        if path == latest and ids and os.path.isdir(os.path.join(inst.path, "mods")):
            missing = sorted({i for i in ids if i.lower() not in present and i.lower() not in ctx.sigs.builtin_ids
                              and not i.lower().startswith("generated_")})
            if missing:
                shown = ", ".join(missing[:15]) + (" and %d more" % (len(missing) - 15) if len(missing) > 15 else "")
                ctx.add("info", "log", "Mods were loaded that are not in the mods folder",
                        "loaded in the last session but not found in this mods folder (launchers that inject "
                        "their own mods cause this too): %s" % shown, path, location=where)
