"""Builds the report data and renders the self-contained HTML report."""
import hashlib
import html
import json
import os
import time

from . import __version__
from .core import fmt_time
from .signatures import DATA_DIR

VERDICTS = {
    "detected": ("DETECTED", "Known cheat signatures were found on this computer."),
    "suspicious": ("REVIEW", "Nothing matched for certain, but some items need a human look."),
    "clean": ("CLEAN", "Nothing matched. This is not proof of innocence: renamed or private cheats can evade any scanner."),
    "nogame": ("NO GAME RUNNING", "Minecraft was not running, so there was nothing to check. Start the game, join the server, then scan again."),
}


def client_traces(findings):
    """{client name: [finding dict, ...]} - every place a given client left a trace."""
    out = {}
    for f in findings:
        if f.client and f.severity != "info":
            out.setdefault(f.client, []).append(f)
    return out


def build(ctx, system, instances, games, duration, scope="pc"):
    findings = ctx.sorted_findings()
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("detected", "suspicious", "info")}
    verdict = "detected" if counts["detected"] else "suspicious" if counts["suspicious"] else "clean"
    if verdict == "clean" and scope == "game" and not games:
        verdict = "nogame"
    data = {
        "tool": "Nix Tool", "version": __version__, "signatures": ctx.sigs.version,
        "generated": fmt_time(ctx.now), "generated_epoch": int(ctx.now), "duration_seconds": round(duration, 2),
        "deep_scan": ctx.deep, "scope": scope, "verdict": verdict, "counts": counts, "system": system,
        "games": [{"pid": p.pid, "started": fmt_time(p.start) if p.start else "unknown",
                   "version": p.arg("--version"), "game_dir": ctx.tidy(p.arg("--gameDir") or p.cwd)} for p in games],
        "instances": [{"launcher": i.launcher, "name": i.name, "path": ctx.tidy(i.path), "running": bool(i.running),
                       "mods": [{"file": m.name, "ids": m.mod_ids, "name": m.label(), "version": m.mod_version,
                                 "loader": m.loader, "size": m.size, "modified": fmt_time(m.mtime),
                                 "sha256": m.sha256, "classes": m.class_count} for m in i.mods]} for i in instances],
        "findings": [f.to_dict() for f in findings],
        "client_traces": {name: [{"severity": f.severity, "location": f.location, "path": f.path, "what": f.title}
                                 for f in items] for name, items in client_traces(findings).items()},
        "notes": list(ctx.notes),
    }
    canon = json.dumps({k: data[k] for k in ("generated_epoch", "findings", "instances", "games")}, sort_keys=True)
    data["fingerprint"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:20]
    return data


def save(data, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(data["generated_epoch"]))
    base = os.path.join(out_dir, "nix-tool-report-%s" % stamp)
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    with open(base + ".html", "w", encoding="utf-8") as fh:
        fh.write(render_html(data))
    return base + ".html", base + ".json"


def _logo():
    try:
        with open(os.path.join(DATA_DIR, "logo.svg"), "r", encoding="utf-8") as fh:
            return fh.read().replace('width="512" height="512"', 'width="84" height="84"')
    except OSError:
        return ""


CSS = """
:root{--bg:#f3f9fd;--card:#ffffffcc;--line:#cfe6f4;--ink:#12283a;--dim:#5b7488;--ice:#2f8fc9;
--det:#c8334a;--det-bg:#fdecef;--sus:#a86a00;--sus-bg:#fff5df;--inf:#2f7fb0;--inf-bg:#e9f5fc;--ok:#1d7f58;--ok-bg:#e6f7ef}
@media(prefers-color-scheme:dark){:root{--bg:#081421;--card:#0f2234cc;--line:#1d3a52;--ink:#e6f4fd;--dim:#8fb0c6;--ice:#7cc6ee;
--det:#ff8496;--det-bg:#3a1520;--sus:#ffcf70;--sus-bg:#35290f;--inf:#8fd0f2;--inf-bg:#102a3d;--ok:#7fe0b4;--ok-bg:#0f2e23}}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(160deg,var(--bg),color-mix(in srgb,var(--bg) 80%,#9fd6f5));
background-attachment:fixed;color:var(--ink);font:15px/1.5 "Segoe UI",Inter,Cantarell,"Noto Sans",system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 64px}
header{display:flex;gap:18px;align-items:center;margin-bottom:22px}
h1{font-weight:300;letter-spacing:.12em;font-size:34px;margin:0}h2{font-weight:600;font-size:17px;margin:30px 0 10px;color:var(--ice);letter-spacing:.04em}
.sub{color:var(--dim);font-size:13px;letter-spacing:.14em;text-transform:uppercase}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin:10px 0;backdrop-filter:blur(6px)}
.verdict{font-size:15px;border-left:6px solid var(--ok);background:var(--ok-bg)}.verdict b{font-size:22px;letter-spacing:.1em;color:var(--ok);display:block}
.verdict.detected{border-color:var(--det);background:var(--det-bg)}.verdict.detected b{color:var(--det)}
.verdict.suspicious{border-color:var(--sus);background:var(--sus-bg)}.verdict.suspicious b{color:var(--sus)}
.verdict.nogame{border-color:var(--inf);background:var(--inf-bg)}.verdict.nogame b{color:var(--inf)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:6px 24px}.grid div span{color:var(--dim);display:block;font-size:12px}
.f{border-left:5px solid var(--inf)}.f.detected{border-color:var(--det)}.f.suspicious{border-color:var(--sus)}
.tag{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.08em;padding:2px 8px;border-radius:99px;margin-right:8px;background:var(--inf-bg);color:var(--inf)}
.tag.detected{background:var(--det-bg);color:var(--det)}.tag.suspicious{background:var(--sus-bg);color:var(--sus)}
.where{margin:6px 0 2px}.where span{color:var(--dim)}code,.path{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:12.5px;word-break:break-all}
.dim{color:var(--dim)}ul{margin:6px 0;padding-left:20px}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--dim);font-weight:600}
details summary{cursor:pointer;font-weight:600}footer{margin-top:36px;color:var(--dim);font-size:12px}
"""


def render_html(data):
    e = html.escape
    sysinfo = data["system"]
    word, text = VERDICTS[data["verdict"]]
    parts = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1">'
             "<title>Nix Tool report %s</title><style>%s</style></head><body><main>" % (e(data["generated"]), CSS),
             '<header>%s<div><h1>nix tool</h1><div class="sub">Minecraft screenshare report</div></div></header>' % _logo(),
             '<div class="card verdict %s"><b>%s</b>%s</div>' % (data["verdict"], word, e(text))]
    cells = [("Generated", data["generated"]), ("Report fingerprint", data["fingerprint"]),
             ("System", sysinfo.get("distro", "")), ("Kernel / release", sysinfo.get("release", "")),
             ("Booted", fmt_time(sysinfo.get("boot_time"))), ("Scan", "%s, %s, %.1fs" % ("current game only" if data.get("scope") == "game" else "whole PC",
                                         "deep" if data["deep_scan"] else "standard", data["duration_seconds"])),
             ("Tool / signatures", "%s / %s" % (data["version"], data["signatures"])),
             ("Findings", "%(detected)d detected, %(suspicious)d suspicious, %(info)d info" % data["counts"])]
    parts.append('<div class="card grid">%s</div>' % "".join("<div><span>%s</span>%s</div>" % (e(k), e(str(v))) for k, v in cells))

    if data["client_traces"]:
        parts.append("<h2>Where client traces were found</h2>")
        for name, items in data["client_traces"].items():
            rows = "".join('<li><span class="tag %s">%s</span>%s <span class="dim">&rarr;</span> <span class="path">%s</span>'
                           '<div class="dim">%s</div></li>' % (i["severity"], i["severity"].upper(), e(i["location"]),
                                                              e(i["path"]), e(i["what"])) for i in items)
            parts.append('<div class="card"><b>%s</b> <span class="dim">&mdash; %d place%s</span><ul>%s</ul></div>'
                         % (e(name), len(items), "" if len(items) == 1 else "s", rows))

    parts.append("<h2>Minecraft</h2>")
    if data["games"]:
        for g in data["games"]:
            parts.append('<div class="card">Running game: pid %d, started %s, version %s<div class="path">%s</div></div>'
                         % (g["pid"], e(g["started"]), e(g["version"] or "unknown"), e(g["game_dir"])))
    else:
        parts.append('<div class="card dim">No running Minecraft process was found during the scan.</div>')

    parts.append("<h2>Findings</h2>")
    if not data["findings"]:
        parts.append('<div class="card dim">No findings.</div>')
    for f in data["findings"]:
        where = " &rarr; ".join(x for x in (e(f["location"]), '<span class="path">%s</span>' % e(f["path"]) if f["path"] else "") if x)
        ev = "".join("<li class='path'>%s</li>" % e(x) for x in f["evidence"])
        parts.append('<div class="card f %s"><span class="tag %s">%s</span><b>%s</b>%s%s%s</div>' % (
            f["severity"], f["severity"], f["severity"].upper(), e(f["title"]),
            '<div class="where"><span>Found in:</span> %s</div>' % where if where else "",
            '<div class="dim">%s</div>' % e(f["detail"]) if f["detail"] else "", "<ul>%s</ul>" % ev if ev else ""))

    parts.append("<h2>Game folders and installed mods</h2>")
    if not data["instances"]:
        parts.append('<div class="card dim">No Minecraft game folders were found.</div>')
    for inst in data["instances"]:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='path'>%s</td></tr>" % (
            e(m["file"]), e(", ".join(m["ids"]) or "-"), e(m["version"] or "-"), e(m["modified"]), e(m["sha256"][:24]))
            for m in inst["mods"])
        table = ("<table><tr><th>File</th><th>Mod id</th><th>Version</th><th>Modified</th><th>SHA-256 (start)</th></tr>%s</table>" % rows
                 if rows else '<div class="dim">No mod jars.</div>')
        parts.append('<div class="card"><details><summary>%s &mdash; %s%s (%d mods)</summary><div class="path dim">%s</div>%s</details></div>'
                     % (e(inst["launcher"]), e(inst["name"]), " &mdash; running" if inst["running"] else "",
                        len(inst["mods"]), e(inst["path"]), table))

    if data["notes"]:
        parts.append("<h2>Not checked / notes</h2><div class='card'><ul>%s</ul></div>" % "".join("<li>%s</li>" % e(n) for n in data["notes"]))
    parts.append("<footer>Generated locally by Nix Tool %s. Read-only scan; nothing was uploaded. The fingerprint lets staff "
                 "check that this file matches what was shown on screen. Heuristic results: a human should review them. "
                 "Logo derived from the NixOS snowflake by Simon Frankau and Tim Cuthbertson (CC BY 4.0); not affiliated with NixOS.</footer>"
                 % e(data["version"]))
    parts.append("</main></body></html>")
    return "".join(parts)
