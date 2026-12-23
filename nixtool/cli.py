"""Command line entry point."""
import argparse
import json
import os
import sys
import time

from . import __version__, instances, procs, report, scan_logs, scan_mods, scan_procs, scan_traces, signatures, sysinfo
from .core import Context, fmt_time
from .ui import UI

CONSENT = """Nix Tool is about to scan THIS computer for Minecraft cheat traces.

It will look at:
  - running programs (and the details of the Minecraft Java process)
  - Minecraft game folders: mods, versions, logs, resource packs, settings
  - file names in Downloads, Desktop, your home folder, temp and the trash / recycle bin
  - on Windows, the list of programs you recently started (only matches are reported)

It only reads. It changes nothing, uploads nothing and contains no network code.
Results are printed here and saved as a report file on this computer.
"""


def parse_args(argv):
    ap = argparse.ArgumentParser(prog="nix-tool", description="Nix Tool - a transparent, read-only Minecraft screenshare scanner.")
    ap.add_argument("-y", "--yes", action="store_true", help="skip the consent prompt (you already agreed to the scan)")
    ap.add_argument("--game", action="store_true", help="only scan the Minecraft that is running right now "
                    "(its process, loaded/injected code, mods and log) instead of the whole PC")
    ap.add_argument("--gui", action="store_true", help="open the main screen window instead of scanning in the terminal")
    ap.add_argument("--deep", action="store_true", help="also search inside every class file for cheat strings (slower)")
    ap.add_argument("--path", action="append", default=[], metavar="DIR", help="extra Minecraft folder to scan (repeatable)")
    ap.add_argument("--out", default="nix-tool-reports", metavar="DIR", help="where to save the HTML/JSON report (default: ./nix-tool-reports)")
    ap.add_argument("--no-report", action="store_true", help="do not write report files")
    ap.add_argument("--json", action="store_true", help="print the report as JSON instead of the normal output (implies --yes)")
    ap.add_argument("--recent-hours", type=int, default=48, metavar="N", help="how far back 'recent' deletions and old logs go (default: 48)")
    ap.add_argument("--full-paths", action="store_true", help="show full paths instead of shortening the home folder to ~")
    ap.add_argument("--show-info", action="store_true", help="list every INFO item in the terminal (they are always in the report file)")
    ap.add_argument("--no-color", action="store_true", help="plain output without colours")
    ap.add_argument("--no-pause", action="store_true", help="(Windows exe) do not wait for Enter before the window closes")
    ap.add_argument("--signatures", metavar="FILE", help="use another signatures.json")
    ap.add_argument("--home", metavar="DIR", help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version="nix-tool %s" % __version__)
    return ap.parse_args(argv)


def run_scan(ctx, ui=None, scope="pc", progress=None):
    """Run the scanners. scope "pc" = everything, "game" = only the Minecraft running right now.

    Returns (system, instances, games, seconds). progress(index, total, text) is called per step."""
    started = time.time()
    full = scope != "game"
    steps = ["Reading system information", "Checking running programs",
             "Finding Minecraft folders" if full else "Locating the running game's folder",
             "Scanning mods and versions", "Reading game logs"]
    if full:
        steps.append("Looking for leftover traces")

    def step(i):
        if ui:
            ui.step(i + 1, len(steps), steps[i])
        if progress:
            progress(i + 1, len(steps), steps[i])

    step(0)
    system = sysinfo.gather(ctx)
    step(1)
    games = ctx.guard("running programs", lambda: scan_procs.scan(ctx, procs.list_processes(ctx)), default=[])
    step(2)
    found = instances.discover(ctx, games)
    if not full:
        found = [inst for inst in found if inst.running]
    step(3)
    for inst in found:
        ctx.guard("mods of %s" % inst.path, scan_mods.scan, ctx, inst)
    step(4)
    for inst in found:
        ctx.guard("logs of %s" % inst.path, scan_logs.scan, ctx, inst)
    if full:
        step(5)
        ctx.guard("leftover traces", scan_traces.scan, ctx, skip_roots=[i.path for i in found])
        if not found:
            ctx.note("No Minecraft game folders were found. Use --path DIR if the game lives somewhere unusual.")
    elif games and not found:
        ctx.note("The running game's folder could not be located (no --gameDir argument and no readable "
                 "working directory), so only the process itself was checked.")
    return system, found, games, time.time() - started


def print_report(ui, ctx, data, found, show_info):
    sysinfo_ = data["system"]
    ui.heading("System")
    ui.kv("OS", sysinfo_.get("distro", ""))
    ui.kv("Booted", fmt_time(sysinfo_.get("boot_time")))
    ui.kv("Scan", "%s, %s, %.1fs, signatures %s" % ("current game only" if data["scope"] == "game" else "whole PC",
                                                    "deep" if ctx.deep else "standard", data["duration_seconds"], ctx.sigs.version))

    ui.heading("Minecraft")
    if data["games"]:
        for g in data["games"]:
            ui.kv("Running", "pid %d, started %s, version %s" % (g["pid"], g["started"], g["version"] or "unknown"))
            ui.kv("", g["game_dir"])
    else:
        ui.kv("Running", "no Minecraft process found")
    for inst in found:
        ui.kv("Game folder", "%s (%s) - %d mods%s" % (inst.launcher, inst.name, len(inst.mods), ", running" if inst.running else ""))
        ui.kv("", ctx.tidy(inst.path))

    findings = ctx.sorted_findings()
    ui.heading("Findings")
    game_only = data["scope"] == "game"   # there, what is loaded into the game is the whole point
    shown = [f for f in findings if show_info or f.severity != "info" or (game_only and f.category == "process")]
    if not shown:
        ui.line("  " + ui.c("%s nothing flagged" % ui.sym["clean"], "clean", True))
    for f in shown:
        ui.finding(f)
        ui.line()
    hidden = len(findings) - len(shown)
    if hidden:
        ui.line(ui.c("  + %d INFO item%s (in the report file, or re-run with --show-info)" % (hidden, "" if hidden == 1 else "s"), "dim"))

    traces = report.client_traces(findings)
    if traces:
        ui.heading("Where client traces were found")
        for name, items in traces.items():
            ui.line("  " + ui.c(name, "frost", True) + ui.c("  %d place%s" % (len(items), "" if len(items) == 1 else "s"), "dim"))
            for f in items:
                ui.line("    %s %s %s %s" % (ui.c(ui.sym[f.severity], f.severity, True), ui.c(f.location or f.category, "ice"),
                                              ui.c(ui.sym["arrow"], "dim"), f.path))

    if ctx.notes:
        ui.heading("Not checked / notes")
        for note in ctx.notes:
            ui.line("  " + ui.c("- " + note, "dim"))

    word, text = report.VERDICTS[data["verdict"]]
    colour = {"detected": "detected", "suspicious": "suspicious", "clean": "clean", "nogame": "info"}[data["verdict"]]
    ui.heading("Verdict")
    ui.line("  " + ui.c(word, colour, True) + "  " + text)
    ui.line("  " + ui.c("%(detected)d detected, %(suspicious)d suspicious, %(info)d info" % data["counts"], "dim"))
    ui.line("  " + ui.c("report fingerprint: %s" % data["fingerprint"], "dim"))


def own_console():
    """True when the Windows exe was double-clicked: its console window closes as soon as we exit."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return False
    try:
        import ctypes
        pids = (ctypes.c_uint32 * 8)()
        # a double-clicked one-file exe has two processes on the console: the unpacker and the tool
        return 0 < ctypes.windll.kernel32.GetConsoleProcessList(pids, 8) <= 2
    except Exception:
        return False


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.gui:
        from . import gui
        return gui.main(home=args.home)
    standalone = own_console() and not (args.no_pause or args.json)
    try:
        return _run(args, open_report=standalone)
    finally:
        if standalone:
            try:
                input("\nPress Enter to close this window...")
            except (EOFError, KeyboardInterrupt):
                pass


def _run(args, open_report=False):
    scope = "game" if args.game else "pc"
    ui = UI(color=False if args.no_color else None, quiet=args.json)
    ui.banner(__version__)
    try:
        sigs = signatures.load(args.signatures)
    except (OSError, ValueError, KeyError) as exc:
        print("nix-tool: could not load signatures: %s" % exc, file=sys.stderr)
        return 3

    if not (args.yes or args.json):
        ui.line(CONSENT)
        if not sys.stdin or not sys.stdin.isatty():
            print("nix-tool: no terminal to ask for consent; re-run with --yes if you agree to the scan.", file=sys.stderr)
            return 3
        try:
            answer = input('Type "yes" to start the scan: ').strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer not in ("y", "yes"):
            ui.line("Scan cancelled. Nothing was read.")
            return 3
        ui.line()

    ctx = Context(sigs, home=args.home, deep=args.deep, recent_hours=args.recent_hours,
                  extra_paths=[os.path.abspath(p) for p in args.path], full_paths=args.full_paths)
    try:
        system, found, games, seconds = run_scan(ctx, ui, scope)
    except KeyboardInterrupt:
        print("\nnix-tool: scan interrupted.", file=sys.stderr)
        return 130
    data = report.build(ctx, system, found, games, seconds, scope)

    if args.json:
        json.dump(data, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_report(ui, ctx, data, found, args.show_info)
    if not args.no_report:
        try:
            html_path, json_path = report.save(data, args.out)
            ui.line("  " + ui.c("report saved: ", "dim") + html_path)
            ui.line("  " + ui.c("              ", "dim") + json_path)
            if open_report:
                try:
                    os.startfile(os.path.abspath(html_path))  # show the report in the default browser
                except (OSError, AttributeError):
                    pass
        except OSError as exc:
            print("nix-tool: could not save the report: %s" % exc, file=sys.stderr)
    ui.line()
    return {"detected": 2, "suspicious": 1, "clean": 0, "nogame": 3}[data["verdict"]]
