"""Checks running processes: cheat/macro tools and anything odd about the Minecraft JVM."""
import os
import re

from . import jars, procs
from .core import fmt_time

_SYSTEM_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/lib32/", "/nix/store/", "/gnu/store/", "/opt/", "/run/",
                    "/snap/", "/var/lib/flatpak/", "/var/lib/snapd/", "/app/", "/bin/", "/sbin/", "/etc/")
_HOME_OK = ("minecraft", "launcher", "natives", "lwjgl", "java", "jdk", "jre", "/.cache/", "/.local/share/",
            "/.var/app/", "/.sdkman/", "/.gradle/", "/.m2/", "/.nix-profile/", "/.steam/", "/steam/")
_RISKY_DIRS = ("downloads", "desktop", "documents")
_NATIVE_RE = re.compile(r"\.(so(\.[0-9.]+)?|dll|dylib)$", re.I)


def _under_risky(path, ctx):
    low = path.replace("\\", "/").lower()
    home = ctx.home.replace("\\", "/").lower()
    return any(low.startswith("%s/%s/" % (home, d)) for d in _RISKY_DIRS)


def _where(p):
    return "running process %s (pid %d)" % (p.base or p.name, p.pid)


def scan(ctx, all_procs):
    """Returns the list of running Minecraft JVMs (with details loaded)."""
    me = os.getpid()
    games = []
    for p in all_procs:
        if p.pid == me:
            continue
        tool = next((t for t in (ctx.sigs.tool_for(b) for b in p.bases) if t), None)
        if tool:
            ctx.add(tool.get("severity", "suspicious"), "process", "%s is running (%s)" % (tool["name"], tool["kind"]),
                    "started %s" % fmt_time(p.start) if p.start else "", p.exe or p.cmdline[:200],
                    location=_where(p))
        said = sorted({term for b in p.bases for term in ctx.sigs.terms_in(b)})
        if said and not tool:
            ctx.add("suspicious", "process", "Running program named after a cheat: %s" % p.base,
                    "program name contains: %s" % ", ".join(said), p.exe or p.cmdline[:200], location=_where(p))
        names = [n for a in [p.exe] + p.argv[:1] for n in ctx.sigs.by_filename(os.path.basename(a.replace("\\", "/")))]
        if not procs.is_java(p):
            for client, token in names:
                ctx.add("suspicious" if client.get("severity") != "info" else "info", "process",
                        "Process named like %s (%s)" % (client["name"], client.get("kind", "cheat")),
                        'program name contains "%s"' % token, p.exe or p.cmdline[:200],
                        client=client["name"], location=_where(p))
        if procs.is_minecraft(p):
            procs.load_details(p, ctx)
            games.append(p)
            _scan_game(ctx, p)
    if not games:
        ctx.note("No running Minecraft (Java) process was found, so live-process checks were skipped. "
                 "For a screenshare, keep the game open while scanning.")
    return games


def _scan_game(ctx, p):
    where = "running game (pid %d)" % p.pid
    game_dir = p.arg("--gameDir") or p.cwd
    if p.detail_error:
        ctx.note("Minecraft pid %d: %s. Run the tool as the same user that runs the game." % (p.pid, p.detail_error))

    # --- command line ---------------------------------------------------
    for client, token in ctx.sigs.by_name(p.cmdline):
        ctx.add(client.get("severity", "detected"), "process",
                "%s in the game's command line" % client["name"],
                'the game was launched with "%s" in its arguments' % token, "pid %d" % p.pid,
                [_excerpt(p.cmdline, token)], client=client["name"], location=where)
    for a in p.argv:
        low = a.lower()
        if low.startswith("-javaagent:"):
            agent = a[11:].split("=", 1)[0]
            known = ctx.sigs.allowed(ctx.sigs.agent_allow, os.path.basename(agent.replace("\\", "/")))
            ctx.add("info" if known else "suspicious", "process",
                    "Java agent loaded into the game" + (" (known launcher agent)" if known else ""),
                    "agents can rewrite game code; confirm this file is what its name says", agent,
                    location=where)
            if os.path.isfile(agent) and jars.is_zip(agent):
                jars.report(jars.analyze(agent, ctx.sigs, ctx.deep), ctx, "process", where + " java agent")
        elif low.startswith(("-agentpath:", "-agentlib:")):
            ctx.add("suspicious", "process", "Native JVM agent or debugger attached at launch",
                    "argument: %s" % a[:200], "pid %d" % p.pid, location=where)
        elif low.startswith(("-xbootclasspath", "--patch-module")):
            ctx.add("suspicious", "process", "Game classes are being overridden at launch",
                    "argument: %s" % a[:200], "pid %d" % p.pid, location=where)
        elif low in ("-noverify", "-xverify:none"):
            ctx.add("info", "process", "Bytecode verification is turned off",
                    "old Forge versions do this too, but so do many hacked clients", "pid %d" % p.pid, location=where)

    # --- Linux: environment, tracer, attach socket ----------------------
    if p.env:
        for var in ("LD_PRELOAD", "LD_AUDIT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            value = p.env.get(var, "").strip()
            if not value:
                continue
            if var.startswith("LD_"):
                for lib in re.split(r"[:\s]+", value):
                    if lib and not ctx.sigs.allowed(ctx.sigs.preload_allow, lib):
                        ctx.add("suspicious", "process", "Library force-loaded into the game (%s)" % var,
                                "this library is injected before the game starts", lib, location=where)
            elif "-javaagent" in value or "-agentpath" in value or "-agentlib" in value:
                ctx.add("suspicious", "process", "Java agent injected through %s" % var, value[:300],
                        "pid %d" % p.pid, location=where)
    if p.tracer:
        ctx.add("suspicious", "process", "The game is being traced by another process",
                "pid %d is attached with ptrace (debugger or memory tool)" % p.tracer, "pid %d" % p.pid,
                location=where)
    if ctx.is_linux:
        for sock in ("/tmp/.java_pid%d" % p.pid, os.path.join(ctx.proc_root, str(p.pid), "root", "tmp", ".java_pid%d" % p.pid)):
            if os.path.exists(sock):
                ctx.add("suspicious", "process", "Something attached to the running JVM",
                        "the JVM attach socket exists, which means a tool connected to the game after it started "
                        "(profilers do this, and so do runtime-injected clients)", sock, location=where)
                break

    # --- open jars (Linux) ----------------------------------------------
    seen = set()
    for fd_path, target in p.open_files:
        deleted = target.endswith(" (deleted)")
        real = target[:-10] if deleted else target
        if real in seen or not real.lower().endswith((".jar", ".zip", ".litemod")):
            continue
        seen.add(real)
        if deleted:
            ctx.add("suspicious", "process", "The game has a jar open that was deleted from disk",
                    "the file was removed after the game loaded it", real, location=where)
            if jars.is_zip(fd_path):  # still readable through /proc while the game holds it open
                info = jars.analyze(fd_path, ctx.sigs, ctx.deep)
                info.path, info.name = real, os.path.basename(real)
                jars.report(info, ctx, "process", where + " deleted jar")
        elif _under_risky(real, ctx) or real.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
            ctx.add("suspicious" if not real.startswith("/tmp/") else "info", "process",
                    "The game loaded a jar from an unusual folder",
                    "mods normally load from the instance's mods folder", real, location=where)
            if jars.is_zip(real):
                jars.report(jars.analyze(real, ctx.sigs, ctx.deep), ctx, "process", where + " loaded jar")

    # --- native libraries -----------------------------------------------
    for path in p.maps:
        deleted = path.endswith(" (deleted)")
        real = path[:-10] if deleted else path
        if not _NATIVE_RE.search(real):
            continue
        low = real.lower()
        system = low.startswith(_SYSTEM_PREFIXES)
        if deleted and not system and not ctx.sigs.allowed(ctx.sigs.native_allow, os.path.basename(low)):
            ctx.add("suspicious", "process", "Native library loaded into the game, then deleted", "", real, location=where)
        elif system or deleted:
            continue
        elif low.startswith("/dev/shm/") or _under_risky(real, ctx):
            ctx.add("suspicious", "process", "Native library loaded from an unusual folder", "", real, location=where)
        elif ctx.sigs.allowed(ctx.sigs.native_allow, low):
            continue
        elif low.startswith(("/tmp/", "/var/tmp/")):
            ctx.add("info", "process", "Native library loaded from the temp folder",
                    "usually an unpacked game library; check the name", real, location=where)
        elif game_dir and low.startswith(game_dir.lower()):
            continue
        elif not any(tok in low for tok in _HOME_OK):
            ctx.add("info", "process", "Native library loaded from an unexpected path", "", real, location=where)

    # --- Windows modules --------------------------------------------------
    if p.modules:
        _scan_modules(ctx, p, where, game_dir)


def _scan_modules(ctx, p, where, game_dir):
    env = os.environ
    sysroot = (env.get("SystemRoot") or r"C:\Windows").lower()
    java_home = os.path.dirname(os.path.dirname(p.exe)).lower() if p.exe else ""
    trusted = [sysroot] + [env.get(k, "").lower() for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData")]
    trusted = [t for t in trusted + [java_home, (game_dir or "").lower()] if t]
    temp = (env.get("TEMP") or "").lower()
    for mod in p.modules:
        low = mod.lower()
        if low == (p.exe or "").lower() or any(low.startswith(t) for t in trusted):
            continue
        base = os.path.basename(low.replace("\\", "/"))
        for client, token in ctx.sigs.by_filename(base):
            ctx.add("detected", "process", "%s module loaded in the game" % client["name"],
                    'a DLL named like "%s" is loaded inside the game process' % token, mod,
                    client=client["name"], location=where)
        if _under_risky(mod, ctx):
            ctx.add("suspicious", "process", "DLL loaded into the game from an unusual folder", "", mod, location=where)
        elif ctx.sigs.allowed(ctx.sigs.native_allow, low) or any(tok.strip("/") in low for tok in _HOME_OK if len(tok) > 4):
            continue
        elif temp and low.startswith(temp):
            ctx.add("info", "process", "DLL loaded into the game from the temp folder",
                    "usually an unpacked game library; check the name", mod, location=where)
        else:
            ctx.add("info", "process", "DLL loaded into the game from an unexpected path", "", mod, location=where)


def _excerpt(text, token, width=70):
    i = text.lower().find(token.lower())
    if i < 0:
        return text[: width * 2]
    return ("..." if i > width else "") + text[max(0, i - width): i + len(token) + width] + "..."
