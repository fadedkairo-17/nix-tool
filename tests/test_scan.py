"""End-to-end tests against a fake home folder. Run: python -m unittest discover -s tests"""
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nixtool import cli, instances, jars, procs, report, scan_logs, scan_mods, scan_procs, scan_traces, signatures  # noqa: E402
from nixtool.core import Context  # noqa: E402


def make_jar(path, files):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return path


def jar_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def fabric(mod_id, name=None, version="1.0.0"):
    return json.dumps({"schemaVersion": 1, "id": mod_id, "name": name or mod_id, "version": version})


class FakeHome(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home", "player")
        self.mc = os.path.join(self.home, ".minecraft")
        os.makedirs(os.path.join(self.mc, "mods"))
        self.sigs = signatures.load()
        self.ctx = Context(self.sigs, home=self.home, system="Linux", proc_root=os.path.join(self.tmp.name, "proc"))

    def tearDown(self):
        self.tmp.cleanup()

    def mod(self, name, files):
        return make_jar(os.path.join(self.mc, "mods", name), files)

    def scan_folders(self):
        found = instances.discover(self.ctx)
        for inst in found:
            scan_mods.scan(self.ctx, inst)
        for inst in found:
            scan_logs.scan(self.ctx, inst)
        return found

    def titles(self, severity=None):
        return [f.title for f in self.ctx.findings if severity is None or f.severity == severity]

    def find(self, text):
        return [f for f in self.ctx.findings if text in f.title]


class JarTests(FakeHome):
    def test_known_client_by_id_and_package(self):
        self.mod("totally-legit.jar", {"fabric.mod.json": fabric("wurst"), "net/wurstclient/hacks/KillauraHack.class": b"x"})
        self.scan_folders()
        hit = self.find("Wurst")[0]
        self.assertEqual(hit.severity, "detected")
        self.assertEqual(hit.client, "Wurst")
        self.assertIn("mods folder", hit.location)
        self.assertTrue(hit.path.endswith("totally-legit.jar"))
        self.assertTrue(hit.path.startswith("~"), hit.path)

    def test_clean_mod_is_not_flagged(self):
        self.mod("sodium-0.5.8.jar", {"fabric.mod.json": fabric("sodium"), "me/jellysquid/mods/sodium/SodiumClientMod.class": b"x",
                                      "me/jellysquid/mods/sodium/ScaffoldingBlockMixin.class": b"x"})
        self.mod("krypton-0.2.3.jar", {"fabric.mod.json": fabric("krypton"), "me/steinborn/krypton/Krypton.class": b"x"})
        self.scan_folders()
        self.assertEqual(self.ctx.findings, [])

    def test_unknown_client_by_module_names(self):
        names = ["KillAura", "AimAssist", "TriggerBot", "Reach", "Velocity", "AutoTotem"]
        self.mod("optimizer.jar", {"fabric.mod.json": fabric("optimizer"), **{"a/b/%s.class" % n: b"x" for n in names}})
        self.scan_folders()
        self.assertEqual(self.find("Cheat modules inside")[0].severity, "detected")

    def test_nested_jar_and_deep_strings(self):
        inner = jar_bytes({"fabric.mod.json": fabric("meteor-client"), "meteordevelopment/meteorclient/Main.class": b"x"})
        self.mod("lib.jar", {"fabric.mod.json": fabric("lib"), "META-INF/jars/inner.jar": inner})
        self.mod("obf.jar", {"fabric.mod.json": fabric("obf"), "a/a.class": b"..KillAura..AimAssist..TriggerBot.."})
        self.mod("obf2.jar", {"fabric.mod.json": fabric("obf2"), "a/b.class": b"..Welcome to Prestige Client.."})
        self.ctx.deep = True
        self.scan_folders()
        self.assertEqual(self.find("Meteor Client")[0].severity, "detected")
        self.assertTrue(self.find("Cheat terms mentioned inside obf.jar"))
        self.assertEqual(self.find("Prestige Client")[0].client, "Prestige Client")

    def test_server_plugin_is_downgraded(self):
        names = ["KillAuraA", "AimAssistB", "TriggerBotC", "NoFallD", "AntiBotE"]
        self.mod("anticheat.jar", {"plugin.yml": "name: AC", **{"ac/checks/%s.class" % n: b"x" for n in names}})
        self.scan_folders()
        self.assertEqual({f.severity for f in self.ctx.findings if "anticheat" in f.title.lower() or "Cheat" in f.title}, {"info"})

    def test_hidden_extension_and_hash(self):
        path = self.mod("notes.txt", {"x/KillAura.class": b"x", "x/AimAssist.class": b"x"})
        self.scan_folders()
        self.assertTrue(self.find("Jar hidden under another file extension"))
        raw = dict(self.sigs.raw, hashes={jars.sha256_file(path): "Volt Client"})
        ctx = Context(signatures.Signatures(raw), home=self.home, system="Linux")
        for inst in instances.discover(ctx):
            scan_mods.scan(ctx, inst)
        self.assertTrue([f for f in ctx.findings if f.client == "Volt Client" and f.severity == "detected"])


class RequestedClientTests(FakeHome):
    def test_prestige_grim_volt_traces_and_locations(self):
        self.mod("volt-1.4.jar", {"fabric.mod.json": fabric("volt"), "a/b.class": b"x"})
        os.makedirs(os.path.join(self.mc, "prestige"))
        os.makedirs(os.path.join(self.mc, "versions", "Grim-1.8.9"))
        dl = os.path.join(self.home, "Downloads")
        os.makedirs(dl)
        for name, data in (("GrimClient.exe", b"MZ"), ("GrimAC-2.3.61.jar", b"not a zip"),
                           ("voltage-calculator.zip", b"PK\x05\x06" + b"\0" * 18)):
            with open(os.path.join(dl, name), "wb") as fh:
                fh.write(data)
        found = self.scan_folders()
        scan_traces.scan(self.ctx, skip_roots=[i.path for i in found])
        traces = report.client_traces(self.ctx.findings)
        self.assertEqual(set(traces), {"Volt Client", "Prestige Client", "Grim Client"})
        places = {name: sorted(f.location for f in items) for name, items in traces.items()}
        self.assertIn("mods folder", places["Volt Client"][0])
        self.assertIn("game folder", places["Prestige Client"][0])
        self.assertEqual(len(places["Grim Client"]), 2)
        self.assertTrue(any("Downloads" in p for p in places["Grim Client"]))
        self.assertTrue(any("versions folder" in p for p in places["Grim Client"]))
        for items in traces.values():
            for f in items:
                self.assertTrue(f.path, "every client trace must say where it was found")

    def test_fabric_renderer_indigo(self):
        indigo = jar_bytes({"fabric.mod.json": fabric("fabric-renderer-indigo"),
                            "net/fabricmc/fabric/impl/client/indigo/Indigo.class": b"x"})
        self.mod("fabric-api-0.92.0.jar", {"fabric.mod.json": fabric("fabric-api"),
                                             "META-INF/jars/fabric-renderer-indigo-1.5.0.jar": indigo})
        self.scan_folders()
        bundled = self.find("Fabric Renderer Indigo")
        self.assertEqual([f.severity for f in bundled], ["info"])
        self.assertIn("fabric-renderer-indigo-1.5.0.jar", bundled[0].detail)

    def test_fabric_renderer_indigo_loose_and_fake(self):
        self.mod("fabric-renderer-indigo-1.5.0.jar", {"fabric.mod.json": fabric("fabric-renderer-indigo"),
                                                       "net/fabricmc/fabric/impl/client/indigo/Indigo.class": b"x"})
        self.scan_folders()
        self.assertEqual([f.severity for f in self.find("Fabric Renderer Indigo as a separate jar")], ["suspicious"])
        os.remove(os.path.join(self.mc, "mods", "fabric-renderer-indigo-1.5.0.jar"))
        self.ctx = Context(self.sigs, home=self.home, system="Linux")
        self.mod("fabric-renderer-indigo-1.5.1.jar", {"fabric.mod.json": fabric("fabric-renderer-indigo"),
                                                       "net/fabricmc/fabric/impl/client/indigo/Indigo.class": b"x",
                                                       "dev/hidden/client/Loader.class": b"x"})
        self.mod("fabric-rendering-indigo.jar", {"fabric.mod.json": fabric("somethingelse"), "q/w.class": b"x"})
        self.scan_folders()
        grim = [f for f in self.ctx.findings if f.client == "Grim Client"]
        self.assertEqual([f.severity for f in grim], ["detected", "detected"])
        self.assertEqual({f.title for f in grim}, {"Grim Client (ghost client)"})
        details = " ".join(f.detail for f in grim)
        self.assertIn("disguised as Fabric Renderer Indigo", details)
        self.assertIn("dev.hidden", details)
        self.assertIn('"somethingelse"', details)

    def test_default_package_loader_stub_is_grim(self):
        self.mod("fabric-rendering-indigo-v2.jar", {"fabric.mod.json": fabric("fix"), "a.class": b"x", "b.class": b"x"})
        self.mod("resources-only-renderer-indigo.jar", {"fabric.mod.json": fabric("pack"), "assets/x.png": b"x"})
        self.scan_folders()
        grim = [f for f in self.ctx.findings if f.client == "Grim Client" and f.severity == "detected"]
        self.assertEqual(len(grim), 1)
        self.assertTrue(grim[0].path.endswith("fabric-rendering-indigo-v2.jar"))
        self.assertIn("(default package)", grim[0].detail)
        self.assertIn("mods folder", grim[0].location)
        self.assertTrue(self.find("every class in the default package"))
        named = self.find("File named like Fabric Renderer Indigo")
        self.assertEqual([(f.severity, f.client) for f in named], [("suspicious", "Grim Client")])

    def test_real_indigo_is_never_called_grim(self):
        indigo = jar_bytes({"fabric.mod.json": fabric("fabric-renderer-indigo"),
                            "net/fabricmc/fabric/impl/client/indigo/Indigo.class": b"x"})
        self.mod("fabric-api-0.92.0.jar", {"fabric.mod.json": fabric("fabric-api"),
                                             "META-INF/jars/fabric-renderer-indigo-1.5.0.jar": indigo})
        self.scan_folders()
        self.assertFalse([f for f in self.ctx.findings if f.client == "Grim Client"])


class CheatTermTests(FakeHome):
    def test_term_spellings(self):
        found = self.sigs.terms_in("TriggerBot mace_aura AUTO-CRYSTAL autoCart Auto Totem snuker nuker")
        self.assertEqual(found, ["auto cart", "auto crystal", "auto totem", "mace aura", "nuker", "trigger bot"])
        self.assertEqual(self.sigs.terms_in(b"enableTriggerBotModule"), ["trigger bot"])
        self.assertEqual(self.sigs.terms_in("sodium options, crystal clear water, shopping cart"), [])

    def test_terms_in_settings_logs_lang_files_and_names(self):
        os.makedirs(os.path.join(self.mc, "config", "hud"))
        with open(os.path.join(self.mc, "config", "hud", "modules.json"), "w") as fh:
            fh.write('{"TriggerBot": {"on": true}, "MaceAura": {}, "autoCrystal": 1, "Auto Cart": 2}')
        with open(os.path.join(self.mc, "config", "sodium-options.json"), "w") as fh:
            fh.write('{"quality": "fancy"}')
        os.makedirs(os.path.join(self.mc, "logs"))
        with open(os.path.join(self.mc, "logs", "latest.log"), "w") as fh:
            fh.write("[12:00:00] [Render thread/INFO]: [CHAT] <bob> he has triggerbot\n"
                     "[12:00:01] [main/INFO]: Enabled module Auto Crystal\n")
        self.mod("helper.jar", {"fabric.mod.json": fabric("helper"), "pkg/a.class": b"x",
                                "assets/helper/lang/en_us.json": '{"m.1": "Mace Aura", "m.2": "Auto Cart"}'})
        self.mod("auto-crystal-1.0.jar", {"fabric.mod.json": fabric("ac"), "pkg/b.class": b"x"})
        self.scan_folders()
        cfg = self.find("Settings file mentions cheat features: modules.json")[0]
        self.assertEqual(cfg.severity, "detected")
        for term in ("trigger bot", "mace aura", "auto crystal", "auto cart"):
            self.assertIn(term, cfg.detail)
        self.assertIn("config folder", cfg.location)
        self.assertFalse(self.find("sodium-options"))
        log = self.find("Game log mentions cheat features")[0]
        self.assertIn("auto crystal", log.detail)
        self.assertNotIn("trigger bot", log.detail)
        self.assertIn("mace aura", self.find("Cheat terms mentioned inside helper.jar")[0].detail)
        self.assertTrue(self.find("File name mentions a cheat: auto-crystal-1.0.jar"))


class KryptonDoomsdayMacroTests(FakeHome):
    def test_real_krypton_mod_is_clean_but_fakes_are_krypton_client(self):
        self.mod("krypton-0.3.1.jar", {"fabric.mod.json": fabric("krypton", "Krypton"),
                                       "me/steinborn/krypton/mod/shared/KryptonSharedInitializer.class": b"x"})
        self.scan_folders()
        self.assertEqual(self.ctx.findings, [])
        self.mod("krypton-0.3.2.jar", {"fabric.mod.json": fabric("krypton", "Krypton"), "skid/krypton/Main.class": b"x"})
        self.mod("Krypton-Client.jar", {"fabric.mod.json": fabric("renderfix"), "a/b/C.class": b"x"})
        os.makedirs(os.path.join(self.mc, ".krypton"))
        self.scan_folders()
        hits = [f for f in self.ctx.findings if f.client == "Krypton Client"]
        self.assertEqual(sorted(os.path.basename(f.path) for f in hits if f.severity == "detected"),
                         ["Krypton-Client.jar", "krypton-0.3.2.jar"])
        self.assertTrue([f for f in hits if "settings left behind" in f.title])
        self.assertFalse([f for f in self.ctx.findings if f.path.endswith("krypton-0.3.1.jar")])

    def test_doomsday_traces(self):
        self.mod("doomsday.jar", {"fabric.mod.json": fabric("perf"), "x/y/Z.class": b"x"})
        self.mod("lib.jar", {"fabric.mod.json": fabric("doomsday"), "q/w/E.class": b"x"})
        os.makedirs(os.path.join(self.mc, "versions", "Doomsday-1.21"))
        dl = os.path.join(self.home, "Downloads")
        os.makedirs(dl)
        with open(os.path.join(dl, "DoomsdayClient.exe"), "wb") as fh:
            fh.write(b"MZ")
        found = self.scan_folders()
        scan_traces.scan(self.ctx, skip_roots=[i.path for i in found])
        places = sorted(f.location for f in report.client_traces(self.ctx.findings)["Doomsday"])
        self.assertEqual(len(places), 4)
        self.assertTrue(any("Downloads" in p for p in places) and any("versions folder" in p for p in places))
        self.assertEqual([f.severity for f in self.ctx.findings if f.path.endswith("lib.jar") and f.client], ["detected"])

    def test_macro_word(self):
        found = self.sigs.terms_in("AnchorMacro, crystal_macro, MACROS on, macroDelay=3, a macroblock, macroeconomics")
        self.assertEqual(found, ["anchor macro", "macro"])
        self.assertEqual(self.sigs.terms_in("video macroblock size"), [])
        self.assertEqual(sorted(self.sigs.module_keywords(["totemmacro", "sodiumoptions"])), ["macro"])
        os.makedirs(os.path.join(self.mc, "config"))
        with open(os.path.join(self.mc, "config", "keys.json"), "w") as fh:
            fh.write('{"pearlMacroKey": 86}')
        self.mod("chat-tools.jar", {"fabric.mod.json": fabric("chattools"), "c/t/A.class": b"x",
                                     "assets/chattools/lang/en_us.json": '{"k": "Text macros"}'})
        self.mod("pvp.jar", {"fabric.mod.json": fabric("pvp"), "p/v/B.class": b"x",
                             "assets/pvp/lang/en_us.json": '{"k": "Anchor Macro", "j": "Macro delay"}'})
        self.scan_folders()
        self.assertIn("macro", self.find("Settings file mentions cheat features: keys.json")[0].detail)
        self.assertEqual([f.severity for f in self.ctx.findings if f.path.endswith("chat-tools.jar")], ["info"])
        self.assertEqual([f.severity for f in self.ctx.findings if f.path.endswith("pvp.jar")], ["suspicious"])
        self.ctx = Context(self.sigs, home=self.home, system="Linux")
        self.mod("ui-lib.jar", {"fabric.mod.json": fabric("uilib"), "u/Macro.class": b"x", "u/Velocity.class": b"x"})
        self.mod("ghost.jar", {"fabric.mod.json": fabric("ghost"), "g/TotemMacro.class": b"x", "g/Reach.class": b"x",
                               "g/Velocity.class": b"x"})
        self.scan_folders()
        self.assertEqual([f.severity for f in self.ctx.findings if f.path.endswith("ui-lib.jar")], ["info"])
        self.assertEqual([f.severity for f in self.ctx.findings if f.path.endswith("ghost.jar")], ["suspicious"])


class LogAndTraceTests(FakeHome):
    def test_log_loaded_mods_and_chat_is_ignored(self):
        self.mod("sodium.jar", {"fabric.mod.json": fabric("sodium"), "s/S.class": b"x"})
        os.makedirs(os.path.join(self.mc, "logs"))
        with open(os.path.join(self.mc, "logs", "latest.log"), "w") as fh:
            fh.write("[12:00:00] [main/INFO]: Loading 4 mods:\n\t- fabricloader 0.15.0\n\t- meteor-client 0.5.6\n"
                     "\t   \\-- baritone 1.10.2\n\t- sodium 0.5.8\n[12:00:01] [main/INFO]: done\n"
                     "[12:05:00] [Render thread/INFO]: [CHAT] <bob> is wurst any good?\n"
                     "[12:06:00] [Render thread/WARN]: Requested creation of existing team 'shore_xray_aqua'\n")
        self.scan_folders()
        self.assertEqual(self.find("Meteor Client was loaded")[0].severity, "detected")
        self.assertFalse(self.find("Wurst"))
        self.assertFalse(self.find("X-ray"))
        missing = self.find("not in the mods folder")[0]
        self.assertIn("meteor-client", missing.detail)
        self.assertNotIn("sodium", missing.detail)
        self.assertEqual(scan_logs.loaded_mod_ids("x Loading 2 mods: fabricloader@0.11, wurst@7.1"), ["fabricloader", "wurst"])

    def test_linux_trash(self):
        trash = os.path.join(self.home, ".local", "share", "Trash")
        os.makedirs(os.path.join(trash, "info"))
        make_jar(os.path.join(trash, "files", "a.jar"), {"fabric.mod.json": fabric("liquidbounce"), "x/y.class": b"x"})
        with open(os.path.join(trash, "info", "a.jar.trashinfo"), "w") as fh:
            fh.write("[Trash Info]\nPath=%s/.minecraft/mods/perf%%20boost.jar\nDeletionDate=2026-12-19T10:00:00\n" % self.home)
        scan_traces.scan(self.ctx)
        hit = self.find("LiquidBounce")[0]
        self.assertEqual((hit.severity, hit.location), ("detected", "Trash"))
        self.assertEqual(hit.path, "~/.minecraft/mods/perf boost.jar")

    def test_recycle_bin_record(self):
        name = "C:\\Users\\p\\Downloads\\Volt.jar"
        raw = struct.pack("<qqq", 2, 1234, int((1766138400 + 11644473600) * 1e7)) + struct.pack("<i", len(name) + 1) \
            + (name + "\0").encode("utf-16-le")
        self.assertEqual(scan_traces.parse_recycle_info(raw), (name, 1234, 1766138400.0))
        old = struct.pack("<qqq", 1, 5, 0) + (name + "\0").encode("utf-16-le").ljust(520, b"\0")
        self.assertEqual(scan_traces.parse_recycle_info(old)[0], name)

    def test_windows_process_json(self):
        text = '\ufeff[{"ProcessId":10,"Name":"javaw.exe","ExecutablePath":"C:\\\\j\\\\bin\\\\javaw.exe",' \
               '"CommandLine":"javaw.exe -javaagent:C:\\\\x\\\\a.jar net.minecraft.client.main.Main --gameDir C:\\\\mc","Start":1766138400},' \
               '{"ProcessId":11,"Name":"AutoHotkey64.exe","ExecutablePath":null,"CommandLine":null,"Start":0}]'
        game, ahk = procs.parse_windows_json(text)
        self.assertTrue(procs.is_minecraft(game))
        self.assertEqual(game.arg("--gameDir"), "C:\\mc")
        self.assertEqual(self.sigs.tool_for(next(iter(ahk.bases)))["name"], "AutoHotkey")


@unittest.skipUnless(sys.platform.startswith("linux"), "needs symlinks in a fake /proc")
class LinuxProcTests(FakeHome):
    def fake_proc(self, pid, argv, exe, env=b"", fds=(), tracer=0, maps=""):
        d = os.path.join(self.ctx.proc_root, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        def put(name, data, base=d):
            with open(os.path.join(base, name), "wb") as fh:
                fh.write(data if isinstance(data, bytes) else data.encode())

        put("cmdline", b"\0".join(a.encode() for a in argv) + b"\0")
        put("comm", os.path.basename(exe) + "\n")
        put("stat", "%d (java) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n" % pid)
        put("status", "Name:\tjava\nTracerPid:\t%d\n" % tracer)
        put("environ", env)
        put("maps", maps)
        put("stat", "cpu 0\nbtime 1766000000\n", self.ctx.proc_root)
        os.symlink(exe, os.path.join(d, "exe"))
        os.symlink(self.mc, os.path.join(d, "cwd"))
        for i, target in enumerate(fds):
            os.symlink(target, os.path.join(d, "fd", str(i + 3)))

    def test_game_process_checks(self):
        evil = make_jar(os.path.join(self.home, "Downloads", "helper.jar"),
                        {"dev/lvstrng/argon/Argon.class": b"x"})
        self.fake_proc(4242, ["java", "-javaagent:/opt/agent/inject.jar", "-noverify", "net.minecraft.client.main.Main",
                              "--gameDir", self.mc, "--version", "1.21"], "/usr/lib/jvm/bin/java",
                       env=b"LD_PRELOAD=/home/x/libhook.so:/usr/lib/libgamemodeauto.so.0\0HOME=/home/x\0",
                       fds=[evil, self.mc + "/mods/gone.jar (deleted)"], tracer=77,
                       maps="7f00-7f01 r-xp 0 0:0 1 /dev/shm/libcheat.so\n7f02-7f03 r-xp 0 0:0 2 /usr/lib/libc.so.6\n")
        self.fake_proc(5000, ["xdotool", "click", "1"], "/usr/bin/xdotool")
        games = scan_procs.scan(self.ctx, procs.list_processes(self.ctx))
        self.assertEqual([g.pid for g in games], [4242])
        self.assertEqual(games[0].start, 1766000050.0)
        titles = " | ".join(self.titles())
        for expected in ("xdotool is running", "Java agent loaded into the game", "Bytecode verification is turned off",
                         "Library force-loaded into the game (LD_PRELOAD)", "being traced by another process",
                         "jar open that was deleted", "loaded a jar from an unusual folder", "Argon (ghost client)",
                         "Native library loaded from an unusual folder"):
            self.assertIn(expected, titles)
        preload = self.find("force-loaded")
        self.assertEqual([f.path for f in preload], ["/home/x/libhook.so"])
        found = instances.discover(self.ctx, games)
        self.assertTrue(found[0].running)


class CliTests(FakeHome):
    def test_json_report_and_exit_code(self):
        self.mod("wurst.jar", {"fabric.mod.json": fabric("wurst"), "net/wurstclient/W.class": b"x"})
        out_dir = os.path.join(self.tmp.name, "out")
        old = sys.stdout
        sys.stdout = buf = io.StringIO()
        try:
            code = cli.main(["--json", "--home", self.home, "--path", self.mc, "--out", out_dir])
        finally:
            sys.stdout = old
        data = json.loads(buf.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(data["verdict"], "detected")
        self.assertIn("Wurst", data["client_traces"])
        self.assertTrue(data["client_traces"]["Wurst"][0]["path"])
        files = sorted(os.listdir(out_dir))
        self.assertEqual([f.rsplit(".", 1)[1] for f in files], ["html", "json"])
        with open(os.path.join(out_dir, files[0]), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("Where client traces were found", page)
        self.assertIn("<svg", page)

    def test_game_scope_only_scans_the_running_game(self):
        self.mod("wurst.jar", {"fabric.mod.json": fabric("wurst"), "net/wurstclient/W.class": b"x"})
        dl = os.path.join(self.home, "Downloads")
        os.makedirs(dl)
        with open(os.path.join(dl, "volt.exe"), "wb") as fh:
            fh.write(b"MZ")
        # the fake /proc does not exist, so no process (and no running game) is found
        system, found, games, _ = cli.run_scan(self.ctx, scope="game")
        self.assertEqual((found, games, self.ctx.findings), ([], [], []))
        data = report.build(self.ctx, system, found, games, 0.1, "game")
        self.assertEqual((data["verdict"], data["scope"]), ("nogame", "game"))
        self.assertIn("NO GAME RUNNING", report.render_html(data))

    def test_snowflake_renderer(self):
        from nixtool import snowflake
        plain, tile = snowflake.render(48), snowflake.render(48, tile=True)
        self.assertEqual((len(plain), len(tile)), (48 * 48 * 4, 48 * 48 * 4))
        self.assertEqual(plain[3], 0)                      # transparent corner
        self.assertGreater(plain[(24 * 48 + 8) * 4 + 3], 200)  # an arm of the flake is solid
        self.assertEqual(tile[(24 * 48 + 1) * 4 + 3], 255)  # the tile fills its edge
        self.assertTrue(snowflake.png_bytes(16).startswith(b"\x89PNG"))
        for name in ("logo.ico", "logo.png", "logo.svg", "signatures.json"):
            self.assertTrue(os.path.isfile(os.path.join(os.path.dirname(snowflake.__file__), "data", name)), name)

    def test_logo_copies_match(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "assets", "logo.svg"), "rb") as fa, \
                open(os.path.join(root, "nixtool", "data", "logo.svg"), "rb") as fb:
            self.assertEqual(fa.read(), fb.read())


if __name__ == "__main__":
    unittest.main()
