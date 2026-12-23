<p align="center"><img src="assets/banner.svg" alt="Nix Tool" width="720"></p>

# Nix Tool

A transparent, read-only **Minecraft screenshare scanner** for Linux (NixOS, Arch, Debian/Ubuntu, Fedora, ...) and Windows.

When server staff ask a player to "screenshare", the player runs Nix Tool on their own computer while sharing
their screen. It looks for cheat clients, injected code and leftover traces, tells you **exactly where each trace
was found**, and saves an HTML + JSON report.

- **No dependencies.** Python 3.8+ standard library only. `git clone` and run.
- **Read-only.** It never changes, deletes or uploads anything, and contains no network code.
- **Consent first.** It explains what it will read and waits for the player to type `yes`.

## Quick start

### Linux (Arch, Debian, Ubuntu, Fedora, ...)

```sh
git clone https://github.com/fadedkairo-17/nix-tool.git
cd nix-tool
./nix-tool
```

### Debian, Ubuntu, Mint, Pop!_OS (.deb)

```sh
wget https://github.com/fadedkairo-17/nix-tool/releases/latest/download/nix-tool_0.2.0_all.deb
sudo apt install ./nix-tool_0.2.0_all.deb
nix-tool            # terminal scan
nix-tool --gui      # the window (apt also offers python3-tk for it)
```

The package puts `nix-tool` on your PATH and adds a "Nix Tool" entry to the application menu. Remove it with
`sudo apt remove nix-tool`. Build it yourself with `sh tools/build_deb.sh`.

### NixOS

```sh
git clone https://github.com/fadedkairo-17/nix-tool.git
cd nix-tool
./nix-tool                 # borrows python3 through nix-shell if it is not installed
# or, with flakes:
nix run .                  # from the clone
nix run github:fadedkairo-17/nix-tool
```

### Windows

Easiest: download **`nix-tool.exe`** from the
[latest release](https://github.com/fadedkairo-17/nix-tool/releases/latest) and double-click it. It needs no Python. The main screen gives two choices:

- **Scan current game** - checks the Minecraft that is running right now for injected and loaded clients
  (Java agents, injected DLLs, loaded mods, the current log). Takes a few seconds.
- **Scan whole PC** - every launcher and game folder plus leftovers in Downloads, Desktop, temp, the recycle
  bin and recent files. Takes under a minute.

A switch turns on the slower *deep scan*. Results appear in the window with the exact place of every trace,
and *Open full report* shows the saved HTML report (in `Documents\Nix Tool reports`).

`nix-tool-cli.exe` is the same scanner for a terminal: `nix-tool-cli.exe --game`, `nix-tool-cli.exe --deep`,
`nix-tool-cli.exe --help`.

The exes are not code-signed, so Windows SmartScreen may show "Windows protected your PC" the first time;
choose *More info* then *Run anyway*, or build them yourself:

```bat
git clone https://github.com/fadedkairo-17/nix-tool.git
cd nix-tool
python -m pip install pyinstaller
python tools\build_exe.py
```

That writes `dist\nix-tool.exe` and `dist\nix-tool-cli.exe`. With Python installed you can also skip the exes
and run `nix-tool.bat` (terminal) or `nix-tool.bat --gui` (the window).

### The window on Linux

`./nix-tool --gui` opens the same main screen if your Python has tkinter (Debian/Ubuntu `python3-tk`,
Arch `tk`, Fedora `python3-tkinter`, NixOS `python3Packages.tkinter`). Without it, use the terminal scan.

Run it as the same user that runs the game, and **keep Minecraft open** while scanning so the live-process
checks can run. On Windows, an administrator terminal additionally unlocks the Prefetch check.

## What it checks

| Area | What it looks for |
| --- | --- |
| Running programs | Auto clickers, macro tools (AutoHotkey, xdotool, ydotool), memory editors, DLL injectors |
| The Minecraft process | `-javaagent` / native agents, `LD_PRELOAD` injection, ptrace attachment, JVM attach socket, jars the game has open that were **deleted from disk** (Linux), DLLs loaded from odd folders (Windows) |
| Mods folders | Known cheat clients by mod id and Java package, unknown clients by cheat-module class names (KillAura, AimAssist, ...), jars nested inside jars, jars hidden under another extension, jars changed after the game started, loader stubs with every class in the default package |
| Cheat terms | Anything that mentions cheat features such as *trigger bot*, *mace aura*, *auto crystal*, *auto cart*, *anchor macro*, *auto totem* or *aim assist* (spelled with or without spaces, dashes or underscores) in class names, language files, settings files, game logs outside of chat, file names and program names |
| Useless obfuscation | Mods whose code was scrambled on purpose: meaningless names (`a`, `lIIl`, `aaaaaea`), encrypted text, obfuscator marks, archive tricks that break inspection tools. Bundled libraries, Minecraft itself and OptiFine are not counted |
| Hidden loaders | Small obfuscated jars that decrypt data and turn it into running code, found by what they do rather than by name |
| Fake identities | Jars that claim to be one of 79 popular mods (Sodium, FerriteCore, ...) without containing that mod's code, when they also hide code or show cheat features |
| Risky abilities | Hiding windows from screen sharing, fake mouse/keyboard input, global key hooks, injecting into other Java programs (every mod with `--deep`; scrambled or fake mods always) |
| Program history (Windows) | Programs this user started, even if the file was deleted since; only matches are reported. Flagged files also show where they were downloaded from |
| Disguised mods | Jars that pretend to be a Fabric API module, e.g. a loose `fabric-rendering-indigo` jar (see below) |
| Versions / libraries | Cheat client versions and launcher libraries (Impact, Wurst, Baritone, ...) |
| Leftover settings | Folders cheat clients leave in the game directory (`meteor-client`, `wurst`, `prestige`, ...) |
| Game logs | Mods the game actually loaded, including ones no longer on disk |
| Resource packs | X-ray packs, and whether they are enabled |
| Leftovers elsewhere | Downloads, Desktop, home, temp, Trash / Recycle Bin, recent-files lists, Windows Prefetch |

Supported launchers: the official launcher, Prism Launcher, PolyMC, MultiMC, ATLauncher, Modrinth App,
CurseForge, GDLauncher, Technic, TLauncher, Lunar, Feather, including Flatpak installs. The folder of any
*running* game is always scanned. Add anything else with `--path DIR`.

### Where traces were found

Every finding prints a `found in:` line with the place and the exact path, and the report ends with a summary
per client:

```
❄ Where client traces were found
  Volt Client  2 places
    ✖ Minecraft Launcher game log → ~/.minecraft/logs/latest.log
    ✖ running game (pid 426) deleted jar → ~/.minecraft/mods/volt-1.4.jar
  Grim Client  2 places
    ▲ Minecraft Launcher versions folder → ~/.minecraft/versions/Grim-1.8.9
    ▲ Downloads folder → ~/Downloads/GrimClient.AppImage
```

Paths are shortened to `~` so the report does not show the account name; use `--full-paths` for full paths.

### About "Fabric Renderer Indigo" and Grim Client

`fabric-renderer-indigo` is a real, harmless module that ships **inside Fabric API**, so nearly every Fabric
player has it. Grim Client hides behind that name, so Nix Tool treats it three ways:

- a jar *named* like it (for example `fabric-rendering-indigo-v2.jar`) whose mod id or classes are something
  else, or a jar that declares its mod id but carries foreign classes: **DETECTED as Grim Client**;
- a loose jar that really is the module: **SUSPICIOUS**, compare its sha256 with the official release;
- bundled inside Fabric API (or another mod): listed as **INFO**, normal, and never called Grim Client.

Known Grim loader files are also matched by sha256, so renaming one does not hide it. The link between a
disguise and a client is the `"client"` field of the `disguises` entry in `signatures.json`.

### About "useless obfuscation"

Scrambling a mod's code does not make it faster or better; it only stops people from checking what it does. Nix
Tool reports it as **SUSPICIOUS** on its own, because some paid or private mods that are not cheats do it too. It
becomes **DETECTED** when the scrambled jar also mentions cheat features, pretends to be a well-known mod, or
behaves like a hidden loader. A jar with only a few shortened names is **INFO**.

### About Krypton

[Krypton](https://modrinth.com/mod/krypton) is a legitimate network optimiser and is never flagged, and neither are
its ports (Krypton Reno, KryptonFoxified, ...). Only the separate cheat called *Krypton Client* is, or a jar that
uses Krypton's id while hiding its code or containing cheat features.

## Results

| Level | Meaning |
| --- | --- |
| `DETECTED` | Matches a known cheat signature, or is built like one. Exit code 2. |
| `SUSPICIOUS` | Needs a human look: a name match, an odd injection, a leftover folder. Exit code 1. |
| `INFO` | Context for staff. Hidden in the terminal unless `--show-info`, always in the report. |
| `CLEAN` | Nothing matched. Exit code 0. |

Reports are written to `./nix-tool-reports/` as `.html` (open in a browser) and `.json`. The **report
fingerprint** printed at the end is also inside the files, so staff can check a file they were sent matches
what they saw on screen.

## Options

```
-y, --yes          skip the consent prompt (you already agreed to the scan)
--game             only scan the Minecraft that is running right now
--gui              open the main screen window
--deep             also search inside every class file for cheat strings (slower, catches obfuscated jars)
--path DIR         extra Minecraft folder to scan (repeatable)
--out DIR          where to save the report (default ./nix-tool-reports)
--no-report        do not write report files
--json             print the report as JSON
--recent-hours N   how far back "recent" deletions and old logs go (default 48)
--full-paths       do not shorten the home folder to ~
--show-info        list INFO items in the terminal
--no-color         plain output
--signatures FILE  use another signatures.json
```

## Adding signatures

Everything the tool recognises lives in [`nixtool/data/signatures.json`](nixtool/data/signatures.json). A client
entry looks like this:

```json
{"name": "Volt Client", "kind": "ghost client", "severity": "detected",
 "ids": ["volt"], "packages": ["com/example/volt"], "names": ["voltclient", "volt-client"],
 "loose_names": ["volt"], "strings": ["volt client"], "config_dirs": ["volt"]}
```

- `ids` - Fabric/Forge mod ids. `packages` - Java packages inside the jar (most reliable).
- `names` - distinctive words matched in file names, command lines and logs.
- `loose_names` - short words only trusted in file and version-folder names.
- `strings` - text searched inside class files with `--deep`. `config_dirs` - folders the client leaves behind.
- `"hashes": {"<sha256>": "Client name"}` at the top level flags an exact file.
- `"cheat_terms": ["trigger bot", "mace aura", ...]` at the top level is the list of feature names searched for
  everywhere. Write each with spaces; every spelling (`TriggerBot`, `trigger_bot`, `trigger-bot`) then matches.
- `"cheat_words": {"macro": ["block", ...]}` lists single words matched anywhere, even inside longer names
  (`AnchorMacro`, `macro_delay`), except before the listed harmless endings (`macroblock`). Because such words
  are common, one on its own inside an ordinary mod jar is only INFO; in file names, settings files, logs and
  program names it is SUSPICIOUS.
- `"known_mods": {"ferritecore": ["malte0811/ferritecore"]}` lists popular mod ids and the Java packages the real
  mod uses; `"lookalike_clients"` names the cheat known to borrow such an id.
- `"capabilities"` are the abilities looked for in code, and `"client_framework"` the class names hacked clients
  are built from.

Most entries match on Java packages taken from each project's public source. Volt and Krypton Client match on
**names, mod ids and leftover folders only**; Prestige and Doomsday also match packages seen in public copies that
may differ from the paid clients; Grim Client is matched by its Fabric Renderer Indigo disguise and four known
file hashes. If you have a sample, add its package or sha256 to make the match certain.

## Limits and fair use

- This is a heuristic scanner, not proof. A renamed, private or kernel-level cheat can evade it, and a
  `SUSPICIOUS` line is a reason to look, not a verdict. A person should make the final call.
- Many items are legitimate on some servers (Freecam, Baritone, replay tools). Check them against your rules.
- Only run it on a computer whose owner agreed. It is built to be run *by the player*, in the open.
- It deliberately does not read browser history, chats, documents or shell history.

## Development

```sh
python3 tests/run_parallel.py               # all tests, one process per class
python3 -m unittest discover -s tests       # the same tests one after another
```

`python tools/make_icon.py` redraws the icon files (pure standard library, no Pillow), and
`python tools/build_exe.py` builds the Windows exes, and `sh tools/build_deb.sh` builds the `.deb`. The window lives in `nixtool/gui.py` and the snowflake
renderer in `nixtool/snowflake.py`.

## Licence and credits

Code: MIT, see [LICENSE](LICENSE). The logo is an icy rendition of the NixOS snowflake, derived from the
NixOS logo by Simon Frankau and Tim Cuthbertson (CC BY 4.0). Nix Tool is not affiliated with or endorsed by
NixOS, Mojang or Microsoft.
