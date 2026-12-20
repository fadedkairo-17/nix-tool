"""Reads a jar (a zip) without running it and says what is inside."""
import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field

MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_JAR_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 200000
MAX_NESTED_DEPTH = 3
SERVER_PLUGIN_FILES = {"plugin.yml", "paper-plugin.yml", "bungee.yml", "velocity-plugin.json"}
DEFAULT_PACKAGE = "(default package)"
DEEP_TEXT_EXT = (".json", ".lang", ".txt", ".properties", ".toml", ".yml", ".yaml")


@dataclass
class JarInfo:
    path: str
    name: str = ""
    size: int = 0
    mtime: float = 0.0
    sha256: str = ""
    loader: str = ""
    mod_ids: list = field(default_factory=list)
    mod_names: list = field(default_factory=list)
    mod_version: str = ""
    nested_ids: list = field(default_factory=list)
    class_count: int = 0
    packages: list = field(default_factory=list)          # top-level packages of the jar's own classes
    nested_in: dict = field(default_factory=dict)         # nested mod id -> nested jar file name
    signature_hits: list = field(default_factory=list)   # {client, kind, severity, reason}
    keywords: list = field(default_factory=list)          # cheat-module class names
    string_keywords: list = field(default_factory=list)   # --deep: strings inside classes
    is_agent: bool = False
    is_server_plugin: bool = False
    has_metadata: bool = False
    error: str = ""

    @property
    def all_ids(self):
        return set(self.mod_ids) | set(self.nested_ids)

    def label(self):
        if self.mod_names:
            return self.mod_names[0]
        if self.mod_ids:
            return self.mod_ids[0]
        return self.name


def is_zip(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in (b"PK\x03\x04", b"PK\x05\x06")
    except OSError:
        return False


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _add_unique(target, values):
    for value in values:
        if value and value not in target:
            target.append(value)


def _parse_metadata(low_name, data, info, depth, inside=""):
    text = data.decode("utf-8", "replace")
    ids, names, version, loader = [], [], "", ""
    if low_name == "fabric.mod.json":
        loader = "fabric"
        try:
            doc = json.loads(text, strict=False)
            ids, names, version = [str(doc.get("id", ""))], [str(doc.get("name", ""))], str(doc.get("version", ""))
        except (ValueError, AttributeError):
            ids = re.findall(r'"id"\s*:\s*"([^"]+)"', text)[:1]
    elif low_name == "quilt.mod.json":
        loader = "quilt"
        try:
            ql = json.loads(text, strict=False).get("quilt_loader", {})
            ids, version = [str(ql.get("id", ""))], str(ql.get("version", ""))
            names = [str(ql.get("metadata", {}).get("name", ""))]
        except (ValueError, AttributeError):
            ids = re.findall(r'"id"\s*:\s*"([^"]+)"', text)[:1]
    elif low_name in ("meta-inf/mods.toml", "meta-inf/neoforge.mods.toml"):
        loader = "neoforge" if "neoforge" in low_name else "forge"
        ids = re.findall(r'^\s*modId\s*=\s*["\']([^"\']+)["\']', text, re.M)
        names = re.findall(r'^\s*displayName\s*=\s*["\']([^"\']+)["\']', text, re.M)
        found = re.findall(r'^\s*version\s*=\s*["\']([^"\']+)["\']', text, re.M)
        version = found[0] if found else ""
    elif low_name == "mcmod.info":
        loader = "forge"
        ids = re.findall(r'"modid"\s*:\s*"([^"]+)"', text)
        names = re.findall(r'"name"\s*:\s*"([^"]+)"', text)
        found = re.findall(r'"version"\s*:\s*"([^"]+)"', text)
        version = found[0] if found else ""
    ids = [i.strip() for i in ids if i and i.strip()]
    if depth == 0:
        info.has_metadata = True
        info.loader = info.loader or loader
        _add_unique(info.mod_ids, ids)
        _add_unique(info.mod_names, [n for n in names if n])
        info.mod_version = info.mod_version or version
    else:
        _add_unique(info.nested_ids, ids)
        for mod_id in ids:
            info.nested_in.setdefault(mod_id, inside)
    return ids


def _hit(info, client, reason):
    for existing in info.signature_hits:
        if existing["client"] == client["name"]:
            if reason not in existing["reason"]:
                existing["reason"] += "; " + reason
            return
    info.signature_hits.append({"client": client["name"], "kind": client.get("kind", "cheat"),
                                "severity": client.get("severity", "detected"), "reason": reason})


def _is_label_file(low):
    """Small text files that name a mod's features: language files and top-level settings."""
    return "/lang/en_" in low or "/" not in low


def _deep(zf, zi, info, sigs, strings, where):
    try:
        data = zf.read(zi)
    except Exception:
        return
    strings.update(sigs.terms_in(data))
    for client, token in sigs.by_strings(data):
        _hit(info, client, 'text "%s" in %s%s' % (token, zi.filename, where))


def _walk(zf, info, sigs, deep, depth, inside):
    where = " (inside nested jar %s)" % inside if inside else ""
    dirs, bases, strings = set(), set(), set()
    for zi in zf.infolist()[:MAX_ENTRIES]:
        name = zi.filename
        if name.endswith("/"):
            continue
        low = name.lower()
        if low.endswith(".class"):
            info.class_count += 1
            slash = low.rfind("/")
            dirs.add(low[:slash] if slash >= 0 else "")
            base = low[slash + 1:-6]
            dollar = base.find("$")
            bases.add(base[:dollar] if dollar > 0 else base)
            if deep and zi.file_size <= 2 * 1024 * 1024:
                _deep(zf, zi, info, sigs, strings, where)
        elif low in ("fabric.mod.json", "quilt.mod.json", "meta-inf/mods.toml",
                     "meta-inf/neoforge.mods.toml", "mcmod.info"):
            try:
                for mod_id in _parse_metadata(low, zf.read(zi), info, depth, inside):
                    client = sigs.by_id(mod_id)
                    if client:
                        _hit(info, client, 'mod id "%s"%s' % (mod_id, where))
            except Exception:
                pass
        elif low == "meta-inf/manifest.mf":
            try:
                manifest = zf.read(zi)
                if depth == 0 and re.search(rb"^(Premain-Class|Agent-Class|Launcher-Agent-Class):", manifest, re.M):
                    info.is_agent = True
            except Exception:
                pass
        elif low in SERVER_PLUGIN_FILES:
            info.is_server_plugin = True
        elif low.endswith(".jar") and depth < MAX_NESTED_DEPTH and zi.file_size <= MAX_ENTRY_BYTES:
            try:
                with zipfile.ZipFile(io.BytesIO(zf.read(zi))) as nested:
                    _walk(nested, info, sigs, deep, depth + 1, os.path.basename(name))
            except Exception:
                pass
        elif low.endswith(DEEP_TEXT_EXT) and zi.file_size <= 1024 * 1024 and (deep or _is_label_file(low)):
            _deep(zf, zi, info, sigs, strings, where)
    if depth == 0:
        info.packages = sorted({"/".join(d.split("/")[:2]) if d else DEFAULT_PACKAGE for d in dirs})[:60]
    for client, pkg in sigs.by_packages(dirs):
        _hit(info, client, "package %s%s" % (pkg.replace("/", "."), where))
    _add_unique(info.keywords, sorted(sigs.module_keywords(bases)))
    _add_unique(info.string_keywords, sorted(strings))


def analyze(path, sigs, deep=False, hash_file=True):
    """Inspect one jar on disk. Never raises; problems end up in info.error."""
    info = JarInfo(path=str(path), name=os.path.basename(str(path)))
    try:
        st = os.stat(path)
        info.size, info.mtime = st.st_size, st.st_mtime
        if st.st_size > MAX_JAR_BYTES:
            info.error = "skipped: larger than %d MB" % (MAX_JAR_BYTES // (1024 * 1024))
            return info
        if hash_file:
            info.sha256 = sha256_file(path)
            known = sigs.by_hash(info.sha256)
            if known:
                _hit(info, known, "known file hash")
        with zipfile.ZipFile(path) as zf:
            _walk(zf, info, sigs, deep, 0, "")
    except Exception as exc:  # corrupt zip, permissions, vanished file...
        info.error = "%s: %s" % (type(exc).__name__, exc)
    return info


def report(info, ctx, category, where):
    """Turn a JarInfo into findings. `where` names the place (e.g. "Prism Launcher mods folder").

    Returns the worst severity added (or None)."""
    worst = None
    order = {"detected": 0, "suspicious": 1, "info": 2}

    def add(severity, title, detail, evidence=(), client=""):
        nonlocal worst
        if info.is_server_plugin and severity != "info":
            severity, detail = "info", detail + " (this jar is a server plugin, e.g. an anticheat, not a client mod)"
        ev = list(evidence)
        if info.sha256:
            ev.append("sha256 " + info.sha256)
        ctx.add(severity, category, title, detail, info.path, ev, client=client, location=where)
        if worst is None or order[severity] < order[worst]:
            worst = severity

    disguise_findings = _check_disguises(info, ctx.sigs)   # may add signature hits, so do it first
    kw, skw = info.keywords, info.string_keywords
    kw_text = "cheat-module class names: " + ", ".join(kw) if kw else ""
    skw_text = "cheat-module strings: " + ", ".join(skw) if skw else ""
    for hit in info.signature_hits:
        add(hit["severity"], "%s (%s)" % (hit["client"], hit["kind"]),
            hit["reason"] if hit["reason"].startswith("disguised") else "matched %s" % hit["reason"],
            [kw_text, skw_text], client=hit["client"])
    flagged = any(h["severity"] != "info" for h in info.signature_hits)
    if not flagged:
        strong = [k for k in kw if k not in ctx.sigs.weak_terms]   # "macro" alone never counts against a mod
        if len(strong) >= 5:
            add("detected", "Cheat modules inside %s" % info.name,
                "%d cheat-module class names in one jar" % len(kw), [kw_text])
        elif len(strong) >= 2:
            add("suspicious", "Cheat-like class names inside %s" % info.name,
                "%d cheat-module class names in one jar" % len(kw), [kw_text])
        elif kw and not info.signature_hits:
            add("info", "Cheat-like class name inside %s" % info.name, "class names: %s" % ", ".join(kw))
        if len(skw) >= 6:
            add("detected", "Cheat features named inside %s" % info.name,
                "the jar's text mentions %d cheat features" % len(skw), ["mentions: " + ", ".join(skw)])
        elif [s for s in skw if s not in ctx.sigs.weak_terms]:
            add("suspicious", "Cheat terms mentioned inside %s" % info.name,
                "the jar's text mentions: %s" % ", ".join(skw), ["mentions: " + ", ".join(skw)])
        elif skw:   # only a common word such as "macro": worth listing, not worth accusing a mod over
            add("info", 'The word "%s" appears inside %s' % (skw[0], info.name),
                "many ordinary mods use this word; check it only if the mod is unfamiliar")
    for client, token in ctx.sigs.by_filename(info.name):
        if not any(h["client"] == client["name"] for h in info.signature_hits):
            sev = "suspicious" if client.get("severity") != "info" else "info"
            add(sev, "File named like %s (%s)" % (client["name"], client.get("kind", "cheat")),
                'file name contains "%s"; the contents did not match a signature, so check it by hand' % token,
                client=client["name"])
    named = ctx.sigs.terms_in(os.path.splitext(info.name)[0])
    if named:
        add("suspicious", "File name mentions a cheat: %s" % info.name, "file name contains: %s" % ", ".join(named))
    for severity, title, detail, evidence, client in disguise_findings:
        add(severity, title, detail, evidence, client=client)
    return worst


def _check_disguises(info, sigs):
    """Mods that are normal when bundled (e.g. inside Fabric API) but are a known disguise as a loose jar.

    A jar that only pretends to be the mod becomes a signature hit for the client known to use that
    disguise (the "client" field of the disguise entry). Everything else is returned as plain findings."""
    out = []
    low_name = info.name.lower()
    for d in sigs.disguises:
        ids = [i.lower() for i in d.get("ids", [])]
        genuine = [g.strip("/").lower() for g in d.get("genuine_packages", [])]
        parent = d.get("normal_parent", "its parent mod")
        owner = sigs.client(d.get("client"))
        own = [i for i in info.mod_ids if i.lower() in ids]
        nested = [i for i in info.nested_ids if i.lower() in ids]
        named = any(n.lower() in low_name for n in d.get("names", []))
        foreign = [p for p in info.packages if not any(p == g or p.startswith(g + "/") or g.startswith(p + "/")
                                                       for g in genuine)]
        places = ", ".join(p.replace("/", ".") for p in foreign[:8])
        reason = ""
        if own and foreign:
            reason = ('disguised as %s: it declares mod id "%s" but contains classes that are not part of '
                      "the real mod (%s)" % (d["name"], own[0], places))
        elif named and not own and info.class_count and foreign:
            reason = ('disguised as %s: the file is named after it, but it declares mod id "%s" and its %d '
                      "classes are in %s" % (d["name"], ", ".join(info.mod_ids) or "none", info.class_count, places))
        if reason and owner:
            _hit(info, dict(owner, severity="detected"), reason)
        elif reason:
            out.append(("detected", "Jar disguised as %s" % d["name"], reason, [], d["name"]))
        elif d.get("standalone"):
            continue   # this mod is normally its own jar, and this copy is the real thing or unrelated
        elif own:
            out.append(("suspicious", "%s as a separate jar" % d["name"],
                        "this mod normally ships inside %s, not as its own file; loose copies are a common disguise%s, "
                        "so compare the sha256 with the official release"
                        % (parent, " (used by %s)" % owner["name"] if owner else ""), [], d["name"]))
        elif named:
            out.append(("suspicious", "File named like %s" % d["name"],
                        "the file name imitates this mod%s but its metadata says: %s"
                        % (", a disguise used by %s," % owner["name"] if owner else "",
                           ", ".join(info.mod_ids) or "no mod metadata"), [], owner["name"] if owner else d["name"]))
        elif nested:
            out.append(("info", "%s found (bundled)" % d["name"],
                        "bundled inside this jar as %s; that is normal for %s"
                        % (info.nested_in.get(nested[0]) or "a nested jar", parent), [], ""))
    return out
