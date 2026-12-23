"""Judges Java classes without running them: are they obfuscated, and what could they do?

Everything here works from class *names* and each class file's constant pool (its table of strings and
references). Nothing is decompiled, loaded or executed.
"""
import re
import struct
from dataclasses import dataclass, field

# Bundled libraries are often shrunk to short names; they say nothing about the mod itself.
LIBRARY_ROOTS = ("kotlin/", "kotlinx/", "scala/", "org/jetbrains/", "org/intellij/", "com/google/", "org/apache/",
                 "com/sun/", "io/netty/", "org/objectweb/", "com/fasterxml/", "org/json/", "okhttp3/", "okio/",
                 "org/slf4j/", "javassist/", "org/lwjgl/", "imgui/", "org/spongepowered/", "com/llamalad7/",
                 "org/bytedeco/", "org/joml/", "it/unimi/", "org/yaml/", "org/tomlj/", "com/electronwill/",
                 "org/java_websocket/", "org/bouncycastle/", "org/antlr/", "org/luaj/", "org/mozilla/")
JAVA_WORDS = {"do", "if", "for", "int", "new", "try", "byte", "case", "char", "else", "enum", "goto", "long", "null",
              "this", "true", "void", "break", "catch", "class", "const", "final", "float", "short", "super", "throw",
              "while", "assert", "double", "false", "import", "native", "public", "return", "static", "switch"}
_CONFUSING = re.compile(r"^(?:[Il1]{2,}|[O0oQ]{2,}|[Il1O0]{3,}|_+|[iIjJlL1]{5,}|(.)\1{3,})$")
_BASE64 = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
MARKERS = (("Allatori", re.compile(rb"allatori", re.I)), ("Zelix KlassMaster", re.compile(rb"ZKM\d+\.\d|zelix", re.I)),
           ("Skidfuscator", re.compile(rb"skidfuscator", re.I)), ("Branchlock", re.compile(rb"branchlock", re.I)),
           ("Paramorphism", re.compile(rb"paramorphism", re.I)), ("Stringer", re.compile(rb"com/licel/stringer")),
           ("qProtect", re.compile(rb"qprotect", re.I)), ("Bozar", re.compile(rb"bozar", re.I)),
           ("sb27", re.compile(rb"superblaubeere27/obf", re.I)), ("DashO", re.compile(rb"com/preemptive", re.I)))


@dataclass
class Obfuscation:
    level: str = ""                              # "" | partial | heavy
    classes: int = 0                             # classes that belong to the mod itself
    reasons: list = field(default_factory=list)  # plain-language evidence
    examples: list = field(default_factory=list)


def parse_class(data):
    """Return (utf8 constants, string literals) of a class file, or None if it is not a valid one."""
    if data[:4] != b"\xca\xfe\xba\xbe" or len(data) < 12:
        return None
    try:
        count = struct.unpack_from(">H", data, 8)[0]
        off, i, utf, literal_refs = 10, 1, {}, []
        while i < count:
            tag = data[off]
            if tag == 1:
                length = struct.unpack_from(">H", data, off + 1)[0]
                utf[i] = data[off + 3:off + 3 + length]
                off += 3 + length
            elif tag == 8:
                literal_refs.append(struct.unpack_from(">H", data, off + 1)[0])
                off += 3
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                off += 5
            elif tag in (5, 6):
                off += 9
                i += 1
            elif tag in (7, 16, 19, 20):
                off += 3
            elif tag == 15:
                off += 4
            else:
                return None
            i += 1
        return set(utf.values()), [utf[r] for r in literal_refs if r in utf]
    except (struct.error, IndexError):
        return None


def meaningless(base):
    """True for class names that carry no meaning: a, bC, lIIl, unicode junk, Java keywords."""
    if len(base) <= 2 or base in JAVA_WORDS or _CONFUSING.match(base):
        return True
    return any(ord(ch) > 0x2E7F and not ch.isalpha() or 0x7F <= ord(ch) < 0xC0 or ch in "\u200b\u200c\u200d\ufeff"
               for ch in base)


def _counter_style(bases):
    """Names handed out by a counter: aaaaaea, aaaaady, aaaaacd ... (same length, nearly the same start)."""
    lengths = {}
    for b in bases:
        if len(b) >= 4 and b.isalpha() and (b.islower() or b.isupper()):
            lengths.setdefault(len(b), []).append(b)
    best = max(lengths.values(), key=len, default=[])
    if len(best) < 12:
        return []
    keep = len(best[0]) - 3 if len(best[0]) > 5 else len(best[0]) - 2
    heads = {}
    for b in best:
        heads[b[:keep]] = heads.get(b[:keep], 0) + 1
    return best if max(heads.values()) >= 0.6 * len(best) else []


def _garbled(raw):
    """True when a string literal looks encrypted rather than readable."""
    text = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "replace")
    if len(text) < 3:
        return False
    odd = sum(1 for ch in text if (ord(ch) < 32 and ch not in "\n\r\t\f\x1b") or 0x7F <= ord(ch) < 0xA0
              or ch == "\ufffd" or 0xE000 <= ord(ch) <= 0xF8FF)
    return odd >= max(1, len(text) * 0.12) or bool(_BASE64.match(text))


def own_classes(names):
    """Class entry names that belong to the mod itself, not to a bundled library."""
    return [n for n in names if not n.lower().startswith(LIBRARY_ROOTS + ("meta-inf/",))
            and not n.endswith(("module-info.class", "package-info.class"))]


def judge(names, read, sample=16):
    """names: class entry names; read(name) -> bytes or None. Returns an Obfuscation."""
    own = own_classes(names)
    result = Obfuscation(classes=len(own))
    if len(own) < 4:
        return result
    bases = [n.rsplit("/", 1)[-1][:-6].split("$")[0] for n in own]
    unique = sorted(set(bases))
    junk = [b for b in unique if meaningless(b)]
    counted = _counter_style(unique)
    junk_set = set(junk) | set(counted)
    share = sum(1 for b in bases if b in junk_set) / float(len(bases))
    score = 0
    if share >= 0.5:
        score += 3
        result.reasons.append("%d%% of its %d classes have meaningless names" % (round(share * 100), len(own)))
    elif share >= 0.15:
        score += 1
        result.reasons.append("%d%% of its %d classes have meaningless names" % (round(share * 100), len(own)))
    confusing = [b for b in unique if _CONFUSING.match(b) or any(ord(ch) > 0x7E for ch in b)]
    if len(confusing) >= 3 and share >= 0.15:
        score += 1
        result.reasons.append("names are built to be confusing to read (such as %s)" % ", ".join(map(ascii, confusing[:4])))
    result.examples = [ascii(b).strip("'") for b in (counted or junk)[:8]] if share >= 0.15 else []

    step = max(1, len(own) // sample)
    parsed = literals = garbled = bare = 0
    markers = set()
    for name in own[::step][:sample + 4]:
        data = read(name)
        if data is None:
            continue
        for label, regex in MARKERS:
            if regex.search(data):
                markers.add(label)
        info = parse_class(data)
        if info is None:
            continue
        parsed += 1
        utf, strings = info
        bare += b"SourceFile" not in utf and b"LineNumberTable" not in utf
        literals += len(strings)
        garbled += sum(1 for s in strings if _garbled(s))
    if literals >= 8 and garbled >= 0.35 * literals:
        score += 3
        result.reasons.append("its text is encrypted (%d of %d sampled strings are unreadable)" % (garbled, literals))
    if markers and score:
        score += 2
        result.reasons.append("carries the mark of the obfuscator %s" % ", ".join(sorted(markers)))
    if parsed >= 4 and bare >= 0.9 * parsed and score:
        result.reasons.append("debug information was stripped out")
    result.level = "heavy" if score >= 3 else "partial" if score else ""
    return result


def zip_tricks(infolist):
    """Archive tricks that exist only to break tools which try to look inside a jar."""
    out, seen, repeated = [], set(), 0
    fake_dirs = locked = odd = 0
    for zi in infolist:
        name = zi.filename
        low = name.lower()
        if low.endswith((".class/", ".class//")):
            fake_dirs += 1
        if low.endswith(".class"):
            repeated += name in seen
            seen.add(name)
        locked += bool(zi.flag_bits & 0x1)
        odd += any(ord(ch) < 32 for ch in name) or len(name) > 1000
    if fake_dirs:
        out.append("%d classes are disguised as folders" % fake_dirs)
    if repeated:
        out.append("%d classes appear more than once under the same name" % repeated)
    if locked:
        out.append("%d entries are marked as password protected" % locked)
    if odd:
        out.append("%d entries have names made to crash archive tools" % odd)
    return out
