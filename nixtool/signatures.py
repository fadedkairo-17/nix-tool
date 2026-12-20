"""Loads data/signatures.json and answers "does this look like a known cheat?"."""
import json
import os
import re

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DEFAULT_PATH = os.path.join(DATA_DIR, "signatures.json")

_SUFFIXES = ("hack", "module", "feature", "cheat", "mod")


def _token_regex(tokens):
    """Match any token as a whole word-ish unit (so "wurst" does not hit "bratwurstmod")."""
    tokens = sorted({t.lower() for t in tokens if t}, key=len, reverse=True)
    if not tokens:
        return None
    return re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(t) for t in tokens) + r")(?![a-z])")


class Signatures:
    def __init__(self, raw):
        self.raw = raw
        self.version = raw.get("version", "?")
        self.clients = raw.get("clients", [])
        self.tools = raw.get("process_tools", [])
        self.agent_allow = [t.lower() for t in raw.get("agent_allow", [])]
        self.preload_allow = [t.lower() for t in raw.get("preload_allow", [])]
        self.native_allow = [t.lower() for t in raw.get("native_allow", [])]
        self.builtin_ids = {t.lower() for t in raw.get("builtin_mod_ids", [])}

        self.disguises = raw.get("disguises", [])
        self._hashes = {k.lower(): v for k, v in raw.get("hashes", {}).items()}
        self._by_client_name = {c["name"]: c for c in self.clients}

        self._ids, self._names, self._vnames, self._cfg, self._fnames = {}, {}, {}, {}, {}
        self._packages, self.libraries, strings = [], [], {}
        for c in self.clients:
            for n in c.get("loose_names", []):
                self._fnames[n.lower()] = c
                self._vnames[n.lower()] = c
            for s in c.get("strings", []):
                strings[s.lower().encode()] = c
            for i in c.get("ids", []):
                self._ids[i.lower()] = c
            for n in c.get("names", []):
                self._names[n.lower()] = c
                self._vnames[n.lower()] = c
                self._fnames[n.lower()] = c
            for n in c.get("version_names", []):
                self._vnames[n.lower()] = c
            for n in c.get("config_dirs", []):
                self._cfg[n.lower()] = c
            for p in c.get("packages", []):
                self._packages.append((p.strip("/").lower(), c))
            for p in c.get("libraries", []):
                self.libraries.append((p.strip("/").lower(), c))
        self._name_re = _token_regex(self._names)
        self._vname_re = _token_regex(self._vnames)
        self._fname_re = _token_regex(self._fnames)
        self._strings = strings
        self.client_strings_re = (re.compile(b"(?i)" + b"|".join(re.escape(s) for s in sorted(strings, key=len, reverse=True)))
                                  if strings else None)

        self._tools = {}
        for t in self.tools:
            for m in t.get("match", []):
                self._tools[m.lower()] = t
        self._tool_re = _token_regex(self._tools)

        kw = raw.get("module_keywords", {})
        contains = sorted({k.lower() for k in kw.get("contains", [])}, key=len, reverse=True)
        self._kw_contains = re.compile("|".join(re.escape(k) for k in contains)) if contains else None
        self._kw_exact = {k.lower() for k in kw.get("exact", [])}
        deep = sorted({k.lower() for k in kw.get("deep", [])}, key=len, reverse=True)
        self.deep_re = re.compile(b"(?i)" + b"|".join(re.escape(k.encode()) for k in deep)) if deep else None
        self._trace_re = _token_regex(raw.get("trace_keywords", []))

    # -- lookups ---------------------------------------------------------
    def by_id(self, mod_id):
        return self._ids.get((mod_id or "").lower())

    def _by_regex(self, regex, table, text):
        out, seen = [], set()
        if regex is None or not text:
            return out
        for m in regex.finditer(text.lower()):
            client = table[m.group(1)]
            if client["name"] not in seen:
                seen.add(client["name"])
                out.append((client, m.group(1)))
        return out

    def by_name(self, text):
        """[(client, token)] for cheat names found in a file name / command line."""
        return self._by_regex(self._name_re, self._names, text)

    def name_spans(self, low_text):
        """Yield (client, token, position) for every cheat name in already lower-cased text."""
        if self._name_re is not None:
            for m in self._name_re.finditer(low_text):
                yield self._names[m.group(1)], m.group(1), m.start()

    def by_filename(self, text):
        """by_name plus short names (e.g. "volt") that are only trusted for file names."""
        return self._by_regex(self._fname_re, self._fnames, text)

    def client(self, name):
        return self._by_client_name.get(name or "")

    def by_hash(self, sha256):
        name = self._hashes.get((sha256 or "").lower())
        if not name:
            return None
        return self._by_client_name.get(name) or {"name": name, "kind": "known cheat file", "severity": "detected"}

    def by_strings(self, data):
        """--deep: client names appearing as text inside class / resource bytes."""
        out = {}
        if self.client_strings_re is not None:
            for m in self.client_strings_re.finditer(data):
                token = m.group(0).lower()
                out[self._strings[token]["name"]] = (self._strings[token], token.decode())
        return list(out.values())

    def by_version_name(self, text):
        """Like by_name, plus generic names that only mean something for a version folder."""
        return self._by_regex(self._vname_re, self._vnames, text)

    def by_config_dir(self, name):
        return self._cfg.get((name or "").lower())

    def by_packages(self, dirs):
        """dirs: lower-cased directory paths holding .class files inside a jar."""
        out, seen = [], set()
        for pkg, client in self._packages:
            if client["name"] in seen:
                continue
            pre = pkg + "/"
            if any(d == pkg or d.startswith(pre) for d in dirs):
                seen.add(client["name"])
                out.append((client, pkg))
        return out

    def tool_for(self, basename):
        if self._tool_re is None or not basename:
            return None
        m = self._tool_re.search(basename.lower())
        return self._tools[m.group(1)] if m else None

    def trace_keyword(self, text):
        if self._trace_re is None or not text:
            return None
        m = self._trace_re.search(text.lower())
        return m.group(1) if m else None

    def module_keywords(self, basenames):
        """Cheat-module style names among lower-cased class base names."""
        hits = set()
        for base in basenames:
            if self._kw_contains is not None:
                m = self._kw_contains.search(base)
                if m:
                    hits.add(m.group(0))
                    continue
            stem = base
            for suffix in _SUFFIXES:
                if stem.endswith(suffix) and len(stem) > len(suffix):
                    stem = stem[: -len(suffix)]
                    break
            if stem in self._kw_exact:
                hits.add(stem)
        return hits

    def allowed(self, allow_list, text):
        text = (text or "").lower()
        return any(tok in text for tok in allow_list)


def load(path=None):
    with open(path or DEFAULT_PATH, "r", encoding="utf-8") as fh:
        return Signatures(json.load(fh))
