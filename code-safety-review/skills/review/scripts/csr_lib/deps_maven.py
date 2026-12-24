"""Maven/Gradle dependency inventory from pom.xml, Gradle scripts, version catalogs and Gradle lockfiles.
Only what is written literally is read: Gradle/Maven are never run, so transitive dependencies are known only
from lockfiles. Package name = "group:artifact"; Gradle plugins are inventoried as their marker artifact."""
from __future__ import annotations

import posixpath
import re
from typing import Callable, Dict, List, Optional, Tuple

from . import rules_jvm, xmlsafe
from .model import FileEntry

PROP = re.compile(r"\$\{([^}]+)\}")
GAV_LIT = re.compile(r"""["']([A-Za-z0-9_][\w.\-]*):([A-Za-z0-9_][\w.\-]*):([^"'@:\s]+)(?::[\w.\-]+)?(?:@\w+)?["']""")
GAV_MAP = re.compile(r"""\bgroup\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']"""
                     r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
PLUGIN_ID = re.compile(r"""\bid\s*\(?\s*["']([\w.\-]+)["']\s*\)?\s*version\s*\(?\s*["']([^"']+)["']""")
LOCK_LINE = re.compile(r"^([\w.\-]+):([\w.\-]+):([^=\s]+)=", re.M)


def exact(v: Optional[str]) -> Optional[str]:
    if not v:
        return None
    v = v.strip()
    if not v or "$" in v or "+" in v or v[0] in "[(" or v.lower().startswith(("latest.", "release")) or " " in v:
        return None
    return v


def resolve_props(value: Optional[str], props: Dict[str, str]) -> Optional[str]:
    """Substitute ${name} (≤5 rounds). None if anything stays unresolved."""
    if value is None:
        return None
    v = value
    for _ in range(5):
        if "${" not in v:
            break
        v = PROP.sub(lambda m: props.get(m.group(1), m.group(0)), v)
    return None if "${" in v else v


# ------------------------------------------------------------------ pom.xml ----

def _t(el, path: str) -> Optional[str]:
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text else None


def _pom_props(rel: str, poms: Dict[str, object], seen=None) -> Dict[str, str]:
    seen = seen or set()
    if rel in seen or rel not in poms:
        return {}
    seen.add(rel)
    root = poms[rel]
    props: Dict[str, str] = {}
    parent = root.find("parent")
    if parent is not None:
        rp = _t(parent, "relativePath")
        cand = posixpath.normpath(posixpath.join(posixpath.dirname(rel), rp if rp is not None else "../pom.xml"))
        if cand.endswith("/") or not cand.endswith(".xml"):
            cand = posixpath.join(cand, "pom.xml")
        if cand not in poms:
            ga = (_t(parent, "groupId"), _t(parent, "artifactId"))
            cand = next((r for r, p in poms.items() if (_t(p, "groupId") or _t(p, "parent/groupId"),
                                                         _t(p, "artifactId")) == ga), cand)
        props.update(_pom_props(cand, poms, seen))
        for k in ("version", "groupId"):
            if _t(parent, k):
                props[f"project.parent.{k}"] = _t(parent, k)
                props.setdefault(f"project.{k}", _t(parent, k))
    for k in ("version", "groupId", "artifactId"):
        if _t(root, k):
            props[f"project.{k}"] = _t(root, k)
            props[k if k != "version" else "version"] = _t(root, k)
    pe = root.find("properties")
    if pe is not None:
        for child in pe:
            if isinstance(child.tag, str):
                props[child.tag] = (child.text or "").strip()
    return props


def _pom_entries(rel: str, poms: Dict[str, object]) -> List[Tuple[str, Optional[str]]]:
    root = poms[rel]
    props = _pom_props(rel, poms)
    out = []
    for d in root.iter("dependency"):
        g, a = _t(d, "groupId"), _t(d, "artifactId")
        if g and a:
            out.append((f"{resolve_props(g, props) or g}:{resolve_props(a, props) or a}",
                        exact(resolve_props(_t(d, "version"), props))))
    for p in root.iter("plugin"):
        a = _t(p, "artifactId")
        if a:
            g = _t(p, "groupId") or "org.apache.maven.plugins"
            out.append((f"{resolve_props(g, props) or g}:{a}", exact(resolve_props(_t(p, "version"), props))))
    for e in root.iter("extension"):
        g, a = _t(e, "groupId"), _t(e, "artifactId")
        if g and a:
            out.append((f"{g}:{a}", exact(resolve_props(_t(e, "version"), props))))
    return out


# ------------------------------------------------------------------ gradle ----

def _catalog(text: str) -> List[Tuple[str, Optional[str]]]:
    sections: Dict[str, Dict[str, str]] = {}
    cur = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[([\w.-]+)\]$", line)
        if m:
            cur = m.group(1)
            sections.setdefault(cur, {})
            continue
        m = re.match(r"^([\w.\-\"]+)\s*=\s*(.+)$", line)
        if m and cur:
            sections[cur][m.group(1).strip('"')] = m.group(2).strip()
    versions = {k: v.strip('"') for k, v in sections.get("versions", {}).items() if v.startswith('"')}

    def field(val: str, key: str) -> Optional[str]:
        m = re.search(r"(?<![\w.])" + re.escape(key) + r"\s*=\s*\"([^\"]*)\"", val)
        return m.group(1) if m else None

    def ver(val: str) -> Optional[str]:
        if val.startswith('"'):
            return None
        ref = field(val, "version.ref")
        if ref:
            return versions.get(ref)
        v = field(val, "version")
        if v is None:
            m = re.search(r"version\s*=\s*\{[^}]*\b(strictly|require|prefer)\s*=\s*\"([^\"]*)\"", val)
            v = m.group(2) if m else None
        return v

    out = []
    for val in sections.get("libraries", {}).values():
        if val.startswith('"'):
            parts = val.strip('"').split(":")
            if len(parts) >= 2:
                out.append((f"{parts[0]}:{parts[1]}", exact(parts[2]) if len(parts) > 2 else None))
            continue
        mod = field(val, "module")
        g, n = (mod.split(":", 1) if mod and ":" in mod else (field(val, "group"), field(val, "name")))
        if g and n:
            out.append((f"{g}:{n}", exact(ver(val))))
    for val in sections.get("plugins", {}).values():
        pid = val.strip('"').split(":")[0] if val.startswith('"') else field(val, "id")
        if pid:
            v = val.strip('"').split(":")[1] if val.startswith('"') and ":" in val else ver(val)
            out.append((f"{pid}:{pid}.gradle.plugin", exact(v)))
    return out


def _gradle_script(text: str) -> List[Tuple[str, Optional[str]]]:
    out = []
    for m in GAV_LIT.finditer(text):
        out.append((f"{m.group(1)}:{m.group(2)}", exact(m.group(3))))
    for m in GAV_MAP.finditer(text):
        out.append((f"{m.group(1)}:{m.group(2)}", exact(m.group(3))))
    for m in PLUGIN_ID.finditer(text):
        out.append((f"{m.group(1)}:{m.group(1)}.gradle.plugin", exact(m.group(2))))
    return out


# ----------------------------------------------------------------- collect ----

def collect(files: List[FileEntry], add: Callable) -> None:
    from .deps import Package  # local import: deps imports this module
    relevant = [f for f in files if f.text is not None and not f.rel.startswith(".git/")
                and "node_modules/" not in f.rel and "/build/" not in "/" + f.rel and "/target/" not in "/" + f.rel]
    only_private = rules_jvm.maven_repos(relevant)[1]
    poms: Dict[str, object] = {}
    for fe in relevant:
        if fe.name == "pom.xml":
            root, _ = xmlsafe.parse(fe.text)
            if root is not None:
                poms[fe.rel] = root
    declared: List[Tuple[str, Optional[str], str]] = []
    locked: List[Tuple[str, Optional[str], str]] = []
    for rel in poms:
        declared.extend((n, v, rel) for n, v in _pom_entries(rel, poms))
    for fe in relevant:
        low = fe.name.lower()
        if low.endswith(".versions.toml"):
            declared.extend((n, v, fe.rel) for n, v in _catalog(fe.text))
        elif rules_jvm.GRADLE_SCRIPT.search(fe.rel):
            declared.extend((n, v, fe.rel) for n, v in _gradle_script(fe.text))
        elif low.endswith("gradle.lockfile"):
            locked.extend((f"{m.group(1)}:{m.group(2)}", exact(m.group(3)), fe.rel)
                          for m in LOCK_LINE.finditer(fe.text))
    direct = {n for n, _, _ in declared}
    entries = declared + locked
    pinned = {n for n, v, _ in entries if v}
    src = "private" if only_private else "registry"
    for name, ver, manifest in entries:
        if ver is None and name in pinned:
            continue
        add(Package("Maven", name, ver, name in direct, src, None, None, manifest))
