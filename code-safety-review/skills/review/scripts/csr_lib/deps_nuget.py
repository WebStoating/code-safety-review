"""NuGet dependency inventory from project files, Central Package Management, packages.lock.json,
packages.config and dotnet-tools.json. Nothing is restored."""
from __future__ import annotations

import json
import re
from typing import Callable, Dict, List, Optional, Tuple

from . import rules_dotnet, xmlsafe
from .model import FileEntry

EXACT = re.compile(r"^\[?\s*(\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*\]?$")


def exact_version(spec: Optional[str]) -> Optional[str]:
    """`1.2.3` or `[1.2.3]` → "1.2.3"; floating (`1.*`), ranges and MSBuild properties → None."""
    if not spec:
        return None
    s = spec.strip()
    if "$(" in s or "*" in s or "," in s:
        return None
    m = EXACT.match(s)
    if not m or (s.startswith("[") != s.endswith("]")):
        return None
    return m.group(1)


def _mapping(files: List[FileEntry]) -> Tuple[Dict[str, List[str]], Dict[str, str], bool]:
    """(source key → patterns, source key → URL, cleared-with-no-public-source)."""
    patterns: Dict[str, List[str]] = {}
    urls: Dict[str, str] = {}
    cleared = False
    public = False
    for fe in rules_dotnet.nuget_configs(files):
        srcs, c = rules_dotnet._config_sources(fe)
        cleared = cleared or c
        for url, key in srcs:
            urls[key] = url
            public = public or rules_dotnet._is_public(url)
        root, _ = xmlsafe.parse(fe.text or "")
        psm = root.find("packageSourceMapping") if root is not None else None
        if psm is not None:
            for ps in psm.iter("packageSource"):
                patterns.setdefault(ps.get("key") or "", []).extend(
                    (p.get("pattern") or "").lower() for p in ps.iter("package"))
    return patterns, urls, cleared and not public and bool(urls)


def _source_of(pkg_id: str, patterns: Dict[str, List[str]], urls: Dict[str, str], only_private: bool) -> str:
    if patterns:
        best: Tuple[int, str] = (-1, "")
        low = pkg_id.lower()
        for key, pats in patterns.items():
            for p in pats:
                if p == low:
                    score = 10_000
                elif p.endswith("*") and low.startswith(p[:-1]):
                    score = len(p)
                else:
                    continue
                if score > best[0]:
                    best = (score, key)
        if best[0] >= 0:
            url = urls.get(best[1], "")
            return "registry" if rules_dotnet._is_public(url) else "private"
    return "private" if only_private else "registry"


def _lock_entries(fe: FileEntry) -> List[Tuple[str, Optional[str], bool]]:
    try:
        data = json.loads(fe.text or "")
    except ValueError:
        return []
    out = []
    for deps in (data.get("dependencies") or {}).values():
        if not isinstance(deps, dict):
            continue
        for name, ent in deps.items():
            if isinstance(ent, dict) and ent.get("type") != "Project":
                out.append((name, exact_version(ent.get("resolved")), ent.get("type") == "Direct"))
    return out


def _central_versions(files: List[FileEntry]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for fe in files:
        if fe.name.lower() == "directory.packages.props" and fe.text:
            root, _ = xmlsafe.parse(fe.text)
            if root is None:
                continue
            for pv in root.iter("PackageVersion"):
                if pv.get("Include") and pv.get("Version"):
                    out[pv.get("Include").lower()] = pv.get("Version")
    return out


def _project_entries(fe: FileEntry, central: Dict[str, str]) -> List[Tuple[str, Optional[str], bool]]:
    root, _ = xmlsafe.parse(fe.text or "")
    if root is None:
        return []
    out = []
    for tag in ("PackageReference", "PackageDownload", "GlobalPackageReference"):
        for pr in root.iter(tag):
            name = pr.get("Include") or pr.get("Update")
            if not name or pr.get("Update"):
                continue
            ver = pr.get("VersionOverride") or pr.get("Version")
            if ver is None:
                child = pr.find("Version")
                ver = (child.text or "").strip() if child is not None else None
            if ver is None:
                ver = central.get(name.lower())
            out.append((name, exact_version(ver), True))
    return out


def collect(files: List[FileEntry], add: Callable) -> None:
    from .deps import Package  # local import: deps imports this module
    relevant = [f for f in files if f.text is not None and not f.rel.startswith(".git/")
                and "/bin/" not in "/" + f.rel and "/obj/" not in "/" + f.rel and "node_modules/" not in f.rel]
    patterns, urls, only_private = _mapping(relevant)
    central = _central_versions(relevant)
    entries: List[Tuple[str, Optional[str], bool, str]] = []
    for fe in relevant:
        low = fe.name.lower()
        if low == "packages.lock.json":
            entries.extend((n, v, d, fe.rel) for n, v, d in _lock_entries(fe))
        elif fe.ext in (".csproj", ".fsproj", ".vbproj", ".props", ".targets") and low != "directory.packages.props":
            entries.extend((n, v, d, fe.rel) for n, v, d in _project_entries(fe, central))
        elif low == "packages.config":
            root, _ = xmlsafe.parse(fe.text or "")
            for p in (root.iter("package") if root is not None else []):
                if p.get("id"):
                    entries.append((p.get("id"), exact_version(p.get("version")), True, fe.rel))
        elif low == "dotnet-tools.json":
            try:
                tools = (json.loads(fe.text or "") or {}).get("tools") or {}
            except (ValueError, AttributeError):
                tools = {}
            for name, ent in tools.items():
                if isinstance(ent, dict):
                    entries.append((name, exact_version(ent.get("version")), True, fe.rel))
    pinned = {n.lower() for n, v, _, _ in entries if v}
    direct = {n.lower() for n, _, d, _ in entries if d}
    for name, ver, _, manifest in entries:
        if ver is None and name.lower() in pinned:
            continue
        add(Package("NuGet", name, ver, name.lower() in direct, _source_of(name, patterns, urls, only_private),
                    None, None, manifest))
