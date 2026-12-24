"""Maven metadata check and deep audit from Maven Central (and the Gradle Plugin Portal for plugin markers):
search metadata, then the published POM and jar downloaded, safely extracted and scanned. Nothing is executed."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

from . import xmlsafe
from .deps import Package
from .registry import _age_days, _scan_dir, is_network_error, safe_extract

CENTRAL = "https://repo1.maven.org/maven2/"
PORTAL = "https://plugins.gradle.org/m2/"
SEARCH = "https://search.maven.org/solrsearch/select"
ALLOWED_HOSTS = {"repo1.maven.org", "plugins.gradle.org", "search.maven.org"}
COORD_PART = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,199}$")
EXEC_PLUGINS = ("exec-maven-plugin", "maven-antrun-plugin", "gmavenplus-plugin", "groovy-maven-plugin")


def _valid(*parts: Optional[str]) -> bool:
    return all(p and COORD_PART.match(p) and ".." not in p for p in parts)


def _split(name: str) -> Tuple[str, str]:
    g, _, a = name.partition(":")
    return g, a


def _iso(ms: Any) -> Optional[str]:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def metadata(p: Package, http) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"created": None, "versions_count": 0, "version_published": None, "red_flags": [],
                            "notes": []}
    g, a = _split(p.name)
    if not _valid(g, a):
        meta["error"] = "invalid Maven coordinate — not fetched"
        return meta
    if a.endswith(".gradle.plugin"):
        meta["notes"].append("Gradle plugin marker: registry age/version metadata not available")
        return meta
    q = f'g:"{g}" AND a:"{a}"'
    try:
        res = http.get_json(f"{SEARCH}?q={quote(q)}&core=gav&rows=200&wt=json")
    except Exception as e:
        if is_network_error(e):
            meta["network_error"] = True
        meta["error"] = f"Maven Central search unavailable: {type(e).__name__}"
        return meta
    resp = (res or {}).get("response") or {}
    docs = [d for d in resp.get("docs") or [] if isinstance(d, dict)]
    flags = meta["red_flags"]
    if not docs:
        flags.append("not-on-registry")
        return meta
    stamps = [d.get("timestamp") for d in docs if d.get("timestamp")]
    meta["versions_count"] = max(int(resp.get("numFound") or 0), len(docs))
    meta["created"] = _iso(min(stamps)) if stamps else None
    cur = next((d for d in docs if d.get("v") == p.version), None)
    meta["version_published"] = _iso(cur.get("timestamp")) if cur else None
    age = _age_days(meta["created"])
    if age is not None and age < 30:
        flags.append("age<30d")
    vage = _age_days(meta["version_published"])
    if vage is not None and vage < 7:
        flags.append("version-age<7d")
    if meta["versions_count"] <= 3:
        flags.append("versions<=3")
    return meta


def _path(base: str, g: str, a: str, v: str, ext: str) -> str:
    return f"{base}{'/'.join(quote(x) for x in g.split('.'))}/{quote(a)}/{quote(v)}/{quote(a)}-{quote(v)}.{ext}"


def _allowed(url: str) -> bool:
    u = urlparse(url)
    return u.scheme == "https" and (u.hostname or "") in ALLOWED_HOSTS


def _fetch(http, url: str, dest: Path) -> Path:
    if not _allowed(url):
        raise PermissionError(f"not on an allowed host — not fetched: {url[:120]}")
    return http.download(url, dest)


def _pom_flags(pom_text: str) -> List[str]:
    root, _ = xmlsafe.parse(pom_text)
    arts = [(_t.text or "").strip() for _t in root.iter("artifactId")] if root is not None else \
        re.findall(r"<artifactId>\s*([^<\s]+)", pom_text)
    return ["pom-has-exec-plugin"] if any(a in EXEC_PLUGINS for a in arts) else []


def _jar_flags(root: Path) -> List[str]:
    flags = []
    rels = [str(f.relative_to(root)).replace("\\", "/") for f in root.rglob("*") if f.is_file()]
    services = [r for r in rels if r.startswith("META-INF/services/")]
    if "META-INF/services/javax.annotation.processing.Processor" in services:
        flags.append("jar-has-annotation-processor")
    if [s for s in services if not s.endswith("javax.annotation.processing.Processor")]:
        flags.append("jar-has-services")
    if any(r.lower().endswith((".so", ".dll", ".dylib", ".jnilib")) for r in rels):
        flags.append("jar-has-native")
    mf = root / "META-INF" / "MANIFEST.MF"
    if mf.is_file() and re.search(r"^(Premain-Class|Agent-Class|Launcher-Agent-Class):", mf.read_text(errors="replace"),
                                  re.M):
        flags.append("jar-has-agent")
    return flags


def _marker_target(http, g: str, a: str, v: str, dest: Path) -> Tuple[str, str, str]:
    marker = _fetch(http, _path(PORTAL, g, a, v, "pom"), dest / "marker.pom")
    root, _ = xmlsafe.parse(marker.read_text(errors="replace"))
    dep = root.find(".//dependency") if root is not None else None
    if dep is None:
        raise ValueError("plugin marker POM has no implementation dependency")
    vals = tuple(((dep.find(k).text or "").strip() if dep.find(k) is not None else "")
                 for k in ("groupId", "artifactId", "version"))
    if not _valid(*vals):
        raise PermissionError("plugin marker points at an invalid coordinate — not fetched")
    return vals  # type: ignore[return-value]


def deep_audit(p: Package, http, scratch: Path, max_bytes: int, meta: Optional[dict] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ecosystem": "Maven", "name": p.name, "version": p.version, "metadata": {},
                           "red_flags": [], "scan_findings": [], "error": None}
    g, a = _split(p.name)
    if not _valid(g, a) or (p.version and not _valid(p.version)):
        out["error"] = "invalid Maven coordinate — not fetched"
        return out
    meta = meta if meta is not None else metadata(p, http)
    out["metadata"] = {k: v for k, v in meta.items() if k != "red_flags"}
    out["red_flags"] = list(meta.get("red_flags") or [])
    if meta.get("network_error"):
        # Only the metadata lookup failed: still try the artifact host; a real outage fails the download.
        out["metadata"]["note"] = "registry metadata unavailable: " + str(meta.get("error") or "")
        out["metadata"].pop("network_error", None)
    if not p.version:
        out["error"] = "no pinned version — artifact not downloaded"
        return out
    dest = scratch / "maven" / re.sub(r"[^\w.-]", "_", f"{g}_{a}-{p.version}")
    base, tg, ta, tv = CENTRAL, g, a, p.version
    try:
        if a.endswith(".gradle.plugin"):
            tg, ta, tv = _marker_target(http, g, a, p.version, dest)
            base = PORTAL
            out["metadata"]["implementation"] = f"{tg}:{ta}:{tv}"
        pom = _fetch(http, _path(base, tg, ta, tv, "pom"), dest / "artifact.pom")
        out["red_flags"].extend(_pom_flags(pom.read_text(errors="replace")))
        jar_file = _fetch(http, _path(base, tg, ta, tv, "jar"), dest / "artifact.jar")
        safe_extract(jar_file, dest / "extracted")
    except Exception as e:
        if is_network_error(e):
            out["network_error"] = True
        out["error"] = f"download/extract failed: {type(e).__name__}: {e}"
        return out
    out["tarball_dir"] = str(dest / "extracted")
    out["red_flags"].extend(_jar_flags(dest / "extracted"))
    out["scan_findings"] = _scan_dir(dest / "extracted", max_bytes)
    if any(f["severity"] in ("HIGH", "CRITICAL") for f in out["scan_findings"]):
        out["red_flags"].append("scan:high")
    return out
