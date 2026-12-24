"""NuGet metadata check and deep audit from nuget.org: registration metadata, owner verification, and the
published .nupkg downloaded, safely extracted and scanned. Nothing is restored or executed."""
from __future__ import annotations

import re
import urllib.error
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

from .deps import Package
from .registry import _age_days, _scan_dir, is_network_error, safe_extract

REGISTRATION = "https://api.nuget.org/v3/registration5-gz-semver2/"
FLATCONTAINER = "https://api.nuget.org/v3-flatcontainer/"
SEARCH = "https://azuresearch-usnc.nuget.org/query"
ALLOWED_HOSTS = {"api.nuget.org", "azuresearch-usnc.nuget.org"}
RESERVED_PREFIXES = ("microsoft.", "system.", "azure.", "awssdk.", "google.cloud.", "nuget.", "xunit.")
NUGET_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}$")
NUGET_VER = re.compile(r"^[0-9][0-9A-Za-z.+\-]{0,63}$")


def _allowed(url: str) -> bool:
    u = urlparse(url)
    return u.scheme == "https" and (u.hostname or "") in ALLOWED_HOSTS


def _leaves(index: dict, http, notes: List[str]) -> List[dict]:
    out: List[dict] = []
    for page in index.get("items") or []:
        items = page.get("items")
        if items is None:
            url = page.get("@id") or ""
            if not _allowed(url):
                notes.append(f"registration page off nuget.org not fetched: {url[:120]}")
                continue
            items = (http.get_json(url) or {}).get("items") or []
        out.extend(i for i in items if isinstance(i, dict))
    return out


def metadata(p: Package, http) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"created": None, "versions_count": 0, "version_published": None, "verified": None,
                            "listed": None, "red_flags": [], "notes": []}
    flags = meta["red_flags"]
    if not NUGET_ID.match(p.name or ""):
        meta["error"] = "invalid NuGet id — not fetched"
        return meta
    lid = p.name.lower()
    try:
        index = http.get_json(f"{REGISTRATION}{quote(lid)}/index.json")
        leaves = _leaves(index or {}, http, meta["notes"])
    except Exception as e:
        if is_network_error(e):
            meta["network_error"] = True
        else:
            flags.append("not-on-registry")
        meta["error"] = f"nuget.org metadata unavailable: {type(e).__name__}"
        return meta
    entries = [lf.get("catalogEntry") or {} for lf in leaves]
    published = [e.get("published") for e in entries if (e.get("published") or "")[:4] > "2000"]
    meta["versions_count"] = len(entries)
    meta["created"] = min(published) if published else None
    ver = (p.version or "").lower()
    cur = next((e for e in entries if str(e.get("version", "")).lower() == ver), None)
    if cur:
        meta["version_published"] = cur.get("published")
        meta["listed"] = cur.get("listed")
    try:
        res = http.get_json(f"{SEARCH}?q=packageid:{quote(p.name)}&prerelease=true&semVerLevel=2.0.0&take=1")
        hit = next((d for d in (res or {}).get("data") or [] if str(d.get("id", "")).lower() == lid), None)
        meta["verified"] = bool(hit.get("verified")) if hit else False
    except Exception:
        meta["verified"] = None
    age = _age_days(meta["created"])
    if age is not None and age < 30:
        flags.append("age<30d")
    vage = _age_days(meta["version_published"])
    if vage is not None and vage < 7:
        flags.append("version-age<7d")
    if meta["versions_count"] <= 3:
        flags.append("versions<=3")
    if lid.startswith(RESERVED_PREFIXES) and meta["verified"] is False:
        flags.append("unverified-reserved-prefix")
    if not entries:
        flags.append("not-on-registry")
    return meta


def _content_flags(root: Path) -> List[str]:
    flags = []
    rels = [str(f.relative_to(root)).replace("\\", "/").lower() for f in root.rglob("*") if f.is_file()]
    if any(re.match(r"^(build|buildtransitive|buildmultitargeting)/.*\.(targets|props)$", r) for r in rels):
        flags.append("nupkg-has-build-targets")
    if any(re.match(r"^tools/(.*/)?(install|init|uninstall)\.ps1$", r) for r in rels):
        flags.append("nupkg-has-install-script")
    if any(r.startswith("analyzers/") and r.endswith(".dll") for r in rels):
        flags.append("nupkg-has-analyzer")
    if any(re.match(r"^runtimes/[^/]+/native/", r) for r in rels):
        flags.append("nupkg-has-native")
    return flags


def deep_audit(p: Package, http, scratch: Path, max_bytes: int, meta: Optional[dict] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ecosystem": "NuGet", "name": p.name, "version": p.version, "metadata": {},
                           "red_flags": [], "scan_findings": [], "error": None}
    if not NUGET_ID.match(p.name or "") or (p.version and not NUGET_VER.match(p.version)):
        out["error"] = "invalid NuGet id/version — not fetched"
        return out
    meta = meta if meta is not None else metadata(p, http)
    out["metadata"] = {k: v for k, v in meta.items() if k != "red_flags"}
    out["red_flags"] = list(meta.get("red_flags") or [])
    if meta.get("network_error"):
        # Only the metadata lookup failed: still try the artifact host; a real outage fails the download.
        out["metadata"]["note"] = "registry metadata unavailable: " + str(meta.get("error") or "")
        out["metadata"].pop("network_error", None)
    if not p.version:
        out["error"] = "no pinned version — package not downloaded"
        return out
    lid, lver = p.name.lower(), p.version.lower()
    url = f"{FLATCONTAINER}{quote(lid)}/{quote(lver)}/{quote(lid)}.{quote(lver)}.nupkg"
    dest = scratch / "nuget" / re.sub(r"[^\w.-]", "_", f"{lid}-{lver}")
    try:
        arc = http.download(url, dest / "package.nupkg")
        safe_extract(arc, dest / "extracted")
    except Exception as e:
        if is_network_error(e):
            out["network_error"] = True
        out["error"] = f"download/extract failed: {type(e).__name__}: {e}"
        return out
    out["tarball_dir"] = str(dest / "extracted")
    out["red_flags"].extend(_content_flags(dest / "extracted"))
    out["scan_findings"] = _scan_dir(dest / "extracted", max_bytes)
    if any(f["severity"] in ("HIGH", "CRITICAL") for f in out["scan_findings"]):
        out["red_flags"].append("scan:high")
    return out
