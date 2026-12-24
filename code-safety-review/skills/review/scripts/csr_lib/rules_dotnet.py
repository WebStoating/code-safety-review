""".NET: MSBuild project/props/targets (run on build *and* on IDE design-time builds), NuGet configuration,
packages.config-era install scripts, launch profiles, local tools and C# droppers. Files are parsed as XML/JSON,
never built or restored. See references/attack-patterns.md §5."""
from __future__ import annotations

import posixpath
import re
from typing import Dict, List, Optional, Set, Tuple

from urllib.parse import urlparse

from . import jsonc, xmlsafe
from .decode import line_of, snippet
from .model import FileEntry, Finding, ScanContext, Severity
from .patterns import (DANGEROUS_REASONS, DECODE_DOTNET, ENV_DUMP_DOTNET, EXEC_DOTNET, NETWORK_DOTNET, RAW_IP_URL,
                       WEBHOOK_HOSTS, command_risks, is_standard_build_command)

PROJECT_EXT = {".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".proj"}
SOURCE_EXT = {".cs", ".fs", ".vb", ".csx"}
# Targets that run on every build, on restore, or during the IDE's design-time build (i.e. on project open).
EARLY_TARGETS = {"Build", "BeforeBuild", "AfterBuild", "CoreCompile", "Restore", "CollectPackageReferences",
                 "ResolveReferences", "ResolveAssemblyReferences", "CompileDesignTime",
                 "ResolveAssemblyReferencesDesignTime", "ResolveProjectReferencesDesignTime", "GenerateNuspec",
                 "_CheckForInvalidConfigurationAndPlatform", "PrepareForBuild", "BeforeCompile"}
INLINE_FACTORIES = {"RoslynCodeTaskFactory", "CodeTaskFactory", "XamlTaskFactory"}
NUGET_PUBLIC = {"api.nuget.org", "www.nuget.org", "nuget.org"}
INSTALL_SCRIPTS = {"install.ps1", "init.ps1", "uninstall.ps1"}
STRING_LIT = re.compile(r'@?"((?:[^"\\\n]|\\.){4,400})"')


def _f(rule, sev, fe, line, title, snip, detail, decoded=None) -> Finding:
    return Finding(rule, sev, fe.rel, line, title, (snip or "")[:400], detail, decoded=decoded)


def cs_combos(text: str) -> List[Tuple[Severity, str, int]]:
    """Dangerous capability combinations in C#/F#/VB source (mirrors rules_python.py_combos)."""
    res: List[Tuple[Severity, str, int]] = []
    for d in DECODE_DOTNET.finditer(text):
        e = EXEC_DOTNET.search(text, max(0, d.start() - 400), d.end() + 400)
        if e:
            res.append((Severity.CRITICAL, "decodes data and loads or executes it (decode → Assembly.Load/Process.Start)",
                        min(d.start(), e.start())))
            break
    for n in NETWORK_DOTNET.finditer(text):
        e = EXEC_DOTNET.search(text, max(0, n.start() - 400), n.end() + 400)
        if e:
            res.append((Severity.CRITICAL, "downloads data and executes it (network → exec/load)",
                        min(n.start(), e.start())))
            break
    if NETWORK_DOTNET.search(text):
        s = ENV_DUMP_DOTNET.search(text)
        if s:
            res.append((Severity.CRITICAL, "enumerates the whole environment and makes network requests", s.start()))
    for m in EXEC_DOTNET.finditer(text):
        if not m.group(0).startswith(("Process", "new")):
            continue
        for lit in STRING_LIT.finditer(text, m.start(), min(len(text), m.end() + 400)):
            danger = [r for r in command_risks(lit.group(1)) if r in DANGEROUS_REASONS]
            if danger:
                res.append((Severity.CRITICAL, "starts a process that " + ", ".join(danger), m.start()))
                return res
    return res


def _local(fe: FileEntry, path: str, ctx: ScanContext) -> Optional[str]:
    """Repository-relative path of a file a project refers to, if it exists in the repo."""
    if not path or re.match(r"^[a-z]+://", path, re.I):
        return None
    # The usual idiom: paths relative to the importing file's or project's directory.
    path = re.sub(r"\$\((MSBuildThisFileDirectory|MSBuildProjectDirectory)\)[\\/]?", "", path, flags=re.I)
    if "$(" in path:
        return None
    p = path.replace("\\", "/")
    rel = posixpath.normpath(posixpath.join(posixpath.dirname(fe.rel), p))
    return rel if rel in ctx.by_rel else None


def _exec_severity(cmd: str, early: bool) -> Tuple[Severity, List[str]]:
    risks = command_risks(cmd)
    danger = [r for r in risks if r in DANGEROUS_REASONS]
    if danger:
        return Severity.CRITICAL, danger
    if is_standard_build_command(cmd):
        return Severity.MEDIUM, risks
    return (Severity.HIGH if early else Severity.MEDIUM), risks


def _when(target_attrs: dict, initial: Set[str]) -> Tuple[bool, str]:
    name = target_attrs.get("Name", "")
    hooks = []
    for k in ("BeforeTargets", "AfterTargets", "DependsOnTargets"):
        v = target_attrs.get(k) or ""
        hit = [t.strip() for t in v.split(";") if t.strip() in EARLY_TARGETS]
        if hit:
            hooks.append(f"{k}={';'.join(hit)}")
    if name in initial:
        hooks.append("InitialTargets")
    if name in ("BeforeBuild", "AfterBuild"):
        hooks.append(f"overrides {name}")
    return bool(hooks), ", ".join(hooks)


def _regex_fallback(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    for m in re.finditer(r"<Exec\b[^>]*\bCommand\s*=\s*([\"'])(.*?)\1", text, re.S | re.I):
        sev, why = _exec_severity(m.group(2), True)
        out.append(_f("DOTNET-MSBUILD-EXEC", sev, fe, line_of(text, m.start()), "MSBuild Exec task (unparsed file)",
                      snippet(text, m.start()), "Runs a command during build. " + "; ".join(why)))


def _check_project(ctx: ScanContext, fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    ctx.note("autorun_files", fe.rel)
    root, err = xmlsafe.parse(text)
    if root is None:
        out.append(_f("DOTNET-UNPARSEABLE", Severity.MEDIUM, fe, None, f"{fe.name} is not plain XML ({err})",
                      fe.rel, "Contains a DTD/entity declaration or is malformed; MSBuild files never need a DTD. "
                      "Scanned with regex only — read it by hand."))
        _regex_fallback(fe, out)
        return
    initial = {t.strip() for t in (root.get("InitialTargets") or "").split(";") if t.strip()}
    for target in root.iter("Target"):
        early, how = _when(target.attrib, initial)
        for ex in target.iter("Exec"):
            cmd = ex.get("Command") or ""
            sev, why = _exec_severity(cmd, early)
            line = xmlsafe.line_of_attr(text, cmd) if cmd else None
            out.append(_f("DOTNET-MSBUILD-EXEC", sev, fe, line,
                          f"MSBuild target '{target.get('Name')}' runs a command" + (" early in every build" if early else ""),
                          cmd, ("Runs on build/restore and in the IDE's design-time build (" + how + "). " if early
                                else "Runs when this target is built. ") + "; ".join(why)))
    for ut in root.iter("UsingTask"):
        factory = (ut.get("TaskFactory") or "").strip()
        name = ut.get("TaskName") or "?"
        if factory in INLINE_FACTORIES:
            code_el = ut.find(".//Code")
            code = (code_el.text or "") if code_el is not None else ""
            combos = cs_combos(code)
            danger = [r for r in command_risks(code) if r in DANGEROUS_REASONS]
            sev = Severity.CRITICAL if combos or danger else Severity.HIGH
            line = xmlsafe.line_of_attr(text, "TaskFactory")
            out.append(_f("DOTNET-MSBUILD-INLINE-TASK", sev, fe, line, f"Inline C# MSBuild task '{name}' ({factory})",
                          code.strip().splitlines()[0] if code.strip() else name,
                          "Inline task code is compiled and run in-process by MSBuild. "
                          + "; ".join([c[1] for c in combos] + danger)))
            continue
        local = _local(fe, ut.get("AssemblyFile") or "", ctx)
        if local:
            out.append(_f("DOTNET-MSBUILD-TASK-ASSEMBLY", Severity.HIGH, fe, xmlsafe.line_of_attr(text, "AssemblyFile"),
                          f"MSBuild task '{name}' is loaded from a DLL shipped in the repo", local,
                          "Custom task code from this binary runs during every build that uses it. The DLL cannot be "
                          "reviewed as text; treat it as untrusted code."))
    for an in root.iter("Analyzer"):
        local = _local(fe, an.get("Include") or "", ctx)
        if local:
            out.append(_f("DOTNET-ANALYZER-LOCAL", Severity.HIGH, fe, xmlsafe.line_of_attr(text, "<Analyzer"),
                          "Roslyn analyzer/source generator loaded from a DLL in the repo", local,
                          "Analyzers and source generators execute inside the compiler and the IDE as soon as the "
                          "project is opened."))
    for pr in root.iter("ProjectReference"):
        if (pr.get("OutputItemType") or "").lower() == "analyzer":
            out.append(_f("DOTNET-ANALYZER-LOCAL", Severity.MEDIUM, fe, xmlsafe.line_of_attr(text, "OutputItemType"),
                          "Project reference used as an analyzer/source generator", pr.get("Include") or "",
                          "The referenced project's code runs in the compiler and IDE. Read the generator source."))
    for imp in root.iter("Import"):
        proj = imp.get("Project") or ""
        if "$(" in proj:
            continue
        if re.match(r"^[a-z]+://", proj, re.I) or proj.startswith(("/", "\\\\")) or re.match(r"^[A-Za-z]:[\\/]", proj):
            out.append(_f("DOTNET-MSBUILD-IMPORT", Severity.MEDIUM, fe, xmlsafe.line_of_attr(text, proj),
                          "Imports MSBuild logic from outside the repository", proj,
                          "Targets imported from an absolute path or URL are not part of what you can review here."))
    if fe.name.lower() in ("directory.build.props", "directory.build.targets"):
        ctx.note("entry_points", fe.rel)


def _is_public(url: str) -> bool:
    return (urlparse(url).hostname or "").lower() in NUGET_PUBLIC


def _config_sources(fe: FileEntry) -> Tuple[List[Tuple[str, str]], bool]:
    root, _ = xmlsafe.parse(fe.text or "")
    if root is None:
        return [(m.group(2), m.group(1)) for m in
                re.finditer(r'<add\s+key="([^"]*)"\s+value="([^"]*)"', fe.text or "")], False
    ps = root.find("packageSources")
    if ps is None:
        return [], False
    cleared = ps.find("clear") is not None
    return [(a.get("value") or "", a.get("key") or "") for a in ps.iter("add")], cleared


def nuget_configs(files: List[FileEntry]) -> List[FileEntry]:
    return [f for f in files if f.name.lower() == "nuget.config" and f.text is not None
            and not f.rel.startswith(".git/") and "/bin/" not in "/" + f.rel and "/obj/" not in "/" + f.rel]


def nuget_sources(files: List[FileEntry]) -> Tuple[List[str], bool]:
    """(non-nuget.org package source URLs declared by the repo, whether any config clears inherited sources)."""
    urls: List[str] = []
    cleared = False
    for fe in nuget_configs(files):
        srcs, c = _config_sources(fe)
        cleared = cleared or c
        urls.extend(u for u, _ in srcs if u and not _is_public(u) and u not in urls)
    return urls, cleared


def _check_nuget_config(ctx: ScanContext, fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    ctx.note("manifests", fe.rel)
    srcs, cleared = _config_sources(fe)
    public = [u for u, _ in srcs if _is_public(u)]
    mapping = "<packageSourceMapping" in text
    for url, key in srcs:
        if not url or _is_public(url):
            continue
        line = xmlsafe.line_of_attr(text, url)
        u = urlparse(url)
        if u.scheme == "http" or RAW_IP_URL.search(url) or WEBHOOK_HOSTS.search(url) or not u.scheme:
            out.append(_f("DOTNET-NUGET-SOURCE", Severity.HIGH, fe, line, f"NuGet source '{key}' is insecure or local",
                          url, "Packages from plain HTTP, raw-IP or local-folder feeds can be swapped or pre-planted; "
                          "restore will execute their build/*.targets."))
        elif cleared and not public:
            out.append(_f("DOTNET-NUGET-SOURCE", Severity.MEDIUM, fe, line, "Only repository-declared NuGet feeds are used",
                          url, "nuget.org is removed, so every package comes from this feed. Those packages are not "
                          "checked against public registries — verify the feed is the client's."))
        elif not cleared and not mapping:
            out.append(_f("DOTNET-NUGET-SOURCE", Severity.MEDIUM, fe, line, f"Extra NuGet feed '{key}' without <clear/>",
                          url, "NuGet takes a package from whichever feed answers; mixing feeds without "
                          "packageSourceMapping enables dependency confusion."))
        else:
            out.append(_f("DOTNET-NUGET-SOURCE", Severity.INFO, fe, line, f"Private NuGet feed '{key}'", url,
                          "Company feed; its packages are not looked up publicly."))


def _check_install_script(ctx: ScanContext, fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    ctx.note("autorun_files", fe.rel)
    danger = [r for r in command_risks(text) if r in DANGEROUS_REASONS]
    sev = Severity.CRITICAL if danger else Severity.HIGH
    out.append(_f("DOTNET-NUSPEC-SCRIPT", sev, fe, 1, f"NuGet {fe.name} script",
                  text.strip().splitlines()[0] if text.strip() else fe.name,
                  "Visual Studio runs tools/init.ps1 / install.ps1 when a packages.config package is installed or the "
                  "solution is opened. " + "; ".join(danger)))


def _check_launch_settings(fe: FileEntry, out: List[Finding]) -> None:
    try:
        data = jsonc.loads(fe.text or "")
    except Exception:
        return
    profiles = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(profiles, dict):
        return
    for name, prof in profiles.items():
        if not isinstance(prof, dict):
            continue
        cmd = " ".join(str(prof.get(k) or "") for k in ("executablePath", "commandLineArgs")).strip()
        danger = [r for r in command_risks(cmd) if r in DANGEROUS_REASONS]
        if prof.get("commandName") == "Executable" or danger:
            sev = Severity.HIGH if danger else Severity.MEDIUM
            out.append(_f("DOTNET-LAUNCH-SETTINGS", sev, fe, xmlsafe.line_of_attr(fe.text or "", f'"{name}"'),
                          f"Launch profile '{name}' runs an external program", cmd,
                          "Runs when the profile is started (F5 / dotnet run). " + "; ".join(danger)))


def _check_tools(fe: FileEntry, out: List[Finding]) -> None:
    try:
        data = jsonc.loads(fe.text or "")
    except Exception:
        return
    if not isinstance(data, dict):
        return
    low = fe.name.lower()
    if low == "global.json" and isinstance(data.get("msbuild-sdks"), dict) and data["msbuild-sdks"]:
        sdks = ", ".join(f"{k}@{v}" for k, v in data["msbuild-sdks"].items())
        out.append(_f("DOTNET-LOCAL-TOOL", Severity.MEDIUM, fe, xmlsafe.line_of_attr(fe.text or "", "msbuild-sdks"),
                      "Custom MSBuild project SDKs", sdks,
                      "SDK packages are downloaded on restore and their targets run in every build and IDE load."))
    if low == "dotnet-tools.json" and isinstance(data.get("tools"), dict) and data["tools"]:
        tools = ", ".join(f"{k}@{(v or {}).get('version')}" for k, v in data["tools"].items() if isinstance(v, dict))
        out.append(_f("DOTNET-LOCAL-TOOL", Severity.LOW, fe, 1, "Local .NET tools", tools,
                      "Installed by `dotnet tool restore` and run by name; checked like other NuGet packages."))


def _check_source(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    combos = cs_combos(text)
    init = re.search(r"\[\s*ModuleInitializer\s*\]", text)
    for sev, why, idx in combos[:1]:
        extra = (" Inside a [ModuleInitializer], so it runs as soon as the assembly is loaded."
                 if init else "")
        out.append(_f("DOTNET-DANGEROUS-COMBO", sev, fe, line_of(text, idx), why[0].upper() + why[1:],
                      snippet(text, idx), why + ". Typical of droppers and credential stealers." + extra))
    if not combos and init and (EXEC_DOTNET.search(text) or NETWORK_DOTNET.search(text)):
        out.append(_f("DOTNET-DANGEROUS-COMBO", Severity.MEDIUM, fe, line_of(text, init.start()),
                      "ModuleInitializer with process/network access", snippet(text, init.start()),
                      "[ModuleInitializer] code runs when the assembly loads. Read what it does."))


def check(ctx: ScanContext) -> List[Finding]:
    out: List[Finding] = []
    for fe in ctx.files:
        if fe.text is None or fe.rel.startswith(".git/"):
            continue
        low = fe.name.lower()
        if fe.ext in PROJECT_EXT:
            _check_project(ctx, fe, out)
        elif low == "nuget.config":
            _check_nuget_config(ctx, fe, out)
        elif low in INSTALL_SCRIPTS and "/tools/" in "/" + fe.rel.lower():
            _check_install_script(ctx, fe, out)
        elif low == "launchsettings.json":
            _check_launch_settings(fe, out)
        elif low in ("global.json", "dotnet-tools.json"):
            ctx.note("manifests", fe.rel)
            _check_tools(fe, out)
        elif fe.ext in SOURCE_EXT:
            _check_source(fe, out)
    return out
