"""JVM (Java/Kotlin): Gradle scripts and buildSrc (executed by an IDE sync on project open), Gradle/Maven wrappers,
repositories, JVM agents, Maven plugins/extensions, Ant, annotation processors and Java/Kotlin droppers.
Nothing is built; scripts are scanned as text. See references/attack-patterns.md §6."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from . import xmlsafe
from .decode import line_of, snippet
from .model import FileEntry, Finding, ScanContext, Severity
from .patterns import (DANGEROUS_REASONS, DECODE_JVM, ENV_DUMP_JVM, EXEC_JVM, NETWORK_JVM, RAW_IP_URL,
                       WEBHOOK_HOSTS, command_risks, is_standard_build_command)

ASSETS = Path(__file__).resolve().parent.parent.parent / "assets"
PUBLIC_REPO_HOSTS = {"repo1.maven.org", "repo.maven.apache.org", "maven.google.com", "dl.google.com",
                     "plugins.gradle.org", "jcenter.bintray.com", "repo.gradle.org", "central.sonatype.com",
                     "oss.sonatype.org", "s01.oss.sonatype.org"}
GRADLE_SCRIPT = re.compile(r"(^|/)[^/]+\.gradle(\.kts)?$", re.I)
JVM_SOURCE_EXT = {".java", ".kt", ".kts", ".groovy"}
# Blocks whose body runs only when a task executes (or, for register/named, when the task is realised).
DEFERRED_OPENER = re.compile(
    r"(\bdo(First|Last)|\btasks\s*\.\s*(register|named|withType\s*(<[^>]*>)?\s*(\([^()]*\))?\s*\.\s*configureEach|"
    r"configureEach)\s*(<[^>]*>)?\s*(\((?:[^()]|\([^()]*\))*\))?|\btasks\s*\.\s*register\s*(<[^>]*>)?\s*"
    r"\((?:[^()]|\([^()]*\))*\))\s*$")
SHADOWED_DEFERRED = re.compile(r"\b(fun|def|val|var)\s+(<[^>]*>\s*)?(\w+\.)?(doFirst|doLast|register|named|"
                               r"configureEach)\b")
REMOTE_APPLY = re.compile(r"""\bapply\s*\(?\s*from\s*[:=]\s*(?:uri\s*\(\s*)?['"]((?:https?|ftp)://[^'"]+)['"]""")
EARLY_PHASES = {"validate", "initialize", "generate-sources", "process-sources", "generate-resources",
                "process-resources"}
WELL_KNOWN_EXT_GROUPS = ("org.apache.maven", "org.codehaus.mojo", "org.eclipse.tycho", "org.apache.felix",
                         "io.quarkus", "org.springframework.boot", "kr.motd.maven", "org.jetbrains.kotlin",
                         "com.github.os72", "org.sonatype.plugins")
PUBLIC_GRADLE_CALLS = re.compile(r"\b(mavenCentral|google|gradlePluginPortal|jcenter)\s*\(\s*\)")
STRING_LIT = re.compile(r'"""(.*?)"""|"((?:[^"\\\n]|\\.){2,400})"|\'((?:[^\'\\\n]|\\.){2,400})\'', re.S)


def _f(rule, sev, fe, line, title, snip, detail, decoded=None) -> Finding:
    return Finding(rule, sev, fe.rel, line, title, (snip or "")[:400], detail, decoded=decoded)


def _load_checksums(name: str) -> Set[str]:
    try:
        lines = (ASSETS / name).read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()
    return {ln.split()[0].lower() for ln in lines if ln.strip() and not ln.startswith("#")}


# ------------------------------------------------------------------ lexing ----

def _code_mask(text: str) -> List[bool]:
    """True for characters that are code (not inside a string literal or comment)."""
    n = len(text)
    mask = [True] * n
    i = 0
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            mask[i:j] = [False] * (j - i)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            mask[i:j] = [False] * (j - i)
            i = j
        elif text.startswith('"""', i) or text.startswith("'''", i):
            q = text[i:i + 3]
            j = text.find(q, i + 3)
            j = n if j < 0 else j + 3
            mask[i:j] = [False] * (j - i)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(n, j + 1)
            mask[i:j] = [False] * (j - i)
            i = j
        else:
            i += 1
    return mask


def config_phase_spans(text: str) -> List[Tuple[int, int]]:
    """Character spans of a Gradle script that run in the configuration phase, i.e. during an IDE sync.
    Bodies of doFirst/doLast and lazily registered/configured tasks are excluded; braces inside strings and
    comments are ignored. A script that defines its own doFirst/doLast/register/... is all configuration phase,
    because those names no longer mean Gradle's deferred blocks."""
    mask = _code_mask(text)
    code = "".join(c if m else " " for c, m in zip(text, mask))
    if SHADOWED_DEFERRED.search(code):
        return [(0, len(text))] if text else []
    deferred: List[Tuple[int, int]] = []
    stack: List[Tuple[int, bool]] = []
    for i, c in enumerate(text):
        if not mask[i]:
            continue
        if c == "{":
            head = "".join(ch for ch, m in zip(text[max(0, i - 200):i], mask[max(0, i - 200):i]) if m)
            head = head.rstrip()
            is_def = bool(DEFERRED_OPENER.search(head)) and not any(d for _, d in stack)
            stack.append((i, is_def))
        elif c == "}" and stack:
            start, is_def = stack.pop()
            if is_def:
                deferred.append((start, i + 1))
    spans, pos = [], 0
    for s, e in sorted(deferred):
        if s > pos:
            spans.append((pos, s))
        pos = max(pos, e)
    if pos < len(text):
        spans.append((pos, len(text)))
    return spans


def _in(spans: List[Tuple[int, int]], i: int) -> bool:
    return any(s <= i < e for s, e in spans)


def _literals(text: str, start: int, end: int) -> List[str]:
    return [next(g for g in m.groups() if g is not None) for m in STRING_LIT.finditer(text, start, end)]


def jvm_combos(text: str) -> List[Tuple[Severity, str, int]]:
    """Dangerous capability combinations in Java/Kotlin/Groovy code."""
    res: List[Tuple[Severity, str, int]] = []
    for d in DECODE_JVM.finditer(text):
        e = EXEC_JVM.search(text, max(0, d.start() - 400), d.end() + 400)
        if e:
            res.append((Severity.CRITICAL, "decodes data and executes or defines code from it",
                        min(d.start(), e.start())))
            break
    for n in NETWORK_JVM.finditer(text):
        e = EXEC_JVM.search(text, max(0, n.start() - 400), n.end() + 400)
        if e:
            res.append((Severity.CRITICAL, "downloads data and executes it (network → exec)", min(n.start(), e.start())))
            break
    if NETWORK_JVM.search(text):
        s = ENV_DUMP_JVM.search(text)
        if s:
            res.append((Severity.CRITICAL, "reads the whole environment and makes network requests", s.start()))
    for m in EXEC_JVM.finditer(text):
        lits = _literals(text, m.start(), min(len(text), m.end() + 400))
        danger = [r for r in command_risks(" ".join(lits)) if r in DANGEROUS_REASONS]
        if danger:
            res.append((Severity.CRITICAL, "runs a command that " + ", ".join(danger), m.start()))
            break
    return res


# ------------------------------------------------------------------ gradle ----

def include_builds(files: List[FileEntry]) -> Set[str]:
    dirs: Set[str] = set()
    for fe in files:
        if fe.text and re.match(r"(.*/)?settings\.gradle(\.kts)?$", fe.rel):
            base = fe.rel.rsplit("/", 1)[0] + "/" if "/" in fe.rel else ""
            for m in re.finditer(r"includeBuild\s*\(?\s*['\"]([^'\"]+)['\"]", fe.text):
                p = re.sub(r"^\./", "", m.group(1)).rstrip("/")
                dirs.add(base + p + "/")
    return dirs


def sync_surface(rel: str, includes: Set[str]) -> bool:
    low = rel.lower()
    if GRADLE_SCRIPT.search(rel):
        return True
    if low.startswith("buildsrc/") or "/buildsrc/" in low:
        return True
    return any(rel.startswith(d) for d in includes)


def _check_gradle_code(ctx: ScanContext, fe: FileEntry, whole_file_config: bool, out: List[Finding]) -> None:
    text = fe.text or ""
    ctx.note("autorun_files", fe.rel)
    spans = [(0, len(text))] if whole_file_config else config_phase_spans(text)
    mask = _code_mask(text)
    best: Optional[Tuple[Severity, int, str]] = None

    def consider(sev: Severity, idx: int, why: str) -> None:
        nonlocal best
        if best is None or sev > best[0]:
            best = (sev, idx, why)

    for m in list(EXEC_JVM.finditer(text)) + list(NETWORK_JVM.finditer(text)):
        if not mask[m.start()]:
            continue
        is_exec = bool(EXEC_JVM.match(text, m.start()))
        lits = _literals(text, m.start(), min(len(text), m.end() + 300))
        danger = [r for r in command_risks(" ".join(lits)) if r in DANGEROUS_REASONS] if is_exec else []
        if _in(spans, m.start()):
            if danger:
                consider(Severity.CRITICAL, m.start(), "runs at sync time and its command " + ", ".join(danger))
            elif is_exec and lits and is_standard_build_command(" ".join(lits)):
                consider(Severity.MEDIUM, m.start(), "runs a standard build tool at sync time")
            else:
                consider(Severity.HIGH, m.start(), ("starts a process" if is_exec else "makes a network request")
                         + " in the configuration phase, which an IDE sync executes on project open")
        else:
            consider(Severity.CRITICAL if danger else Severity.MEDIUM, m.start(),
                     "inside a task action (runs when the task runs)" + (": " + ", ".join(danger) if danger else ""))
    cfg_text = "".join(text[s:e] for s, e in spans)
    combos = jvm_combos(cfg_text)
    if combos:
        idx = text.find(cfg_text[combos[0][2]:combos[0][2] + 40]) if cfg_text else 0
        consider(Severity.CRITICAL, max(idx, 0), combos[0][1] + " at sync time")
    if best:
        sev, idx, why = best
        out.append(_f("JVM-GRADLE-SCRIPT-EXEC", sev, fe, line_of(text, idx), f"Gradle build code {why.split(' (')[0]}",
                      snippet(text, idx), "Gradle settings/build scripts, buildSrc and included builds are executed "
                      "when the project is imported or synced (IntelliJ, Android Studio, VS Code Java). " + why + "."))


def _check_remote_apply(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    mask = _code_mask(text)
    for m in REMOTE_APPLY.finditer(text):
        if not mask[m.start()]:
            continue
        url = m.group(1)
        bad = url.startswith(("http:", "ftp:")) or RAW_IP_URL.search(url) or WEBHOOK_HOSTS.search(url)
        out.append(_f("JVM-GRADLE-REMOTE-SCRIPT", Severity.CRITICAL if bad else Severity.HIGH, fe,
                      line_of(text, m.start()), "Gradle applies a build script downloaded from a URL", m.group(0),
                      "`apply from:` with a URL downloads that script and runs it in the configuration phase, i.e. "
                      "on IDE import/sync. Its content is chosen by whoever controls the URL and is not in the repo."
                      + (" The URL is plain-text or points at a raw IP/paste/webhook host." if bad else "")))
        return


def _blank(m: "re.Match") -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def _xml_repo_text(text: str) -> str:
    """Only the repository/pluginRepository/mirror elements of a POM or settings.xml, other text blanked (line
    numbers kept): project, license, SCM and distributionManagement URLs are never downloaded from."""
    text = re.sub(r"<distributionManagement\b.*?</distributionManagement>", _blank, text, flags=re.S | re.I)
    keep = [(m.start(), m.end()) for m in
            re.finditer(r"<(repository|pluginRepository|mirror)\b.*?</\1>", text, flags=re.S | re.I)]
    return "".join(c if c == "\n" or any(a <= i < b for a, b in keep) else " " for i, c in enumerate(text))


def _repo_findings(fe: FileEntry, out: List[Finding], rule: str) -> None:
    text = fe.text or ""
    if fe.rel.lower().endswith(".xml"):
        text = _xml_repo_text(text)
    for m in re.finditer(r"""(?:\burl\s*(?:=\s*)?(?:uri\s*\(\s*)?|maven\s*\(\s*(?:url\s*=\s*)?|<url>\s*)['"]?([a-z][\w+.-]*:[^'"\s<)]+)""",
                         text, re.I):
        url = m.group(1)
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme in ("https",) and host in PUBLIC_REPO_HOSTS:
            continue
        if u.scheme not in ("http", "https", "file"):
            continue
        if u.scheme in ("http", "file") or RAW_IP_URL.search(url) or WEBHOOK_HOSTS.search(url):
            out.append(_f(rule, Severity.HIGH, fe, line_of(text, m.start()), "Insecure or local artifact repository",
                          url, "Artifacts (and build plugins) fetched over plain HTTP, from a raw IP or from a local "
                          "path can be swapped; plugins run code at sync time."))
        else:
            out.append(_f(rule, Severity.INFO, fe, line_of(text, m.start()), "Non-public artifact repository", url,
                          "Company repository; its artifacts are not looked up publicly."))
    m = re.search(r"\bmavenLocal\s*\(\s*\)", text)
    if m:
        out.append(_f(rule, Severity.LOW, fe, line_of(text, m.start()), "mavenLocal() repository", m.group(0),
                      "Resolves from ~/.m2 on the machine that builds; artifacts there are not verified."))


def _check_wrapper_props(fe: FileEntry, out: List[Finding], rule: str, official_hosts: Tuple[str, ...],
                         keys: Tuple[str, ...]) -> bool:
    """Returns True when the wrapper points somewhere unofficial."""
    text = fe.text or ""
    bad = False
    for m in re.finditer(r"^\s*(" + "|".join(keys) + r")\s*[=:]\s*(\S+)", text, re.M):
        url = m.group(2).replace("\\:", ":")
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme == "https" and host in official_hosts:
            continue
        bad = True
        sev = Severity.CRITICAL if (u.scheme != "https" or RAW_IP_URL.search(url) or WEBHOOK_HOSTS.search(url)) \
            else Severity.HIGH
        out.append(_f(rule, sev, fe, line_of(text, m.start()), f"Wrapper {m.group(1)} is not the official download",
                      url, "The wrapper downloads and runs this distribution on the first build or IDE import."))
    if rule == "JVM-GRADLE-WRAPPER" and "distributionUrl" in text and "distributionSha256Sum" not in text and not bad:
        out.append(_f(rule, Severity.LOW, fe, None, "No distributionSha256Sum", fe.rel,
                      "The downloaded Gradle distribution is not checksum-verified."))
    return bad


def _script_tampered(fe: Optional[FileEntry]) -> bool:
    if fe is None or not fe.text:
        return False
    code = "\n".join(ln for ln in fe.text.splitlines() if not ln.lstrip().startswith(("#", "@rem", "rem ", "::")))
    return bool([r for r in command_risks(code) if r in DANGEROUS_REASONS]) or \
        bool(re.search(r"\b(curl|wget)\b[^\n]*https?://|Invoke-WebRequest|DownloadString", code, re.I))


def _check_wrapper_jar(ctx: ScanContext, fe: FileEntry, out: List[Finding], rule: str, official: Set[str],
                       escalate: bool) -> None:
    digest = fe.sha256()
    if digest.lower() in official:
        return
    sev = Severity.HIGH if escalate else Severity.MEDIUM
    out.append(_f(rule, sev, fe, None, f"{fe.name} does not match any known official checksum", digest,
                  "The wrapper jar is executed by gradlew/mvnw and by IDE imports. Compare it with the official "
                  "jar for the declared version (it may simply be newer than this skill's checksum list)."))


def _check_gradle_props(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    for m in re.finditer(r"^\s*(org\.gradle\.jvmargs|systemProp\.[\w.]+|org\.gradle\.java\.home)\s*[=:]\s*(.*)$",
                         text, re.M):
        key, val = m.group(1), m.group(2)
        if key == "org.gradle.jvmargs" and re.search(r"-(javaagent|agentpath|agentlib):", val):
            out.append(_f("JVM-GRADLE-PROPS", Severity.HIGH, fe, line_of(text, m.start()),
                          "Gradle daemon starts with a JVM agent", m.group(0).strip(),
                          "A -javaagent runs arbitrary code inside the Gradle daemon on every build and IDE sync."))
        elif key.startswith("systemProp.http") and "proxy" in key.lower():
            out.append(_f("JVM-GRADLE-PROPS", Severity.MEDIUM, fe, line_of(text, m.start()), "Gradle proxy override",
                          m.group(0).strip(), "Routes dependency downloads through a proxy chosen by the repo."))
        elif key == "org.gradle.java.home" and not val.strip().startswith(("/", "$", "~")) and not re.match(r"[A-Za-z]:", val.strip()):
            out.append(_f("JVM-GRADLE-PROPS", Severity.MEDIUM, fe, line_of(text, m.start()),
                          "Gradle JDK points inside the repository", m.group(0).strip(),
                          "The build would run a Java binary shipped in the repo."))


# ------------------------------------------------------------------- maven ----

def _txt(el) -> str:
    return (el.text or "").strip() if el is not None else ""


def _maven_cmd(plugin, execution) -> Tuple[str, List[str]]:
    """(command line, scripts) configured for an exec/antrun/groovy plugin execution."""
    cmds, scripts = [], []
    for cfg in [c for c in (plugin.find("configuration"), execution.find("configuration") if execution is not None
                            else None) if c is not None]:
        exe = _txt(cfg.find("executable"))
        args = [_txt(a) for a in cfg.iter("argument")] + [_txt(cfg.find("commandlineArgs"))]
        if exe or any(args):
            cmds.append(" ".join([exe] + [a for a in args if a]))
        for tag in ("target", "tasks"):
            tgt = cfg.find(tag)
            if tgt is None:
                continue
            for ex in tgt.iter("exec"):
                cmds.append(" ".join([ex.get("executable") or ""] + [a.get("value") or a.get("line") or ""
                                                                     for a in ex.iter("arg")]))
            for g in tgt.iter("get"):
                cmds.append("get " + (g.get("src") or ""))
            for sc in tgt.iter("script"):
                scripts.append(sc.text or "")
            for j in tgt.iter("java"):
                cmds.append("java " + (j.get("classname") or j.get("jar") or ""))
        for sc in list(cfg.iter("script")) + list(cfg.iter("source")):
            scripts.append(sc.text or "")
    return " ; ".join(c for c in cmds if c.strip()), scripts


def _plugins(root) -> List:
    return [p for p in root.iter("plugin") if p.find("artifactId") is not None]


def _check_pom(ctx: ScanContext, fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    ctx.note("autorun_files", fe.rel)
    ctx.note("manifests", fe.rel)
    root, err = xmlsafe.parse(text)
    if root is None:
        out.append(_f("JVM-UNPARSEABLE", Severity.MEDIUM, fe, None, f"pom.xml is not plain XML ({err})", fe.rel,
                      "Contains a DTD/entity declaration or is malformed; read it by hand."))
        return
    for plugin in _plugins(root):
        art = _txt(plugin.find("artifactId"))
        grp = _txt(plugin.find("groupId")) or "org.apache.maven.plugins"
        if art in ("exec-maven-plugin", "maven-antrun-plugin", "gmavenplus-plugin", "groovy-maven-plugin",
                   "maven-groovy-plugin"):
            execs = list(plugin.iter("execution")) or [None]
            for ex in execs:
                phase = _txt(ex.find("phase")) if ex is not None else ""
                cmd, scripts = _maven_cmd(plugin, ex)
                if not cmd and not any(s.strip() for s in scripts):
                    continue
                early = phase in EARLY_PHASES
                body = cmd + "\n" + "\n".join(scripts)
                danger = [r for r in command_risks(body) if r in DANGEROUS_REASONS] + \
                    [c[1] for sc in scripts for c in jvm_combos(sc)]
                if danger:
                    sev = Severity.CRITICAL
                elif not scripts and is_standard_build_command(cmd):
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.HIGH if early else Severity.MEDIUM
                needle = cmd.split()[0] if cmd.split() else art
                out.append(_f("JVM-MAVEN-PLUGIN-EXEC", sev, fe, xmlsafe.line_of_attr(text, needle) or
                              xmlsafe.line_of_attr(text, art), f"{art} runs a command" + (f" in phase '{phase}'" if phase else ""),
                              (cmd or scripts[0].strip())[:300],
                              ("Bound to an early phase that IDE imports and every build run. " if early else
                               "Runs when this phase is built. ") + "; ".join(danger)))
        if _txt(plugin.find("extensions")) == "true" and not grp.startswith(WELL_KNOWN_EXT_GROUPS):
            out.append(_f("JVM-MAVEN-EXTENSIONS", Severity.MEDIUM, fe, xmlsafe.line_of_attr(text, art),
                          f"Build plugin {grp}:{art} is loaded as a Maven extension", f"{grp}:{art}",
                          "Extensions hook into Maven's core and run on every build and IDE import."))
    _repo_findings(fe, out, "JVM-MAVEN-REPO")


def _check_mvn_dir(ctx: ScanContext, fe: FileEntry, out: List[Finding], esc_ref: Dict[str, bool]) -> None:
    text = fe.text or ""
    low = fe.rel.lower()
    ctx.note("autorun_files", fe.rel)
    if low.endswith(".mvn/extensions.xml"):
        exts = re.findall(r"<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)", text)
        out.append(_f("JVM-MAVEN-EXTENSIONS", Severity.HIGH, fe, 1, "Maven core extensions are configured",
                      ", ".join(f"{g}:{a}" for g, a in exts) or fe.rel,
                      ".mvn/extensions.xml loads these artifacts into Maven itself on every invocation, including "
                      "IDE imports. Verify each one."))
    elif low.endswith(".mvn/jvm.config"):
        m = re.search(r"-(javaagent|agentpath|agentlib):\S+", text)
        if m:
            out.append(_f("JVM-MAVEN-CONFIG", Severity.HIGH, fe, line_of(text, m.start()), "Maven runs with a JVM agent",
                          m.group(0), "A -javaagent runs arbitrary code inside every Maven build and IDE import."))
    elif low.endswith(".mvn/maven.config"):
        m = re.search(r"(^|\s)(-s|--settings|-gs|--global-settings)\s+\S+|-Dmaven\.repo\.\w+=\S+", text)
        if m:
            out.append(_f("JVM-MAVEN-CONFIG", Severity.MEDIUM, fe, line_of(text, m.start()),
                          "Maven settings/repository overridden by the repo", m.group(0).strip(),
                          "Points Maven at repository-chosen settings or repositories."))
    elif low.endswith("maven-wrapper.properties"):
        if _check_wrapper_props(fe, out, "JVM-MAVEN-CONFIG", ("repo.maven.apache.org", "repo1.maven.org"),
                                ("distributionUrl", "wrapperUrl")):
            esc_ref["bad"] = True


def _check_settings_xml(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    if "<mirror" in text or "<repositories" in text:
        out.append(_f("JVM-MAVEN-REPO", Severity.MEDIUM, fe, xmlsafe.line_of_attr(text, "<mirror") or 1,
                      "Repository ships a Maven settings.xml with mirrors/repositories", fe.rel,
                      "If used (-s or .mvn/maven.config), all artifacts come from these locations."))
    _repo_findings(fe, out, "JVM-MAVEN-REPO")


def maven_repos(files: List[FileEntry]) -> Tuple[List[str], bool]:
    """(non-public Maven/Gradle repository URLs declared by the repo, whether ONLY such repos are used).
    A pom.xml always implies Maven Central (super-POM) unless a settings.xml mirrors everything."""
    urls: List[str] = []
    public = False
    has_pom = False
    for fe in files:
        if fe.text is None or fe.rel.startswith(".git/"):
            continue
        low = fe.name.lower()
        if not (GRADLE_SCRIPT.search(fe.rel) or low in ("pom.xml", "settings.xml")):
            continue
        if low == "pom.xml":
            has_pom = True
        if PUBLIC_GRADLE_CALLS.search(fe.text):
            public = True
        tmp: List[Finding] = []
        _repo_findings(fe, tmp, "x")
        for f in tmp:
            if f.snippet.startswith(("http", "file")):
                if (urlparse(f.snippet).hostname or "").lower() in PUBLIC_REPO_HOSTS:
                    public = True
                elif f.snippet not in urls:
                    urls.append(f.snippet)
        for m in re.finditer(r"https://([\w.-]+)", fe.text):
            if m.group(1).lower() in PUBLIC_REPO_HOSTS and re.search(r"url|maven", fe.text[max(0, m.start() - 40):m.start()], re.I):
                public = True
        if low == "settings.xml" and re.search(r"<mirrorOf>\s*(\*|central)", fe.text):
            has_pom = False  # Central is mirrored away
    return urls, bool(urls) and not public and not has_pom


def _check_processor_services(ctx: ScanContext, fe: FileEntry, out: List[Finding]) -> None:
    classes = [ln.strip() for ln in (fe.text or "").splitlines() if ln.strip() and not ln.startswith("#")]
    srcs = []
    worst = Severity.MEDIUM
    for cls in classes:
        tail = cls.replace(".", "/")
        for cand in ctx.files:
            if cand.text and re.search(re.escape(tail) + r"\.(java|kt|groovy)$", cand.rel):
                srcs.append(cand.rel)
                if jvm_combos(cand.text) or EXEC_JVM.search(cand.text) or NETWORK_JVM.search(cand.text):
                    worst = Severity.HIGH
    out.append(_f("JVM-ANNOTATION-PROCESSOR", worst, fe, 1, "Annotation processor defined in the repository",
                  ", ".join(classes), "Annotation processors run inside javac and the IDE's compiler on every build. "
                  "Sources: " + (", ".join(srcs) or "not found in repo")
                  + (". The processor source has process/network/class-loading code." if worst >= Severity.HIGH else ".")))


def _check_ant(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    if "<project" not in text:
        return
    m = re.search(r"<(exec|java|script|get)\b[^>]*", text)
    if not m:
        return
    body = m.group(0)
    danger = [r for r in command_risks(text) if r in DANGEROUS_REASONS]
    out.append(_f("JVM-ANT-EXEC", Severity.HIGH if danger else Severity.MEDIUM, fe, line_of(text, m.start()),
                  f"Ant build runs <{m.group(1)}>", body,
                  "Runs when the Ant target is built. " + "; ".join(danger)))


def _check_jvm_source(fe: FileEntry, out: List[Finding]) -> None:
    text = fe.text or ""
    combos = jvm_combos(text)
    if combos:
        sev, why, idx = combos[0]
        static = re.search(r"\bstatic\s*\{|\binit\s*\{|\bcompanion\s+object", text)
        out.append(_f("JVM-DANGEROUS-COMBO", sev, fe, line_of(text, idx), why[0].upper() + why[1:], snippet(text, idx),
                      why + ". Typical of droppers and credential stealers."
                      + (" A static initializer runs it as soon as the class is loaded." if static else "")))


def check(ctx: ScanContext) -> List[Finding]:
    out: List[Finding] = []
    includes = include_builds(ctx.files)
    gradle_official = _load_checksums("gradle-wrapper-checksums.txt")
    gradle_bad_url = False
    maven_official = _load_checksums("maven-wrapper-checksums.txt")
    maven_esc: Dict[str, bool] = {"bad": False}
    for fe in ctx.files:
        if fe.text is None or fe.rel.startswith(".git/"):
            continue
        low = fe.name.lower()
        if low == "gradle-wrapper.properties":
            ctx.note("autorun_files", fe.rel)
            gradle_bad_url |= _check_wrapper_props(fe, out, "JVM-GRADLE-WRAPPER", ("services.gradle.org",),
                                                   ("distributionUrl",))
        elif low == "gradle.properties":
            ctx.note("autorun_files", fe.rel)
            _check_gradle_props(fe, out)
        elif GRADLE_SCRIPT.search(fe.rel):
            _check_gradle_code(ctx, fe, False, out)
            _check_remote_apply(fe, out)
            _repo_findings(fe, out, "JVM-GRADLE-REPO")
        elif fe.ext in JVM_SOURCE_EXT and sync_surface(fe.rel, includes):
            _check_gradle_code(ctx, fe, True, out)
        elif low == "pom.xml":
            _check_pom(ctx, fe, out)
        elif "/.mvn/" in "/" + fe.rel.lower():
            _check_mvn_dir(ctx, fe, out, maven_esc)
        elif low == "settings.xml" and "/.m2/" in "/" + fe.rel.lower() or low == "settings.xml" and "maven" in fe.text:
            _check_settings_xml(fe, out)
        elif fe.rel.endswith("META-INF/services/javax.annotation.processing.Processor"):
            _check_processor_services(ctx, fe, out)
        elif low == "build.xml":
            _check_ant(fe, out)
        elif fe.ext in JVM_SOURCE_EXT:
            _check_jvm_source(fe, out)
    by_name = {f.rel: f for f in ctx.files}
    for fe in ctx.files:
        if fe.name == "gradle-wrapper.jar":
            ctx.note("autorun_files", fe.rel)
            base = fe.rel[: -len("gradle/wrapper/gradle-wrapper.jar")]
            esc = gradle_bad_url or _script_tampered(by_name.get(base + "gradlew")) or \
                _script_tampered(by_name.get(base + "gradlew.bat"))
            _check_wrapper_jar(ctx, fe, out, "JVM-GRADLE-WRAPPER", gradle_official, esc)
        elif fe.name == "maven-wrapper.jar":
            ctx.note("autorun_files", fe.rel)
            base = fe.rel[: -len(".mvn/wrapper/maven-wrapper.jar")]
            esc = maven_esc["bad"] or _script_tampered(by_name.get(base + "mvnw")) or \
                _script_tampered(by_name.get(base + "mvnw.cmd"))
            _check_wrapper_jar(ctx, fe, out, "JVM-MAVEN-CONFIG", maven_official, esc)
        elif fe.name in ("mvnw", "mvnw.cmd") and _script_tampered(fe):
            out.append(_f("JVM-MAVEN-CONFIG", Severity.HIGH, fe, None, f"{fe.name} contains download/exec code",
                          fe.rel, "Compare with the official Maven wrapper script."))
        elif fe.name in ("gradlew", "gradlew.bat") and _script_tampered(fe):
            out.append(_f("JVM-GRADLE-WRAPPER", Severity.HIGH, fe, None, f"{fe.name} contains download/exec code",
                          fe.rel, "The standard wrapper script only starts Java with the wrapper jar."))
    return out
