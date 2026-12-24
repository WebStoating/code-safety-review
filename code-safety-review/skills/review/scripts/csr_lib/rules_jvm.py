"""JVM (Java/Kotlin): Gradle scripts and buildSrc (executed by an IDE sync on project open), Gradle/Maven wrappers,
repositories, JVM agents, Maven plugins/extensions, Ant, annotation processors and Java/Kotlin droppers.
Nothing is built; scripts are scanned as text. See references/attack-patterns.md §5."""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Set, Tuple
from urllib.parse import urlparse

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
    comments are ignored."""
    mask = _code_mask(text)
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


def _repo_findings(fe: FileEntry, out: List[Finding], rule: str) -> None:
    text = fe.text or ""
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


def check(ctx: ScanContext) -> List[Finding]:
    out: List[Finding] = []
    includes = include_builds(ctx.files)
    gradle_official = _load_checksums("gradle-wrapper-checksums.txt")
    gradle_bad_url = False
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
            _repo_findings(fe, out, "JVM-GRADLE-REPO")
        elif fe.ext in JVM_SOURCE_EXT and sync_surface(fe.rel, includes):
            _check_gradle_code(ctx, fe, True, out)
    by_name = {f.rel: f for f in ctx.files}
    for fe in ctx.files:
        if fe.name == "gradle-wrapper.jar":
            ctx.note("autorun_files", fe.rel)
            base = fe.rel[: -len("gradle/wrapper/gradle-wrapper.jar")]
            esc = gradle_bad_url or _script_tampered(by_name.get(base + "gradlew")) or \
                _script_tampered(by_name.get(base + "gradlew.bat"))
            _check_wrapper_jar(ctx, fe, out, "JVM-GRADLE-WRAPPER", gradle_official, esc)
        elif fe.name in ("gradlew", "gradlew.bat") and _script_tampered(fe):
            out.append(_f("JVM-GRADLE-WRAPPER", Severity.HIGH, fe, None, f"{fe.name} contains download/exec code",
                          fe.rel, "The standard wrapper script only starts Java with the wrapper jar."))
    return out
