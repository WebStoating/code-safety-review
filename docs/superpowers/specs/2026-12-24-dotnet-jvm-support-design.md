# Design: .NET and Java/Kotlin support for code-safety-review

Date: 2026-12-24 · Status: draft for approval · Target versions: 1.1.0 (stage 1), 1.2.0 (stage 2)

## Intent

The maintainer is about to review untrusted .NET and Java/Kotlin repositories and needs the `review` skill to
tell them, before they open the folder in an IDE, restore packages, or build, whether anything in it would
execute code or pull in a malicious package. Today the skill only covers Node.js and Python. In .NET and JVM
projects, **opening the project alone executes code**: IntelliJ/Android Studio run a Gradle sync
(`settings.gradle(.kts)`, `build.gradle(.kts)`, `init` scripts, the wrapper), and Visual Studio/Rider run
MSBuild design-time builds (targets in `.csproj`, `Directory.Build.*`, NuGet-delivered `.targets`, source
generators/analyzers). So the scan must treat these build files as auto-run surfaces.

## Goals

1. Static scan rules for .NET (C#, F#, VB) and JVM (Java, Kotlin, Gradle, Maven) build/open-time surfaces.
2. Dependency inventory for NuGet and Maven (Gradle + Maven) from manifests and lockfiles, without running
   `dotnet`, `nuget`, `gradle`, `mvn` or any wrapper.
3. OSV.dev queries for the `NuGet` and `Maven` ecosystems (vulnerabilities + `MAL-` records).
4. Typosquat detection against popular-package lists for NuGet and Maven.
5. Deep audit of flagged packages from nuget.org and Maven Central: download the published artifact, safely
   extract it, scan it, and report red flags specific to each ecosystem.
6. Docs, report and skill text updated so the agent's deep review (Step 4) and triage cover the new surfaces.
7. Version bump (1.1.0 after stage 1, 1.2.0 after stage 2) in `SKILL.md` `metadata.version` and both plugin manifests.

## Non-goals

- Resolving transitive Gradle/Maven dependencies (needs running the build tool). Only declared/locked
  coordinates are inventoried; the report states this as a coverage gap.
- Decompiling `.jar`/`.dll`/`.class` bytecode. Binaries are hashed, listed, and their *archive structure* is
  inspected (manifests, service files, embedded scripts), not their IL/bytecode semantics.
- A vulnerability scanner equivalent to `dotnet list package --vulnerable` or OWASP dependency-check; OSV is
  the only vuln source.
- Other JVM languages' build tools (sbt, Leiningen, Bazel) and Ant beyond a generic "build.xml with exec"
  check — out of scope for 1.1.0.

## Anti-goals (failure even if it "works")

- Running any repo build tool or wrapper, even with flags that look safe (`gradle --offline`,
  `dotnet restore --locked-mode`). Nothing from the repo executes — same ground rule as today.
- Contacting a repository/feed URL declared in the repo (`nuget.config` source, Gradle `maven { url }`,
  `distributionUrl`). Those are attacker-chosen; only nuget.org and Maven Central are queried.
- Drowning normal projects in HIGH findings: a plain SDK-style `.csproj` or a standard Gradle build with
  common plugins must produce nothing above LOW/INFO.
- Committing malware-like fixtures (`tests/test_skill_md.py` self-scan must stay green).
- New non-stdlib dependencies; Python 3.9 compatibility (XML via `xml.etree.ElementTree`, no `tomllib`
  reliance without the existing regex fallback; reject DTD/entity declarations before parsing XML).

## Constraints (from AGENTS.md)

Standard library only, `python3 -I`, argv-list subprocesses, agent-neutral wording in `SKILL.md`/references,
`SKILL.md` under 500 lines and `description` ≤1024 chars, references one level deep, fixtures generated in
`tests/fixture_factory.py` with `.invalid` hosts and TEST-NET IPs, Conventional Commits, one logical change per
commit, no AI-attribution trailers.

## Approaches considered

- **A. Full parity (chosen).** Rules + inventory + OSV + typosquats + deep audit from public registries.
  Biggest effort, but malicious NuGet packages that ship `.targets`/`install.ps1` and typosquatted packages are
  the realistic supply-chain threat; only A catches unreported ones.
- B. Rules + inventory + OSV only. Half the work; misses malicious packages OSV doesn't know yet.
- C. Static rules only. Fast; leaves package restore as a blind spot.

The maintainer picked **A**, delivered in two stages: stage 1 = rules + inventory + OSV (B); stage 2 =
typosquats + deep audit. Each stage is usable on its own and ends green.

## Design

### Stage 1a — `rules_dotnet.py` (new rule module, registered in `scanner.RULES`)

Files: `*.csproj *.fsproj *.vbproj *.props *.targets *.proj *.sln *.slnx`, `Directory.Build.props`,
`Directory.Build.targets`, `Directory.Packages.props`, `nuget.config`/`NuGet.Config`, `global.json`,
`dotnet-tools.json` (`.config/`), `Properties/launchSettings.json`, `*.nuspec`, `tools/install.ps1`,
`tools/init.ps1`, `*.cs/*.fs/*.vb` (generic code combos).

| Rule | Severity | Looks for |
|---|---|---|
| `DOTNET-MSBUILD-EXEC` | MEDIUM → CRITICAL | `<Exec Command=…>` in any project/props/targets file. HIGH when the target runs before/after build or restore (`BeforeTargets`/`AfterTargets` of `Build`, `CoreCompile`, `Restore`, `CollectPackageReferences`, `ResolveReferences`, design-time targets such as `CompileDesignTime`/`ResolveAssemblyReferencesDesignTime`, or `InitialTargets`). CRITICAL when the command passes the shared dangerous-command classifier (`command_risks`). |
| `DOTNET-MSBUILD-INLINE-TASK` | HIGH → CRITICAL | `<UsingTask … TaskFactory="RoslynCodeTaskFactory|CodeTaskFactory">` with inline `<Code>`; the code body is run through the C# combo detector. |
| `DOTNET-MSBUILD-IMPORT` | MEDIUM | `<Import Project=…>` of a URL, absolute path outside the repo, or a non-standard file; `Directory.Build.*` presence noted as auto-run (applies to every project below it). |
| `DOTNET-MSBUILD-TASK-ASSEMBLY` | HIGH | `<UsingTask AssemblyFile=…>` pointing at a DLL shipped in the repo (custom task code runs on build). |
| `DOTNET-ANALYZER-LOCAL` | HIGH | `<Analyzer Include=…>` or `ProjectReference` with `OutputItemType="Analyzer"` — source generators/analyzers execute inside the IDE on open. Local DLL = HIGH; project reference = MEDIUM (read the generator). |
| `DOTNET-NUGET-SOURCE` | INFO–HIGH | `nuget.config` `<packageSources>` other than nuget.org (INFO, private feed); HIGH when `<clear/>` is absent and an extra feed is added (dependency confusion), or a source is `http://`/raw IP/file path in the repo. |
| `DOTNET-NUSPEC-SCRIPT` | HIGH → CRITICAL | `tools/install.ps1`, `tools/init.ps1`, `uninstall.ps1` in the repo (packages.config-era scripts run by Visual Studio); content classified with `command_risks`. |
| `DOTNET-LAUNCH-SETTINGS` | MEDIUM–HIGH | `launchSettings.json` `commandName: Executable` / `executablePath` / `commandLineArgs` with dangerous commands (runs on F5). |
| `DOTNET-LOCAL-TOOL` | LOW–MEDIUM | `dotnet-tools.json` tools (noted for typosquat check in stage 2), `global.json` `msbuild-sdks` custom SDKs (MEDIUM: SDK targets execute on build). |
| `DOTNET-DANGEROUS-COMBO` | MEDIUM → CRITICAL | C#/F#/VB source: `Process.Start`/`Assembly.Load(byte[])`/`Convert.FromBase64String`+`Assembly.Load`/`HttpClient`+`Process.Start`/`Environment.GetEnvironmentVariables()`+network, `[ModuleInitializer]` with network/exec (runs on assembly load). Mirrors `py_combos`. |

### Stage 1b — `rules_jvm.py` (new rule module)

Files: `build.gradle`, `build.gradle.kts`, `settings.gradle(.kts)`, `init.gradle(.kts)`, `*.gradle(.kts)`
under `gradle/` and `buildSrc/`, `gradle.properties`, `gradle/wrapper/gradle-wrapper.properties`,
`gradle/wrapper/gradle-wrapper.jar`, `gradlew`, `gradlew.bat`, `pom.xml`, `.mvn/extensions.xml`,
`.mvn/maven.config`, `.mvn/jvm.config`, `.mvn/wrapper/maven-wrapper.properties`, `mvnw(.cmd)`,
`build.xml` (Ant), `META-INF/services/javax.annotation.processing.Processor`, `*.java *.kt *.kts`.

| Rule | Severity | Looks for |
|---|---|---|
| `JVM-GRADLE-SCRIPT-EXEC` | MEDIUM → CRITICAL | In Gradle scripts: `exec {}`, `project.exec`, `providers.exec`, `ProcessBuilder`, `Runtime.getRuntime().exec`, `"…".execute()` (Groovy), `URL(...).openStream/readText`, `evaluate(`/`GroovyShell`. **Top-level (configuration phase) code in `settings.gradle*`, `init.gradle*` and root `build.gradle*` runs on IDE sync** → HIGH; CRITICAL when combined with network, decode, env dump, or a dangerous command. Code inside a `tasks.register {}`/`doLast {}` body only runs when that task runs → MEDIUM. |
| `JVM-GRADLE-WRAPPER` | MEDIUM → CRITICAL | `distributionUrl` not on `services.gradle.org` (HIGH; CRITICAL if http/raw IP); missing `distributionSha256Sum` (LOW); `gradle-wrapper.jar` whose SHA-256 is not in a shipped list of official wrapper checksums (`assets/gradle-wrapper-checksums.txt`) → HIGH; `gradlew`/`gradlew.bat` deviating from the standard script (extra network/exec lines) → HIGH. |
| `JVM-GRADLE-REPO` | INFO–HIGH | `repositories { maven { url … } }` / `pluginManagement` repos other than Maven Central, Google, Gradle Plugin Portal: INFO for https company repos; HIGH for http/raw IP/`file:` repos or `mavenLocal()` listed before Central in `settings`. |
| `JVM-GRADLE-PROPS` | MEDIUM–HIGH | `gradle.properties` `org.gradle.jvmargs` with `-javaagent:` / `-agentpath:` (HIGH), `systemProp.http(s).proxyHost`, `org.gradle.java.home` pointing into the repo. |
| `JVM-MAVEN-PLUGIN-EXEC` | MEDIUM → CRITICAL | `pom.xml` `exec-maven-plugin`, `maven-antrun-plugin` (`<exec>`, `<java>`, `<script>`), `gmavenplus`/`groovy-maven-plugin` inline scripts, bound to early phases (`validate`, `initialize`, `generate-sources` — triggered by IDE import) → HIGH; CRITICAL with dangerous command classifier match. |
| `JVM-MAVEN-EXTENSIONS` | HIGH | `.mvn/extensions.xml` (core extensions load on every Maven invocation and IDE import); `<extensions>true</extensions>` on non-well-known plugins → MEDIUM. |
| `JVM-MAVEN-CONFIG` | MEDIUM–HIGH | `.mvn/jvm.config` with `-javaagent`, `.mvn/maven.config` with `-s`/`--settings` to a repo file or `-Dmaven.repo.remote`; wrapper `distributionUrl`/`wrapperUrl` off `repo.maven.apache.org` (HIGH); `maven-wrapper.jar` not matching official checksums (HIGH). |
| `JVM-MAVEN-REPO` | INFO–HIGH | `<repositories>`/`<pluginRepositories>` like `JVM-GRADLE-REPO`; repo-shipped `settings.xml` with `<mirrors>`. |
| `JVM-ANNOTATION-PROCESSOR` | MEDIUM–HIGH | Annotation processors / Kotlin compiler plugins / KSP processors defined in the repo (`META-INF/services/javax.annotation.processing.Processor`, `kapt`/`ksp` with project deps) — run at compile time and in IDE. HIGH if the processor source has exec/network. |
| `JVM-ANT-EXEC` | MEDIUM–HIGH | `build.xml` `<exec>`, `<java fork>`, `<script>`, `<get src="http…">`. |
| `JVM-DANGEROUS-COMBO` | MEDIUM → CRITICAL | Java/Kotlin source: `Runtime.exec`/`ProcessBuilder` + network; `Base64.getDecoder` + `defineClass`/`ClassLoader`/`ScriptEngine.eval`; `System.getenv()` (whole map) + network; static initializers (`static {}` / Kotlin top-level `init`) doing network/exec. |

Shared helpers: both modules reuse `patterns.command_risks`, `DANGEROUS_REASONS`, `RAW_IP_URL`,
`WEBHOOK_HOSTS`, `SECRET_PATHS`, decoders, and `ctx.note("autorun_files"|"manifests"|"lockfiles", …)`. New
JVM/.NET exec/network/decode regexes go in `patterns.py`. XML files are parsed with `ElementTree` after
rejecting `<!DOCTYPE`/`<!ENTITY` (an XML with a DTD is itself a MEDIUM `*-UNPARSEABLE` finding and falls
back to regex); Gradle/Kotlin scripts are regex-scanned (no parser available), with a simple brace-depth
tracker to tell top-level code from task bodies.

`walker.CODE_LIKE_EXT`/`_autorun_like` gain the new extensions/names so these files are always read as text.
`rules_payload` keeps `.jar`/`.dll` under `PAYLOAD-BINARY`, but a `.jar`/`.dll` referenced by a build file
(`UsingTask AssemblyFile`, `Analyzer`, `files('libs/x.jar')` on a buildscript classpath, `-javaagent`) is
raised to HIGH by the referencing rule. `bin/`/`obj/`/`build/`/`.gradle/`/`target/` build-output folders
are scanned like any other folder (they may be shipped deliberately).

### Stage 1c — inventory (`deps.py`)

`Package.ecosystem` gains `"NuGet"` and `"Maven"` (OSV ecosystem names). Maven names are `group:artifact`.

- NuGet sources, in priority: `packages.lock.json` (exact, includes transitive) → `PackageReference`
  in project files + `Directory.Packages.props` central versions (`PackageVersion`, `VersionOverride`) →
  `packages.config` → `dotnet-tools.json`. A version is "pinned" only when exact (`1.2.3` or `[1.2.3]`).
  Source = `private` when the repo `nuget.config` clears nuget.org or maps the package via
  `<packageSourceMapping>` to a non-nuget.org feed; otherwise `registry`.
- Maven sources: `pom.xml` `<dependencies>`, `<dependencyManagement>`, `<plugins>`, with `${property}`
  substitution from `<properties>` of the same POM (parent POMs inside the repo resolved by relativePath;
  external parents are not fetched); Gradle: `gradle/libs.versions.toml` (TOML via `tomllib` or regex
  fallback), literal `"g:a:v"` strings and `group = , name = , version =` maps in `dependencies {}` and
  `plugins { id(...) version ... }`, `gradle.lockfile`/`buildscript-gradle.lockfile` (exact, transitive).
  Gradle plugins are inventoried as `<id>:<id>.gradle.plugin` (the marker artifact) in ecosystem `Maven`.
  Source = `private` when only non-public repos are declared.
- `check_deps.py` keeps "has_npm" logic; report section counts all four ecosystems; `coverage.notes` gets
  "Gradle transitive dependencies not resolved (no lockfile)" / "Maven transitive dependencies not
  resolved" when applicable.
- OSV: `osv_query` is ecosystem-agnostic already; only pinned `registry` packages are sent, as today.

### Stage 2a — typosquats

New assets `popular-nuget.txt` (~400 most-downloaded package ids, e.g. `Newtonsoft.Json`, `Serilog`) and
`popular-maven.txt` (~400 most-used `group:artifact`). NuGet comparison is case-insensitive on the id; extra
NuGet heuristic: an id that claims a reserved prefix it is not published under (`Microsoft.*`, `System.*`,
`Azure.*`, `AWSSDK.*`) without the nuget.org `verified` flag — checked during deep audit. Maven comparison runs
on the `artifactId` within a groupId that is itself within distance 1 of a popular groupId
(`com.fasterxml.jackson` vs `com.fasterxmI.jackson`), and on groupId alone. `flag_packages` takes per-ecosystem
popular sets (signature change, call sites updated).

### Stage 2b — deep audit (`registry.py`)

**Candidate selection (maintainer decision).** NuGet/Maven lockfiles carry no install-script marker, so:

1. **Metadata pass** for every pinned `registry` NuGet/Maven package (one request each, cached, bounded by a
   new `--max-meta` default 300; beyond it, the remainder is listed in `coverage.not_audited`). Produces the
   flags `age<30d`, `version-age<7d`, `versions<=3`, `unverified-reserved-prefix` (NuGet), `not-on-registry`.
2. **Full download + scan** (up to `--max-deep`, default 25) for every package with any flag from step 1 or
   from typosquat/non-registry checks, **plus every direct dependency**. `_priority` order: malware advisory
   → typosquat → metadata red flag → non-registry → other direct dependencies.

Only from fixed hosts:

- `deep_audit_nuget`: metadata from `https://api.nuget.org/v3/registration5-gz-semver2/<id-lower>/index.json`
  (created date, version count, `verified` owner prefix, listed state) and the `.nupkg` from
  `https://api.nuget.org/v3-flatcontainer/<id>/<ver>/<id>.<ver>.nupkg`. Extract with `safe_extract` (zip) and
  scan with the full scanner. Red flags: `age<30d`, `version-age<7d`, `versions<=3`, `unverified-reserved-prefix`,
  `nupkg-has-build-targets` (`build/`, `buildTransitive/`, `buildMultiTargeting/` `.targets`/`.props` —
  these are imported into the consumer's build on restore/IDE load), `nupkg-has-install-script`
  (`tools/*.ps1`), `nupkg-has-analyzer` (`analyzers/`), `nupkg-has-native` (`runtimes/*/native`),
  `scan:high`.
- `deep_audit_maven`: metadata from `https://search.maven.org/solrsearch/select` (first-seen timestamp,
  version count) and the artifact + POM from `https://repo1.maven.org/maven2/<g/a/v>/`. Download the `.pom`
  and the `.jar` (≤ max bytes), extract the jar with `safe_extract`, scan text members. Red flags: `age<30d`,
  `version-age<7d`, `versions<=3`, `jar-has-annotation-processor`, `jar-has-services` (other
  `META-INF/services`), `jar-has-native` (`.so/.dll/.dylib/.jnilib`), `jar-has-agent`
  (`Premain-Class`/`Agent-Class` in `MANIFEST.MF`), `pom-has-exec-plugin`, `scan:high`. Gradle plugin marker
  POMs are followed to the implementation artifact (one hop, still on repo1.maven.org) — plugins that live
  only on plugins.gradle.org: query `https://plugins.gradle.org/m2/` the same way.
- Hosts allowlist enforced in code (`api.nuget.org`, `repo1.maven.org`, `search.maven.org`,
  `plugins.gradle.org`); any URL off it is "not fetched", same as `deep_audit_url`.

### Docs, skill text, report

- `SKILL.md`: description mentions .NET/MSBuild/NuGet and Java/Kotlin/Gradle/Maven within 1024 chars;
  ground rules list `dotnet`, `nuget`, `msbuild`, `gradle(w)`, `mvn(w)` as forbidden and warn that **opening in
  Visual Studio/Rider/IntelliJ/Android Studio executes build scripts**; Step 4 lists the new entry points;
  `compatibility` mentions NuGet/Maven Central lookups; network notice updated.
- `references/attack-patterns.md`: new sections ".NET" and "JVM (Java/Kotlin)" with rule tables + reference
  campaigns (malicious NuGet packages with `.targets`/`init.ps1` droppers; typosquatted Maven/Gradle
  artifacts; tampered `gradle-wrapper.jar`) — indicators defanged.
- `references/triage-guide.md`: benign look-alikes (`Exec` running `npm run build` in SPA templates,
  `GitVersion`/`Nerdbank.GitVersioning` targets, Spotless/ktlint Gradle plugins, `exec-maven-plugin` for
  codegen, Roslyn analyzer packages like `StyleCop.Analyzers`) and what makes them malicious.
- `references/npm-package-audit.md` is left as is; a short "NuGet / Maven package audit" section goes in
  `triage-guide.md` (or a new `references/nuget-maven-package-audit.md`, builder's call).
- `report.py` + `report-template.md`: ecosystem counts for all four; next-steps text for .NET/JVM (use a
  disposable VM; don't open in IDE; registry abuse reporting for nuget.org / Maven Central); limitations list
  adds "Gradle/Maven transitive deps not resolved without a lockfile" and "no bytecode/IL analysis".
- `report.IOC_EXCLUDE` adds `nuget.org`, `api.nuget.org`, `repo1.maven.org`, `repo.maven.apache.org`,
  `services.gradle.org`, `plugins.gradle.org`, `dl.google.com`/`maven.google.com`.
- README "What it catches" updated.

### Tests

Per AGENTS.md: fixtures generated in `tests/fixture_factory.py` (fragments, `.invalid` hosts, TEST-NET IPs,
fake wrapper jars built at test time from bytes). New `tests/test_dotnet.py`, `tests/test_jvm.py`; additions to
`test_deps.py` (parsers, typosquats) and `test_registry.py` (deep audits against the existing fake `Http`,
host allowlist). Each new rule gets at least one malicious fixture and one benign look-alike that must stay
≤ LOW. Self-scan test stays green. `LiveSmoke` gains one NuGet and one Maven OSV query.

## Decided by the maintainer

- Approach A (full parity), built in two stages (B first, then typosquats + deep audit).
- Deep-audit candidates: metadata check for every pinned package; full download for red-flagged packages
  plus all direct dependencies (see Stage 2b).

## Calls made by the designer (correctable)

- Rule ids prefixed `DOTNET-` / `JVM-`; Kotlin lives under JVM rather than its own module.
- Ecosystem names follow OSV (`NuGet`, `Maven`); Gradle plugins are inventoried as Maven marker artifacts.
- Opening-in-IDE surfaces (Gradle configuration phase, MSBuild design-time targets, analyzers) are HIGH by
  default, mirroring how `runOn: folderOpen` is treated.
- Official Gradle/Maven wrapper checksums are shipped as an asset list (snapshot; may go stale — unknown
  checksum is HIGH "verify manually", not CRITICAL).
- sbt/Bazel/Leiningen out of scope.
- **Benign build steps stay below HIGH in the scanner** (because `proposed_verdict` turns one HIGH into
  SUSPICIOUS): an `Exec`/`exec {}`/`exec-maven-plugin`/antrun command that only invokes standard tools
  (`npm`, `node`, `dotnet`, `java`, `git describe`, `tsc`…) with no `command_risks` hit is MEDIUM, even on
  build/design-time/early phases; HIGH when it runs a script or binary from the repo or a non-standard
  program; CRITICAL on a dangerous-command match. Unknown wrapper-jar checksum is MEDIUM ("verify manually");
  HIGH only together with a modified `gradlew`/`mvnw` or non-official `distributionUrl`.
- **Repo-declared feeds stay private** (never looked up publicly, as with npm), but `nuget.config` with
  `<clear/>` and only non-nuget.org feeds, or Gradle/Maven builds with only non-public repositories, raise
  `DOTNET-NUGET-SOURCE`/`JVM-*-REPO` to MEDIUM and add a `coverage.notes` line that those packages were not
  checked.
- **Gradle sync surface** = configuration-phase code in every `settings`/`init`/`build` script of every
  (sub)project, plus all sources under `buildSrc/` and `includeBuild(...)` builds (`.kt`, `.groovy`,
  `.java`, `.gradle*`): exec/network there is HIGH, not the generic MEDIUM.
- **Release cadence:** stage 1 ships as 1.1.0, stage 2 as 1.2.0 (version bump + `SKILL.md`
  description/compatibility edits land at the end of each stage).

## Left to the builder

Exact regexes and severity thresholds within the ranges above; module-internal structure; contents of the
popular-package lists (from public download stats); whether the NuGet/Maven audit notes get their own
reference file; commit boundaries within each stage.
