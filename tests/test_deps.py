import tempfile
import unittest
from pathlib import Path

from tests._path import ROOT
from tests.fixture_factory import FixtureDir

from csr_lib import deps, walker

ASSETS = ROOT / "assets"


def collect(root):
    files, _, _ = walker.walk(root)
    return deps.collect(root, files)


class DepsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop_npm = deps.load_list(ASSETS / "popular-npm.txt")
        cls.pop_pypi = deps.load_list(ASSETS / "popular-pypi.txt")
        cls.allow = deps.load_list(ASSETS / "install-script-allowlist.txt")

    def test_lists_loaded(self):
        self.assertGreaterEqual(len(self.pop_npm), 300)
        self.assertGreaterEqual(len(self.pop_pypi), 300)
        self.assertIn("esbuild", self.allow)

    def test_collect_package_lock_v3(self):
        with FixtureDir("clean-node-app") as root:
            pkgs = {p.name: p for p in collect(root) if p.ecosystem == "npm"}
            self.assertEqual(pkgs["express"].version, "4.19.2")
            self.assertEqual(pkgs["express"].source, "registry")
            self.assertTrue(pkgs["express"].direct)
            self.assertTrue(pkgs["husky"].direct)

    def test_collect_npm_postinstall_fixture(self):
        with FixtureDir("npm-postinstall") as root:
            pkgs = {p.name: p for p in collect(root) if p.ecosystem == "npm"}
            self.assertEqual(pkgs["helper"].source, "git")
            # registry-shaped URL on a host the repo never declared as its registry -> untrusted URL, not private
            self.assertEqual(pkgs["left-pad"].source, "url")
            self.assertTrue(pkgs["plain-crypto-js"].has_install_script)
            self.assertFalse(pkgs["plain-crypto-js"].direct)

    def test_requirements_and_typosquat(self):
        with FixtureDir("python-pth") as root:
            pkgs = collect(root)
            deps.flag_packages(pkgs, self.allow, self.pop_npm, self.pop_pypi)
            p = next(p for p in pkgs if p.name == "reqeusts")
            self.assertEqual((p.ecosystem, p.version), ("PyPI", "2.31.0"))
            self.assertIn("typosquat:requests", p.flags)
            self.assertTrue(deps.needs_deep_audit(p))

    def test_typosquat_cases(self):
        t = lambda n: deps.typosquat_of(n, self.pop_npm)  # noqa: E731
        self.assertEqual(t("lodash-utilz"), "lodash")
        self.assertEqual(t("reakt-dom"), "react-dom")
        self.assertEqual(t("crossenv"), "cross-env")
        self.assertEqual(t("expresss"), "express")
        self.assertEqual(t("@typescript_eslint/parser"), "@typescript-eslint")
        self.assertIsNone(t("lodash"))
        self.assertIsNone(t("express"))
        self.assertIsNone(t("preact"))
        self.assertIsNone(t("my-internal-thing"))

    def test_allowlisted_install_script(self):
        pk = [deps.Package("npm", "esbuild", "0.21.5", False, "registry", None, True, "package-lock.json", []),
              deps.Package("npm", "@esbuild/darwin-arm64", "0.21.5", False, "registry", None, True,
                           "package-lock.json", []),
              deps.Package("npm", "plain-crypto-js", "4.2.1", False, "registry", None, True, "package-lock.json", [])]
        deps.flag_packages(pk, self.allow, self.pop_npm, self.pop_pypi)
        self.assertEqual(pk[0].flags, [])
        self.assertEqual(pk[1].flags, [])
        self.assertIn("install-script", pk[2].flags)

    def _repo(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        return root

    def test_private_scope_not_deep_audited(self):
        root = self._repo({
            ".npmrc": "@acme:registry=https://npm.acme.example.invalid/\n",
            "package.json": '{"name":"x","dependencies":{"@acme/core":"1.2.3","zod":"3.23.8"}}',
        })
        pkgs = {p.name: p for p in collect(root)}
        deps.flag_packages(list(pkgs.values()), self.allow, self.pop_npm, self.pop_pypi)
        self.assertEqual(pkgs["@acme/core"].source, "private")
        self.assertFalse(deps.needs_deep_audit(pkgs["@acme/core"]))
        self.assertEqual(pkgs["zod"].version, "3.23.8")

    def test_yarn_and_pnpm_lock(self):
        root = self._repo({
            "yarn.lock": ('# yarn lockfile v1\n\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.24.0"\n'
                          '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"\n\n'
                          'chalk@^4.1.0:\n  version "4.1.2"\n  resolved "https://registry.yarnpkg.com/chalk/-/chalk-4.1.2.tgz"\n'),
            "pnpm-lock.yaml": ("lockfileVersion: '9.0'\n\npackages:\n\n  '@types/node@20.11.5':\n"
                               "    resolution: {integrity: sha512-x}\n\n  esbuild@0.20.2:\n"
                               "    resolution: {integrity: sha512-y}\n    hasBin: true\n    requiresBuild: true\n\n"
                               "snapshots:\n\n  esbuild@0.20.2: {}\n"),
        })
        got = {(p.name, p.version) for p in collect(root)}
        for exp in [("@babel/core", "7.24.0"), ("chalk", "4.1.2"), ("@types/node", "20.11.5"), ("esbuild", "0.20.2")]:
            self.assertIn(exp, got)
        es = next(p for p in collect(root) if p.name == "esbuild")
        self.assertTrue(es.has_install_script)

    def test_poetry_and_pipfile_lock(self):
        root = self._repo({
            "poetry.lock": '[[package]]\nname = "Django"\nversion = "4.2.11"\n\n[[package]]\nname = "idna"\nversion = "3.6"\n',
            "Pipfile.lock": '{"default": {"urllib3": {"version": "==2.2.1"}}, "develop": {}}',
        })
        got = {(p.name.lower(), p.version) for p in collect(root)}
        self.assertIn(("django", "4.2.11"), got)
        self.assertIn(("urllib3", "2.2.1"), got)


class _RepoMixin:
    def _repo(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        return root

    def pk(self, root, eco):
        return {p.name: p for p in collect(root) if p.ecosystem == eco}


CSPROJ = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>{}</ItemGroup></Project>'


class NugetInventoryTests(_RepoMixin, unittest.TestCase):
    def test_lockfile_transitive_exact(self):
        root = self._repo({"App/packages.lock.json": (
            '{"version": 1, "dependencies": {"net8.0": {'
            '"Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3"},'
            '"System.Memory": {"type": "Transitive", "resolved": "4.5.5"}}}}')})
        got = self.pk(root, "NuGet")
        self.assertEqual(got["Newtonsoft.Json"].version, "13.0.3")
        self.assertTrue(got["Newtonsoft.Json"].direct)
        self.assertEqual(got["System.Memory"].version, "4.5.5")
        self.assertFalse(got["System.Memory"].direct)
        self.assertEqual(got["System.Memory"].source, "registry")

    def test_central_package_management(self):
        root = self._repo({
            "Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" />'
                                        '<PackageVersion Include="Polly" Version="8.4.0" /></ItemGroup></Project>',
            "A/A.csproj": CSPROJ.format('<PackageReference Include="Serilog" />'
                                        '<PackageReference Include="Polly" VersionOverride="8.3.0" />')})
        got = self.pk(root, "NuGet")
        self.assertEqual(got["Serilog"].version, "3.1.1")
        self.assertEqual(got["Polly"].version, "8.3.0")
        self.assertTrue(got["Serilog"].direct)

    def test_floating_version_unpinned(self):
        root = self._repo({"A/A.csproj": CSPROJ.format('<PackageReference Include="Newtonsoft.Json" Version="13.*" />'
                                                       '<PackageReference Include="Dapper"><Version>[2.1.35]</Version>'
                                                       '</PackageReference>')})
        got = self.pk(root, "NuGet")
        self.assertIsNone(got["Newtonsoft.Json"].version)
        self.assertEqual(got["Dapper"].version, "2.1.35")

    def test_exact_version_helper(self):
        from csr_lib import deps_nuget
        self.assertEqual(deps_nuget.exact_version("1.2.3"), "1.2.3")
        self.assertEqual(deps_nuget.exact_version("[1.2.3]"), "1.2.3")
        self.assertEqual(deps_nuget.exact_version("1.2.3-beta.1"), "1.2.3-beta.1")
        self.assertIsNone(deps_nuget.exact_version("1.*"))
        self.assertIsNone(deps_nuget.exact_version("[1.0,2.0)"))
        self.assertIsNone(deps_nuget.exact_version("$(SerilogVersion)"))

    def test_packages_config_and_tools(self):
        root = self._repo({
            "Old/packages.config": '<packages><package id="log4net" version="2.0.15" targetFramework="net48" /></packages>',
            ".config/dotnet-tools.json": '{"version": 1, "isRoot": true, "tools": {"dotnet-ef": {"version": "8.0.6", '
                                         '"commands": ["dotnet-ef"]}}}'})
        got = self.pk(root, "NuGet")
        self.assertEqual(got["log4net"].version, "2.0.15")
        self.assertEqual(got["dotnet-ef"].version, "8.0.6")

    def test_private_when_cleared(self):
        root = self._repo({
            "nuget.config": '<configuration><packageSources><clear /><add key="corp" '
                            'value="https://feed.example.invalid/v3/index.json" /></packageSources></configuration>',
            "A/A.csproj": CSPROJ.format('<PackageReference Include="Contoso.Core" Version="1.0.0" />'
                                        '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />')})
        got = self.pk(root, "NuGet")
        self.assertEqual({p.source for p in got.values()}, {"private"})

    def test_source_mapping(self):
        root = self._repo({
            "nuget.config": '<configuration><packageSources><clear />'
                            '<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />'
                            '<add key="corp" value="https://feed.example.invalid/v3/index.json" /></packageSources>'
                            '<packageSourceMapping><packageSource key="nuget.org"><package pattern="*" /></packageSource>'
                            '<packageSource key="corp"><package pattern="Contoso.*" /></packageSource>'
                            '</packageSourceMapping></configuration>',
            "A/A.csproj": CSPROJ.format('<PackageReference Include="Contoso.Lib" Version="1.0.0" />'
                                        '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />')})
        got = self.pk(root, "NuGet")
        self.assertEqual(got["Contoso.Lib"].source, "private")
        self.assertEqual(got["Newtonsoft.Json"].source, "registry")

    def test_lockfile_and_csproj_merge_case_insensitive(self):
        root = self._repo({
            "A/A.csproj": CSPROJ.format('<PackageReference Include="newtonsoft.json" Version="13.0.3" />'),
            "A/packages.lock.json": '{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": '
                                    '{"type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3"}}}}'})
        self.assertEqual(len([p for p in collect(root) if p.ecosystem == "NuGet"]), 1)


POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
       '<groupId>com.x</groupId><artifactId>{a}</artifactId><version>1.0</version>{parent}'
       '<properties>{props}</properties><dependencies>{deps}</dependencies>{build}</project>')


def dep(g, a, v):
    return f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>"


class MavenInventoryTests(_RepoMixin, unittest.TestCase):
    def test_pom_properties_resolved(self):
        root = self._repo({"pom.xml": POM.format(a="app", parent="", props="<jackson.version>2.17.1</jackson.version>",
                                                 deps=dep("com.fasterxml.jackson.core", "jackson-databind",
                                                          "${jackson.version}"), build="")})
        got = self.pk(root, "Maven")
        self.assertEqual(got["com.fasterxml.jackson.core:jackson-databind"].version, "2.17.1")
        self.assertTrue(got["com.fasterxml.jackson.core:jackson-databind"].direct)

    def test_unresolved_property_is_none(self):
        root = self._repo({"pom.xml": POM.format(a="app", parent="", props="",
                                                 deps=dep("org.x", "lib", "${revision}"), build="")})
        got = self.pk(root, "Maven")
        self.assertIsNone(got["org.x:lib"].version)
        self.assertFalse([p for p in collect(root) if p.version and "${" in p.version])

    def test_resolve_props_helper(self):
        from csr_lib import deps_maven
        self.assertEqual(deps_maven.resolve_props("${a}", {"a": "${b}", "b": "1.0"}), "1.0")
        self.assertIsNone(deps_maven.resolve_props("${a}", {"a": "${a}"}))
        self.assertIsNone(deps_maven.resolve_props("${missing}", {}))

    def test_parent_pom_in_repo(self):
        root = self._repo({
            "pom.xml": POM.format(a="parent", parent="", props="<guava.version>33.2.1-jre</guava.version>", deps="",
                                  build=""),
            "child/pom.xml": POM.format(a="child", parent="<parent><groupId>com.x</groupId><artifactId>parent</artifactId>"
                                        "<version>1.0</version></parent>", props="",
                                        deps=dep("com.google.guava", "guava", "${guava.version}"), build="")})
        self.assertEqual(self.pk(root, "Maven")["com.google.guava:guava"].version, "33.2.1-jre")

    def test_plugins_default_group(self):
        root = self._repo({"pom.xml": POM.format(a="app", parent="", props="", deps="", build=(
            "<build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><version>3.13.0</version>"
            "</plugin></plugins></build>"))})
        self.assertEqual(self.pk(root, "Maven")["org.apache.maven.plugins:maven-compiler-plugin"].version, "3.13.0")

    def test_version_catalog(self):
        root = self._repo({"gradle/libs.versions.toml": (
            '[versions]\nkotlin = "2.0.0"\nokhttp = "4.12.0"\n\n[libraries]\n'
            'okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n'
            'junit = { group = "org.junit.jupiter", name = "junit-jupiter", version = "5.10.2" }\n\n'
            '[plugins]\nkotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version.ref = "kotlin" }\n')})
        got = self.pk(root, "Maven")
        self.assertEqual(got["com.squareup.okhttp3:okhttp"].version, "4.12.0")
        self.assertEqual(got["org.junit.jupiter:junit-jupiter"].version, "5.10.2")
        self.assertEqual(got["org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin"].version, "2.0.0")

    def test_gradle_literals_kts_and_groovy(self):
        root = self._repo({
            "app/build.gradle.kts": ('plugins { id("org.springframework.boot") version "3.3.0" }\n'
                                     'dependencies {\n  implementation("org.slf4j:slf4j-api:2.0.13")\n'
                                     '  implementation("x.y:z:1.+")\n}\n'),
            "lib/build.gradle": ("dependencies {\n  implementation 'com.google.guava:guava:33.2.1-jre'\n"
                                 "  testImplementation group: 'junit', name: 'junit', version: '4.13.2'\n}\n")})
        got = self.pk(root, "Maven")
        self.assertEqual(got["org.slf4j:slf4j-api"].version, "2.0.13")
        self.assertIsNone(got["x.y:z"].version)
        self.assertEqual(got["com.google.guava:guava"].version, "33.2.1-jre")
        self.assertEqual(got["junit:junit"].version, "4.13.2")
        self.assertEqual(got["org.springframework.boot:org.springframework.boot.gradle.plugin"].version, "3.3.0")

    def test_gradle_lockfile_transitive(self):
        root = self._repo({"gradle.lockfile": ("# lockfile\ncom.google.guava:failureaccess:1.0.2=compileClasspath\n"
                                               "org.slf4j:slf4j-api:2.0.13=compileClasspath,runtimeClasspath\n"
                                               "empty=annotationProcessor\n"),
                           "build.gradle.kts": 'dependencies { implementation("org.slf4j:slf4j-api:2.0.13") }\n'})
        got = self.pk(root, "Maven")
        self.assertFalse(got["com.google.guava:failureaccess"].direct)
        self.assertTrue(got["org.slf4j:slf4j-api"].direct)
        self.assertNotIn("empty", got)

    def test_only_private_repo_marks_private(self):
        root = self._repo({"build.gradle.kts": ('repositories { maven { url = uri("https://nexus.corp.example.invalid/m2") } }\n'
                                                'dependencies { implementation("com.corp:core:1.0.0") }\n')})
        self.assertEqual(self.pk(root, "Maven")["com.corp:core"].source, "private")


class JvmDotnetTyposquatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop_nuget = deps.load_list(ASSETS / "popular-nuget.txt")
        cls.pop_maven = deps.load_list(ASSETS / "popular-maven.txt")

    def flags(self, eco, name, source="registry"):
        p = deps.Package(eco, name, "1.0.0", True, source, None, None, "x", [])
        deps.flag_packages([p], set(), set(), set(), popular_nuget=self.pop_nuget, popular_maven=self.pop_maven)
        return p.flags

    def test_lists_loaded(self):
        self.assertGreaterEqual(len(self.pop_nuget), 400)
        self.assertGreaterEqual(len(self.pop_maven), 400)
        self.assertIn("Newtonsoft.Json", self.pop_nuget)
        self.assertIn("com.fasterxml.jackson.core:jackson-databind", self.pop_maven)

    def test_nuget_typosquat(self):
        self.assertIn("typosquat:Newtonsoft.Json", self.flags("NuGet", "Newtonsoft.Jsom"))
        self.assertIn("typosquat:Newtonsoft.Json", self.flags("NuGet", "Newtonsoft.Jsonn"))
        self.assertEqual(self.flags("NuGet", "Newtonsoft.Json"), [])
        self.assertEqual(self.flags("NuGet", "newtonsoft.json"), [])

    def test_maven_group_lookalike(self):
        self.assertIn("typosquat:com.fasterxml.jackson.core",
                      self.flags("Maven", "com.fasterxmI.jackson.core:jackson-databind"))
        self.assertTrue([f for f in self.flags("Maven", "org.s1f4j:slf4j-api") if f.startswith("typosquat:")])

    def test_maven_popular_and_siblings_not_flagged(self):
        self.assertEqual(self.flags("Maven", "com.fasterxml.jackson.core:jackson-databind"), [])
        self.assertEqual(self.flags("Maven", "io.netty:netty-codec-http2"), [])
        self.assertEqual(self.flags("Maven", "org.jetbrains.kotlin:kotlin-stdlib-js"), [])

    def test_maven_helper(self):
        self.assertIsNone(deps.maven_typosquat_of("com.corp.internal:thing", self.pop_maven))
        self.assertIsNone(deps.maven_typosquat_of("not-a-coordinate", self.pop_maven))

    def test_private_never_flagged(self):
        self.assertNotIn("typosquat:Newtonsoft.Json", self.flags("NuGet", "Newtonsoft.Jsom", source="private"))


if __name__ == "__main__":
    unittest.main()
