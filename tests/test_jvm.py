import tempfile
import unittest
from pathlib import Path

from tests._path import ROOT  # noqa: F401
from tests.fixture_factory import FixtureDir

from csr_lib import rules_jvm, scanner
from csr_lib.model import Severity


def hits(res, rule_id, file=None):
    return [f for f in res.findings if f.rule_id == rule_id and (file is None or f.file == file)]


class _Fixture(unittest.TestCase):
    FIXTURE = ""

    @classmethod
    def setUpClass(cls):
        cls.fx = FixtureDir(cls.FIXTURE)
        cls.root = cls.fx.__enter__()
        cls.res = scanner.run_scan(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.fx.__exit__(None, None, None)


class GradleSyncTests(_Fixture):
    FIXTURE = "gradle-sync"

    def test_settings_toplevel_exec_critical(self):
        self.assertEqual(hits(self.res, "JVM-GRADLE-SCRIPT-EXEC", "settings.gradle.kts")[0].severity, Severity.CRITICAL)

    def test_build_toplevel_network_high(self):
        h = hits(self.res, "JVM-GRADLE-SCRIPT-EXEC", "build.gradle")
        self.assertEqual(h[0].severity, Severity.HIGH)
        self.assertEqual(h[0].line, 7)  # after the brace-in-string line: still configuration phase

    def test_task_body_exec_medium(self):
        self.assertEqual(hits(self.res, "JVM-GRADLE-SCRIPT-EXEC", "app/build.gradle.kts")[0].severity, Severity.MEDIUM)

    def test_buildsrc_is_sync_surface(self):
        h = hits(self.res, "JVM-GRADLE-SCRIPT-EXEC", "buildSrc/src/main/kotlin/Conv.kt")
        self.assertEqual(h[0].severity, Severity.CRITICAL)

    def test_wrapper_http_ip_critical(self):
        h = hits(self.res, "JVM-GRADLE-WRAPPER", "gradle/wrapper/gradle-wrapper.properties")
        self.assertEqual(h[0].severity, Severity.CRITICAL)

    def test_unknown_wrapper_jar_with_bad_url_high(self):
        h = hits(self.res, "JVM-GRADLE-WRAPPER", "gradle/wrapper/gradle-wrapper.jar")
        self.assertEqual(h[0].severity, Severity.HIGH)

    def test_javaagent_high(self):
        self.assertEqual(hits(self.res, "JVM-GRADLE-PROPS", "gradle.properties")[0].severity, Severity.HIGH)

    def test_http_repo_high(self):
        self.assertEqual(hits(self.res, "JVM-GRADLE-REPO", "build.gradle")[0].severity, Severity.HIGH)

    def test_inventory(self):
        self.assertIn("settings.gradle.kts", self.res.inventory["autorun_files"])
        self.assertIn("buildSrc/src/main/kotlin/Conv.kt", self.res.inventory["autorun_files"])


class GradleUnitTests(unittest.TestCase):
    def test_config_phase_spans_ignores_string_braces(self):
        text = 'val a = "}"\ntask x { doLast { y() } }\nz()'
        spans = rules_jvm.config_phase_spans(text)
        inside = lambda i: any(s <= i < e for s, e in spans)  # noqa: E731
        self.assertTrue(inside(text.index("z()")))
        self.assertFalse(inside(text.index("y()")))
        self.assertTrue(inside(text.index("val a")))

    def test_register_body_is_not_config_phase(self):
        text = 'tasks.register<Exec>("n") {\n  commandLine("npm")\n}\nfoo()'
        spans = rules_jvm.config_phase_spans(text)
        inside = lambda i: any(s <= i < e for s, e in spans)  # noqa: E731
        self.assertFalse(inside(text.index("commandLine")))
        self.assertTrue(inside(text.index("foo()")))

    def test_comment_braces_ignored(self):
        text = '// }\n/* } */\nfoo()\ntasks.register("a") { doLast { bar() } }'
        spans = rules_jvm.config_phase_spans(text)
        inside = lambda i: any(s <= i < e for s, e in spans)  # noqa: E731
        self.assertTrue(inside(text.index("foo()")))
        self.assertFalse(inside(text.index("bar()")))

    def test_unknown_wrapper_jar_alone_medium(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "gradle/wrapper").mkdir(parents=True)
            Path(d, "gradle/wrapper/gradle-wrapper.jar").write_bytes(b"PK\x03\x04" + b"\x01" * 300)
            Path(d, "gradle/wrapper/gradle-wrapper.properties").write_text(
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.10-bin.zip\n")
            res = scanner.run_scan(Path(d))
            self.assertEqual(hits(res, "JVM-GRADLE-WRAPPER", "gradle/wrapper/gradle-wrapper.jar")[0].severity,
                             Severity.MEDIUM)


class CleanGradleTests(_Fixture):
    FIXTURE = "clean-gradle-app"

    def test_nothing_above_medium(self):
        worst = max((f.severity for f in self.res.findings), default=Severity.INFO)
        self.assertLessEqual(worst, Severity.MEDIUM, [f.to_dict() for f in self.res.findings if f.severity > 2])


class MavenExecTests(_Fixture):
    FIXTURE = "maven-exec"

    def test_exec_plugin_early_dangerous_critical(self):
        h = hits(self.res, "JVM-MAVEN-PLUGIN-EXEC", "pom.xml")
        self.assertEqual(h[0].severity, Severity.CRITICAL)

    def test_antrun_validate_critical(self):
        h = [f for f in hits(self.res, "JVM-MAVEN-PLUGIN-EXEC", "pom.xml")]
        self.assertTrue(h)  # aggregated with exec-maven-plugin; both are CRITICAL
        self.assertGreaterEqual(h[0].count, 2)

    def test_extensions_high(self):
        self.assertEqual(hits(self.res, "JVM-MAVEN-EXTENSIONS", ".mvn/extensions.xml")[0].severity, Severity.HIGH)

    def test_jvm_config_agent_high(self):
        self.assertEqual(hits(self.res, "JVM-MAVEN-CONFIG", ".mvn/jvm.config")[0].severity, Severity.HIGH)

    def test_wrapper_url_off_central_high(self):
        h = hits(self.res, "JVM-MAVEN-CONFIG", ".mvn/wrapper/maven-wrapper.properties")
        self.assertEqual(h[0].severity, Severity.HIGH)

    def test_http_repo_high(self):
        self.assertEqual(hits(self.res, "JVM-MAVEN-REPO", "pom.xml")[0].severity, Severity.HIGH)

    def test_annotation_processor_with_defineclass_high_or_more(self):
        h = hits(self.res, "JVM-ANNOTATION-PROCESSOR")
        self.assertGreaterEqual(h[0].severity, Severity.HIGH)
        self.assertIn("p/Proc.java", h[0].detail + h[0].snippet)

    def test_ant_get_medium_or_more(self):
        self.assertGreaterEqual(hits(self.res, "JVM-ANT-EXEC", "build.xml")[0].severity, Severity.MEDIUM)

    def test_proc_java_combo_critical(self):
        h = hits(self.res, "JVM-DANGEROUS-COMBO", "src/main/java/p/Proc.java")
        self.assertEqual(h[0].severity, Severity.CRITICAL)

    def test_maven_repos_helper(self):
        from csr_lib import walker
        urls, only_private = rules_jvm.maven_repos(walker.walk(self.root)[0])
        self.assertEqual(urls, ["http://192.0.2.10/m2"])
        self.assertFalse(only_private)  # Maven Central is always implied by the super-POM


class CleanMavenTests(_Fixture):
    FIXTURE = "clean-maven-app"

    def test_nothing_above_medium(self):
        worst = max((f.severity for f in self.res.findings), default=Severity.INFO)
        self.assertLessEqual(worst, Severity.MEDIUM, [f.to_dict() for f in self.res.findings if f.severity > 2])

    def test_npm_exec_plugin_medium(self):
        self.assertEqual(hits(self.res, "JVM-MAVEN-PLUGIN-EXEC", "pom.xml")[0].severity, Severity.MEDIUM)


class GradleRepoHelperTests(unittest.TestCase):
    def test_only_private_gradle_repos(self):
        from csr_lib import walker
        with tempfile.TemporaryDirectory() as d:
            Path(d, "build.gradle.kts").write_text('repositories { maven { url = uri("https://nexus.corp.example.invalid/m2") } }\n')
            urls, only_private = rules_jvm.maven_repos(walker.walk(Path(d))[0])
            self.assertEqual(urls, ["https://nexus.corp.example.invalid/m2"])
            self.assertTrue(only_private)
            Path(d, "settings.gradle.kts").write_text("dependencyResolutionManagement { repositories { mavenCentral() } }\n")
            self.assertFalse(rules_jvm.maven_repos(walker.walk(Path(d))[0])[1])


if __name__ == "__main__":
    unittest.main()
