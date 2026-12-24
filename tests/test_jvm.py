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


if __name__ == "__main__":
    unittest.main()
