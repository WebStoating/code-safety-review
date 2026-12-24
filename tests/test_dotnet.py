import unittest

from tests._path import ROOT  # noqa: F401
from tests.fixture_factory import FixtureDir

from csr_lib import scanner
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


class DotnetMsbuildTests(_Fixture):
    FIXTURE = "dotnet-msbuild"

    def test_exec_early_dangerous_critical(self):
        h = hits(self.res, "DOTNET-MSBUILD-EXEC", "App/App.csproj")
        self.assertEqual(h[0].severity, Severity.CRITICAL)
        self.assertIn("CollectPackageReferences", h[0].detail)

    def test_inline_task_decode_load_critical(self):
        h = hits(self.res, "DOTNET-MSBUILD-INLINE-TASK", "Directory.Build.targets")
        self.assertEqual(h[0].severity, Severity.CRITICAL)

    def test_task_assembly_high(self):
        self.assertEqual(hits(self.res, "DOTNET-MSBUILD-TASK-ASSEMBLY", "App/App.csproj")[0].severity, Severity.HIGH)

    def test_analyzer_local_high(self):
        self.assertEqual(hits(self.res, "DOTNET-ANALYZER-LOCAL", "App/App.csproj")[0].severity, Severity.HIGH)

    def test_remote_import_medium(self):
        h = hits(self.res, "DOTNET-MSBUILD-IMPORT", "App/App.csproj")
        self.assertEqual(h[0].severity, Severity.MEDIUM)
        self.assertIn("evil.example.invalid", h[0].snippet)

    def test_dtd_unparseable(self):
        self.assertEqual(hits(self.res, "DOTNET-UNPARSEABLE", "bad/Bad.csproj")[0].severity, Severity.MEDIUM)

    def test_inventory_autorun(self):
        self.assertIn("Directory.Build.targets", self.res.inventory["autorun_files"])
        self.assertIn("App/App.csproj", self.res.inventory["autorun_files"])


class DotnetCleanTests(_Fixture):
    FIXTURE = "clean-dotnet-app"

    def test_nothing_above_medium(self):
        worst = max((f.severity for f in self.res.findings), default=Severity.INFO)
        self.assertLessEqual(worst, Severity.MEDIUM, [f.to_dict() for f in self.res.findings if f.severity > 2])

    def test_spa_npm_install_is_medium(self):
        self.assertEqual(hits(self.res, "DOTNET-MSBUILD-EXEC", "Web/Web.csproj")[0].severity, Severity.MEDIUM)


if __name__ == "__main__":
    unittest.main()
