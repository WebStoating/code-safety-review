import tempfile
import time
import unittest
from pathlib import Path

from tests._path import ROOT  # noqa: F401

from csr_lib import walker, xmlsafe
from csr_lib.patterns import is_standard_build_command


class XmlSafeTests(unittest.TestCase):
    def test_parse_strips_namespace(self):
        root, err = xmlsafe.parse('<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
                                  '<Target Name="A"/></Project>')
        self.assertIsNone(err)
        self.assertEqual(root.tag, "Project")
        self.assertIsNotNone(root.find("Target"))

    def test_rejects_dtd(self):
        self.assertEqual(xmlsafe.parse('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'), (None, "dtd"))

    def test_billion_laughs_returns_fast(self):
        ents = ['<!ENTITY l0 "lol">'] + [f'<!ENTITY l{i} "{("&l%d;" % (i - 1)) * 10}">' for i in range(1, 10)]
        doc = "<?xml version=\"1.0\"?><!DOCTYPE b [" + "".join(ents) + "]><b>&l9;</b>"
        t = time.monotonic()
        self.assertEqual(xmlsafe.parse(doc), (None, "dtd"))
        self.assertLess(time.monotonic() - t, 1.0)

    def test_syntax_error(self):
        self.assertEqual(xmlsafe.parse("<Project><Target></Project>"), (None, "syntax"))

    def test_bom_and_utf16(self):
        root, err = xmlsafe.parse("\ufeff<Project/>")
        self.assertIsNone(err)
        text = walker.decode_text('<?xml version="1.0" encoding="utf-16"?><Project/>'.encode("utf-16"))
        root, err = xmlsafe.parse(text)
        self.assertIsNone(err)
        self.assertEqual(root.tag, "Project")

    def test_line_of_attr(self):
        self.assertEqual(xmlsafe.line_of_attr("a\nb\n<Exec Command='x'/>", "<Exec"), 3)
        self.assertIsNone(xmlsafe.line_of_attr("a", "zzz"))


class BuildCommandTests(unittest.TestCase):
    def test_standard_build_command(self):
        self.assertTrue(is_standard_build_command("npm run build"))
        self.assertFalse(is_standard_build_command("node scripts/x.js"))  # runs a repo script → not benign
        self.assertTrue(is_standard_build_command("node --version"))
        self.assertTrue(is_standard_build_command("dotnet tool restore"))
        self.assertTrue(is_standard_build_command("git describe --tags"))
        self.assertFalse(is_standard_build_command("powershell -enc " + "QUFB" * 8))
        self.assertFalse(is_standard_build_command("git clone https://x.example.invalid/y"))
        self.assertFalse(is_standard_build_command("./tools/setup.sh"))
        self.assertFalse(is_standard_build_command("npm run build && bash x.sh"))


class WalkerCoverageTests(unittest.TestCase):
    def test_walker_reads_new_files_as_text(self):
        names = ["a.csproj", "build.gradle.kts", "gradlew", "pom.xml", "x.cs", "Y.java", "z.kt"]
        with tempfile.TemporaryDirectory() as d:
            for n in names:
                Path(d, n).write_text("text\n")
            files, _, _ = walker.walk(Path(d))
            got = {f.rel: f.text for f in files}
            for n in names:
                self.assertIsNotNone(got[n], n)
        for rel in ("Directory.Build.props", "settings.gradle.kts", ".mvn/extensions.xml",
                    "gradle/wrapper/gradle-wrapper.properties", "buildSrc/src/main/kotlin/A.kt", "App/App.csproj"):
            self.assertTrue(walker._autorun_like(rel), rel)
        for rel in ("a.csproj", "build.gradle", "gradlew", "Y.java"):
            self.assertTrue(walker._code_like(rel), rel)


if __name__ == "__main__":
    unittest.main()
