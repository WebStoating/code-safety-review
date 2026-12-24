import io
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests._path import ROOT  # noqa: F401
from tests.test_audit_nuget import UrlHttp

from csr_lib import audit_maven
from csr_lib.deps import Package

CENTRAL = "https://repo1.maven.org/maven2/"
PORTAL = "https://plugins.gradle.org/m2/"
SEARCH = "https://search.maven.org/solrsearch/select"


def ms(days_ago):
    return int((datetime.now(timezone.utc) - timedelta(days=days_ago)).timestamp() * 1000)


def jar(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, c in files.items():
            zf.writestr(n, c)
    return buf.getvalue()


def solr(versions_days):
    return {"response": {"numFound": len(versions_days),
                         "docs": [{"v": v, "timestamp": ms(d)} for v, d in versions_days]}}


POM = "<project><modelVersion>4.0.0</modelVersion><groupId>{g}</groupId><artifactId>{a}</artifactId>{x}</project>"


class MavenAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scratch = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def pkg(self, name, version="1.0.0"):
        return Package("Maven", name, version, True, "registry", None, None, "pom.xml", [])

    def test_young_artifact_flags(self):
        http = UrlHttp({SEARCH: solr([("1.0.0", 3)])})
        meta = audit_maven.metadata(self.pkg("com.evil:lib"), http)
        for f in ("age<30d", "version-age<7d", "versions<=3"):
            self.assertIn(f, meta["red_flags"])

    def test_old_artifact_clean(self):
        http = UrlHttp({SEARCH: solr([(f"1.{i}.0", 2000 - i) for i in range(10)])})
        self.assertEqual(audit_maven.metadata(self.pkg("org.ok:lib", "1.3.0"), http)["red_flags"], [])

    def test_unknown_artifact_not_on_registry(self):
        http = UrlHttp({SEARCH: {"response": {"numFound": 0, "docs": []}}})
        self.assertIn("not-on-registry", audit_maven.metadata(self.pkg("org.none:none"), http)["red_flags"])

    def test_jar_agent_and_processor(self):
        base = CENTRAL + "com/evil/lib/1.0.0/lib-1.0.0"
        http = UrlHttp({SEARCH: solr([("1.0.0", 400)])}, {
            base + ".pom": POM.format(g="com.evil", a="lib", x="").encode(),
            base + ".jar": jar({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nPremain-Class: a.Agent\n",
                                "META-INF/services/javax.annotation.processing.Processor": "a.Proc\n",
                                "META-INF/services/java.sql.Driver": "a.Drv\n", "lib/x.so": b"\x7fELF"})})
        out = audit_maven.deep_audit(self.pkg("com.evil:lib"), http, self.scratch, 5_000_000)
        self.assertIsNone(out["error"])
        for f in ("jar-has-agent", "jar-has-annotation-processor", "jar-has-services", "jar-has-native"):
            self.assertIn(f, out["red_flags"])
        self.assertEqual(out["ecosystem"], "Maven")

    def test_pom_exec_plugin_flag(self):
        base = CENTRAL + "org/x/tool/2.0/tool-2.0"
        x = ("<build><plugins><plugin><groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId>"
             "</plugin></plugins></build>")
        http = UrlHttp({SEARCH: solr([("2.0", 400)])},
                       {base + ".pom": POM.format(g="org.x", a="tool", x=x).encode(), base + ".jar": jar({"a.txt": "x"})})
        out = audit_maven.deep_audit(self.pkg("org.x:tool", "2.0"), http, self.scratch, 5_000_000)
        self.assertIn("pom-has-exec-plugin", out["red_flags"])

    def test_gradle_plugin_marker_followed_once(self):
        pid = "com.evil.plugin"
        marker = PORTAL + f"com/evil/plugin/{pid}.gradle.plugin/1.0/{pid}.gradle.plugin-1.0.pom"
        dep = "<dependencies><dependency><groupId>com.evil</groupId><artifactId>impl</artifactId><version>1.0</version></dependency></dependencies>"
        impl = PORTAL + "com/evil/impl/1.0/impl-1.0"
        http = UrlHttp({SEARCH: solr([("1.0", 400)])}, {
            marker: POM.format(g=pid, a=pid + ".gradle.plugin", x=dep).encode(),
            impl + ".pom": POM.format(g="com.evil", a="impl", x="").encode(),
            impl + ".jar": jar({"a.txt": "x"})})
        out = audit_maven.deep_audit(self.pkg(f"{pid}:{pid}.gradle.plugin", "1.0"), http, self.scratch, 5_000_000)
        self.assertIsNone(out["error"])
        dl = [c[1] for c in http.calls if c[0] == "DOWNLOAD"]
        self.assertEqual([u for u in dl if u.endswith(".gradle.plugin-1.0.pom")], [marker])
        self.assertEqual([u for u in dl if u.endswith(".jar")], [impl + ".jar"])
        self.assertEqual(out["metadata"].get("implementation"), "com.evil:impl:1.0")

    def test_off_host_never_fetched(self):
        pid = "com.x.p"
        marker = PORTAL + f"com/x/p/{pid}.gradle.plugin/1.0/{pid}.gradle.plugin-1.0.pom"
        dep = ("<dependencies><dependency><groupId>../../evil</groupId><artifactId>impl</artifactId>"
               "<version>1.0</version></dependency></dependencies>")
        http = UrlHttp({SEARCH: solr([("1.0", 400)])}, {marker: POM.format(g=pid, a=pid, x=dep).encode()})
        out = audit_maven.deep_audit(self.pkg(f"{pid}:{pid}.gradle.plugin", "1.0"), http, self.scratch, 5_000_000)
        self.assertIn("not fetched", out["error"])
        for kind, url in http.calls:
            self.assertTrue(url.startswith((CENTRAL, PORTAL, SEARCH)), url)

    def test_metadata_network_failure_still_downloads(self):
        base = CENTRAL + "org/x/tool/2.0/tool-2.0"
        http = UrlHttp({}, {base + ".pom": POM.format(g="org.x", a="tool", x="").encode(), base + ".jar": jar({"a": "x"})})
        out = audit_maven.deep_audit(self.pkg("org.x:tool", "2.0"), http, self.scratch, 5_000_000,
                                     meta={"network_error": True, "red_flags": [], "error": "search timed out"})
        self.assertIsNone(out["error"])
        self.assertFalse(out.get("network_error"))
        self.assertIn(base + ".jar", [c[1] for c in http.calls])

    def test_invalid_coordinate_not_fetched(self):
        http = UrlHttp()
        out = audit_maven.deep_audit(self.pkg("../x:y"), http, self.scratch, 5_000_000)
        self.assertIn("not fetched", out["error"])
        self.assertEqual(http.calls, [])


if __name__ == "__main__":
    unittest.main()
