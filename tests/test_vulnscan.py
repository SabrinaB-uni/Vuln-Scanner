import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vulnscan import cli, dependencies, leaks, osv, tracker
from vulnscan.models import Package

# Built in pieces so that this file does not itself look like a leak.
AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"
LAN_IP = ".".join(["192", "168", "1", "50"])


class TempProject(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "project"
        self.root.mkdir()
        self.db = self.root.parent / "history.db"

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        return path

    def git(self, *args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
            cwd=self.root, check=True, capture_output=True,
        )


class DependencyTests(TempProject):
    def test_npm_tree_and_nested_versions(self):
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "1"}, "devDependencies": {"b": "2"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
            "node_modules/b": {"version": "2.0.0"},
            "node_modules/a/node_modules/b": {"version": "1.0.0", "dependencies": {"@s/c": "1"}},
            "node_modules/@s/c": {"version": "3.0.0"},
        }})
        found, warnings = dependencies.collect(self.root)
        paths = {(p.name, p.version): p.path for p in found}
        self.assertEqual(paths["b", "2.0.0"], ("b@2.0.0",))
        self.assertEqual(paths["b", "1.0.0"], ("a@1.0.0", "b@1.0.0"))
        self.assertEqual(paths["@s/c", "3.0.0"], ("a@1.0.0", "b@1.0.0", "@s/c@3.0.0"))
        self.assertEqual(warnings, [])

    def test_npm_v1(self):
        self.write("package.json", {"dependencies": {"a": "1"}})
        self.write("package-lock.json", {"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "requires": {"b": "1"}}, "b": {"version": "1.5.0"},
        }})
        found, _ = dependencies.collect(self.root)
        self.assertIn(("a@1.0.0", "b@1.5.0"), [p.path for p in found])

    def test_npm_workspace_link(self):
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"workspaces": ["packages/*"]},
            "packages/app": {"version": "1.0.0", "dependencies": {"x": "1"}},
            "node_modules/app": {"resolved": "packages/app", "link": True},
            "node_modules/x": {"version": "1.0.0"},
        }})
        found, _ = dependencies.collect(self.root)
        self.assertEqual([(p.name, p.path) for p in found], [("x", ("x@1.0.0",))])

    def test_requirements(self):
        self.write("requirements.txt", "-r base.txt\nFlask_Login[x]==0.5 ; python_version>'3'  # hi\nrequests>=2\n")
        self.write("base.txt", "django==3.2.0 \\\n    --hash=sha256:abc\n-r requirements.txt\n")
        found, warnings = dependencies.collect(self.root)
        self.assertEqual({(p.name, p.version) for p in found}, {("flask-login", "0.5"), ("django", "3.2.0")})
        self.assertEqual(len(warnings), 1)
        self.assertIn("requests", warnings[0])

    def test_poetry_and_uv(self):
        self.write("one/poetry.lock", '[[package]]\nname="A"\nversion="1"\n[package.dependencies]\nb="*"\n'
                                      '[[package]]\nname="b"\nversion="2"\n')
        self.write("two/uv.lock", '[[package]]\nname="me"\nversion="0"\nsource={virtual="."}\n'
                                  'dependencies=[{name="c"}]\n[[package]]\nname="c"\nversion="3"\n')
        found, _ = dependencies.collect(self.root)
        self.assertEqual({p.path for p in found}, {("a@1",), ("a", "b@2"), ("c@3",)})

    def test_gaps_are_reported(self):
        self.write("one/package.json", {})
        self.write("two/yarn.lock", "")
        self.write("three/package-lock.json", "{broken")
        _, warnings = dependencies.collect(self.root)
        self.assertEqual(len(warnings), 3)


GHSA = {
    "id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "Bad thing",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"ecosystem": "PyPI", "name": "Django"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.2.10"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "3.0"}, {"fixed": "3.0.3"}]},
    ]}],
}
PYSEC = {"id": "PYSEC-1", "aliases": ["CVE-2020-1"], "details": "Same thing"}


class OSVTests(unittest.TestCase):
    def test_cvss_scores(self):
        for vector, expected in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:4.0/AV:N", None),
        ]:
            self.assertEqual(osv.cvss3_score(vector), expected, vector)

    def test_batch_paging_merging_and_fix(self):
        calls = []

        def fake(path, body=None):
            calls.append((path, body))
            if path != "/querybatch":
                return {"/vulns/GHSA-1": GHSA, "/vulns/PYSEC-1": PYSEC}[path]
            if "page_token" in body["queries"][0]:
                return {"results": [{"vulns": [{"id": "PYSEC-1"}]}]}
            return {"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "t"}, {}]}

        packages = [Package("django", "3.0.0", "PyPI", "r.txt"), Package("ok", "1", "PyPI", "r.txt")]
        with mock.patch.object(osv, "_request", fake):
            findings = osv.find_vulnerabilities(packages)
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0].id, findings[0].severity), ("CVE-2020-1", "HIGH"))
        self.assertIn("3.0.3", findings[0].fix)

    def test_prerelease_sorts_before_release(self):
        self.assertLess(osv.version_key("1.0.0-beta.1"), osv.version_key("1.0.0"))
        self.assertLess(osv.version_key("1.9"), osv.version_key("1.10"))
        self.assertEqual(osv.version_key("1.0"), osv.version_key("1.0.0"))


class LeakTests(TempProject):
    def test_detection(self):
        for line, name, expected in [
            (f'key = "{AWS_KEY}"', "a.py", ["AWS access key"]),
            ('password = "' + 'hunter2hunter2"', "a.py", ["Hardcoded secret"]),
            ("DB_PASSWORD=" + "hunter2hunter2", ".env", ["Hardcoded secret"]),
            ("postgres://u:" + "pa55word@db/x", "a.py", ["Password in URL"]),
            (f"http://{LAN_IP}/api", "a.py", ["Internal address"]),
            ('password = "changeme123"', "a.py", []),
            ('api_key = os.environ["API_KEY"]', "a.py", []),
            ("allow 10.0.0.0/8 and 110.1.1.1", "a.conf", []),
            (f"{LAN_IP}  # vulnscan:ignore", "a.py", []),
        ]:
            self.assertEqual([h[0] for h in leaks.scan_line(line, name)], expected, line)

    def test_secret_is_redacted(self):
        self.write("a.py", f'key = "{AWS_KEY}"\n')
        self.assertNotIn(AWS_KEY, repr(leaks.scan_files(self.root)))

    def test_deleted_secret_found_in_history_but_ignored_file_skipped(self):
        self.git("init", "-q")
        self.write(".gitignore", ".env\n")
        self.write(".env", "API_TOKEN=" + "abcdefgh12345678\n")
        self.write("a.py", f'x = 1\nkey = "{AWS_KEY}"\n')
        self.git("add", ".")
        self.git("commit", "-qm", "one")
        self.write("a.py", "x = 1\n")
        self.git("commit", "-qam", "two")
        self.assertEqual(leaks.scan_files(self.root), [])
        found = leaks.scan_history(self.root)
        self.assertEqual([f.id for f in found], ["AWS access key"])
        self.assertTrue(found[0].location.startswith("a.py:2 (commit "))


class EndToEndTests(TempProject):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--db", str(self.db), *args])
        return code, out.getvalue()

    def test_new_then_fixed(self):
        self.write("a.py", f'key = "{AWS_KEY}"\n')
        code, text = self.run_cli("scan", str(self.root), "--skip-deps")
        self.assertEqual(code, 1)
        self.assertIn("NEW", text)
        code, text = self.run_cli("scan", str(self.root), "--skip-deps")
        self.assertNotIn("NEW", text)

        self.write("a.py", "x = 1\n")
        self.run_cli("scan", str(self.root), "--skip-deps", "--skip-secrets")
        self.assertIsNone(tracker.history(self.db, str(self.root))[0]["fixed_at"])
        code, text = self.run_cli("scan", str(self.root), "--skip-deps")
        self.assertEqual(code, 0)
        self.assertIn("Fixed since", text)

    def test_osv_failure_is_not_reported_as_clean(self):
        self.write("requirements.txt", "django==3.0.0\n")
        with mock.patch.object(osv, "_request", side_effect=osv.OSVError("offline")):
            code, text = self.run_cli("scan", str(self.root))
        self.assertEqual(code, 2)
        self.assertIn("incomplete", text)


if __name__ == "__main__":
    unittest.main()