import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from secretguard.cli import MAX_FILE, main, scan, scan_text


class SecretGuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "fixture.cfg"

    def text(self, value):
        self.file.write_text(value, encoding="utf-8")

    def test_config_findings_only_positions_classes(self):
        synthetic = "DEMO_ONLY_SYNTHETIC_VALUE"
        self.text(f"DB_PASSWORD={synthetic}\nCLIENT_SECRET={synthetic}\n\"api_key\": \"{synthetic}\",\nAPP_NAME=demo")
        report = scan(self.root, ["fixture.cfg"])
        self.assertEqual(report["finding_count"], 3)
        self.assertEqual(report["findings"], [
            {"input": 1, "line": 1, "kind": "password-assignment"},
            {"input": 1, "line": 2, "kind": "secret-assignment"},
            {"input": 1, "line": 3, "kind": "api-key-assignment"},
        ])
        self.assertNotIn(synthetic, json.dumps(report))
        self.assertNotIn("fixture.cfg", json.dumps(report))
        self.assertNotIn("DB_PASSWORD", json.dumps(report))

    def test_clean_placeholders_and_references(self):
        text = 'DB_PASSWORD=changeme\nAPI_KEY=${API_KEY}\nTOKEN=""\nSECRET=null\nPRIVATE_KEY=<insert>\nPASSWORD=\nACCESS_TOKEN=$ACCESS_TOKEN\nPASSWORD=# comment\nAPP_NAME=test'
        self.assertEqual(list(scan_text(text,1)), [])

    def test_private_key_marker_only(self):
        report = list(scan_text("-----BEGIN PRIVATE KEY-----\nSYNTHETIC_NON_KEY_BODY\n-----END PRIVATE KEY-----", 3))
        self.assertEqual(len(report), 1)
        self.assertEqual((report[0].input, report[0].line, report[0].kind), (3,1,"private-key-marker"))

    def test_unrelated_key(self):
        self.assertEqual(list(scan_text("PASSWORD_POLICY=strong\nTOKEN_EXPIRY=3600\n# API_KEY=comment",1)), [])

    def test_reject_absolute_traversal_and_backslash(self):
        for name in (str(self.file), "../fixture.cfg", "a/../fixture.cfg", "C:/data.txt", "a\\b"):
            with self.subTest(name=name):
                report = scan(self.root, [name])
                self.assertEqual(report["scanned"], 0)
                self.assertEqual(report["errors"], [{"input":1,"kind":"unsafe-path"}])

    def test_missing_directory_and_duplicate(self):
        self.text("APP_NAME=test")
        (self.root / "folder").mkdir()
        report = scan(self.root, ["missing.cfg", "folder", "fixture.cfg", "fixture.cfg"])
        self.assertEqual(report["scanned"], 1)
        self.assertEqual(report["errors"], [{"input":1,"kind":"unreadable-input"},
                                          {"input":2,"kind":"not-regular-file"},
                                          {"input":4,"kind":"duplicate-input"}])

    def test_symlink_rejected(self):
        self.text("APP_NAME=test")
        link = self.root / "link.cfg"
        try:
            link.symlink_to(self.file)
        except OSError:
            self.skipTest("symlink unavailable on this platform")
        self.assertEqual(scan(self.root, ["link.cfg"])["errors"], [{"input":1,"kind":"unsafe-path"}])

    def test_symlinked_directory_rejected(self):
        sub = self.root / "sub"
        sub.mkdir()
        (sub / "test.cfg").write_text("APP_NAME=example")
        link = self.root / "link"
        try:
            link.symlink_to(sub, target_is_directory=True)
        except OSError:
            self.skipTest("directory symlink unavailable")
        self.assertEqual(scan(self.root, ["link/test.cfg"])["errors"], [{"input":1,"kind":"unsafe-path"}])

    def test_limit_and_invalid_encoding(self):
        for data, kind in [(b"x"*(MAX_FILE+1),"input-too-large"), (b"\xff","unsupported-encoding"), (b"a\x00b","unsupported-encoding")]:
            self.file.write_bytes(data)
            self.assertEqual(scan(self.root, ["fixture.cfg"])["errors"], [{"input":1,"kind":kind}])

    def test_findings_cap(self):
        self.text("TOKEN=SYNTHETIC_EXAMPLE_NOT_REAL\n"*1001)
        report = scan(self.root, ["fixture.cfg"])
        self.assertEqual(report["finding_count"], 1001)
        self.assertEqual(len(report["findings"]), 1000)
        self.assertTrue(report["findings_truncated"])

    def run_cli(self, args):
        out, err = io.StringIO(),io.StringIO()
        with patch("secretguard.cli.Path.cwd", return_value=self.root), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes_and_json(self):
        self.text("APP_NAME=test")
        self.assertEqual(self.run_cli(["fixture.cfg"])[0],0)
        self.text("SECRET=SYNTHETIC_EXAMPLE_NOT_REAL")
        code,out,err=self.run_cli(["--json","fixture.cfg"])
        self.assertEqual(code,1)
        self.assertEqual(json.loads(out)["finding_count"],1)
        self.assertNotIn("SYNTHETIC",out+err)
        self.assertEqual(self.run_cli(["fixture.cfg","missing.cfg"])[0],2)

    def test_input_count_bound(self):
        self.assertEqual(self.run_cli(["fixture.cfg"]*51)[0],2)


if __name__ == "__main__":
    unittest.main()
