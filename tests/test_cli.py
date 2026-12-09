import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from envdiff.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, content: str) -> str:
        p = self.dir / name
        p.write_text(content, encoding="utf-8")
        return str(p)

    def test_check_strict_vs_non_strict(self):
        f = self.write("warn.dotenv", "APP_ENV=dev\nlower_key=1\n")
        code, out, _ = run_cli(["check", f, "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("LOWERCASE_KEY", out)

        code_strict, _, _ = run_cli(["check", f, "--strict", "--no-color"])
        self.assertEqual(code_strict, 1)

    def test_diff_strict_and_json(self):
        a = self.write("base.dotenv", "A=1\nB=2\n")
        b = self.write("target.dotenv", "A=1\nB=9\nC=3\n")
        code, out, _ = run_cli(["diff", a, b, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["diff"]["summary"]["added"], 1)
        self.assertEqual(data["diff"]["summary"]["changed"], 1)

        code_strict, _, _ = run_cli(["diff", a, b, "--strict", "--no-color"])
        self.assertEqual(code_strict, 1)

        c = self.write("same_keys.dotenv", "A=10\nB=20\n")
        code_keys, _, _ = run_cli(["diff", a, c, "--keys-only", "--strict", "--no-color"])
        self.assertEqual(code_keys, 0)

    def test_scan_high_vs_medium_strict(self):
        med = self.write("med.dotenv", "JWT_SECRET=x9K2mP7qR4vT8wY1zB5nC3fH6jL0sD2a\n")
        code_med, out_med, _ = run_cli(["scan", med, "--no-color"])
        self.assertEqual(code_med, 0)
        self.assertIn("SUSPICIOUS_HIGH_ENTROPY_SECRET", out_med)

        code_med_strict, _, _ = run_cli(["scan", med, "--strict", "--no-color"])
        self.assertEqual(code_med_strict, 1)

        high = self.write("high.dotenv", "AWS_ID=" + "AKIA" + "IOSFODNN7EXAMPLE\n")
        code_high, out_high, _ = run_cli(["scan", high, "--no-color"])
        self.assertEqual(code_high, 1)
        self.assertIn("AWS_ACCESS_KEY_ID", out_high)

    def test_audit_and_missing_file(self):
        base = self.write("tpl.dotenv", "APP_ENV=dev\nPORT=8080\n")
        clean = self.write("ok.dotenv", "APP_ENV=prod\nPORT=9000\n")
        code_ok, out_ok, _ = run_cli(
            ["audit", clean, "--compare", base, "--keys-only", "--strict", "--no-color"]
        )
        self.assertEqual(code_ok, 0)
        self.assertIn("CLEAN", out_ok)

        code_missing, _, err = run_cli(["check", str(self.dir / "does_not_exist")])
        self.assertEqual(code_missing, 2)
        self.assertIn("error reading", err)


if __name__ == "__main__":
    unittest.main()
