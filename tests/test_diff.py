import unittest

from envdiff.diff import diff_env, mask_value
from envdiff.parser import parse_env_text


class TestDiff(unittest.TestCase):
    def test_diff_missing_added_changed_unchanged(self):
        base = parse_env_text("A=1\nB=2\nC=3\n", source="base")
        target = parse_env_text("A=1\nB=20\nD=4\n", source="target")
        d = diff_env(base, target)

        self.assertEqual([i.key for i in d.missing], ["C"])
        self.assertEqual([i.key for i in d.added], ["D"])
        self.assertEqual([i.key for i in d.changed], ["B"])
        self.assertEqual([i.key for i in d.unchanged], ["A"])
        self.assertTrue(d.has_differences(keys_only=False))
        self.assertTrue(d.has_differences(keys_only=True))

    def test_keys_only_ignores_changed_values(self):
        base = parse_env_text("A=1\nB=2\n", source="base")
        target = parse_env_text("A=1\nB=999\n", source="target")
        d = diff_env(base, target)
        self.assertTrue(d.has_differences(keys_only=False))
        self.assertFalse(d.has_differences(keys_only=True))

    def test_ignore_keys(self):
        base = parse_env_text("A=1\nIGNORED=foo\n", source="base")
        target = parse_env_text("A=1\n", source="target")
        d = diff_env(base, target, ignore_keys={"IGNORED"})
        self.assertFalse(d.has_differences())

    def test_mask_value(self):
        self.assertEqual(mask_value(""), '""')
        self.assertEqual(mask_value("abc"), "****")
        self.assertEqual(mask_value("secret12"), "s***2")
        self.assertIn("len=20", mask_value("a" * 20))


if __name__ == "__main__":
    unittest.main()
