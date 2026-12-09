import unittest

from envdiff.parser import parse_env_text


class TestParser(unittest.TestCase):
    def test_valid_entries_and_quotes(self):
        content = (
            "# Comment\n\n"
            "APP_ENV=production\n"
            'GREETING="hello\\nworld" # inline\n'
            "SINGLE='raw\\nvalue'\n"
            "export EXPORTED_VAR=42\n"
            "INLINE_COMMENT=abc123   # trailing\n"
        )
        res = parse_env_text(content, source="valid.dotenv")
        self.assertFalse(res.has_errors)
        self.assertFalse(res.has_warnings)
        self.assertEqual(res.entries["APP_ENV"].value, "production")
        self.assertEqual(res.entries["GREETING"].value, "hello\nworld")
        self.assertEqual(res.entries["SINGLE"].value, "raw\\nvalue")
        self.assertTrue(res.entries["EXPORTED_VAR"].exported)
        self.assertEqual(res.entries["INLINE_COMMENT"].value, "abc123")

    def test_syntax_errors(self):
        content = (
            "NOT_AN_ASSIGNMENT\n=missing_key\n123BAD=val\n"
            'UNCLOSED="abc\nSINGLE_BAD=\'xyz\' trailing\n'
        )
        res = parse_env_text(content)
        codes = [i.code for i in res.errors]
        for expected in (
            "SYNTAX_NO_EQUALS", "INVALID_KEY_EMPTY", "INVALID_KEY_FORMAT",
            "UNCLOSED_QUOTE", "TRAILING_CHARACTERS",
        ):
            self.assertIn(expected, codes)

    def test_warnings_and_bom(self):
        content = "\ufeffFOO = bar\nlower_key=1\nDUP=first\nDUP=second\nEMPTY=\nSP=a b\n"
        res = parse_env_text(content)
        self.assertFalse(res.has_errors)
        codes = [i.code for i in res.warnings]
        for expected in (
            "SPACES_AROUND_EQUALS", "LOWERCASE_KEY", "DUPLICATE_KEY",
            "EMPTY_VALUE", "UNQUOTED_WHITESPACE",
        ):
            self.assertIn(expected, codes)
        self.assertEqual(res.entries["DUP"].value, "second")


if __name__ == "__main__":
    unittest.main()
