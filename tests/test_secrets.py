import unittest
from envdiff.parser import parse_env_text
from envdiff.secrets import is_placeholder, scan_secrets


class TestSecrets(unittest.TestCase):
    def test_known_provider_patterns(self):
        aws_id = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        stripe = "sk_live_" + "51FakeKey0000000000000000"
        anth = "sk-ant-" + "api03-FakeSyntheticToken1234567890"
        text = (
            f"AWS_KEY={aws_id}\nGH_TOKEN={gh_tok}\nSTRIPE={stripe}\n"
            f"ANTH={anth}\n"
            "DB=postgresql://admin:Sup3rS3cret99!@db.example.com:5432/prod\n"
        )
        ids = {f.rule_id for f in scan_secrets(parse_env_text(text))}
        for expected in (
            "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "STRIPE_LIVE_KEY",
            "ANTHROPIC_API_KEY", "DATABASE_URL_CREDENTIALS",
        ):
            self.assertIn(expected, ids)
        self.assertNotIn("OPENAI_API_KEY", ids)

    def test_placeholders_do_not_trigger(self):
        text = (
            "STRIPE_API_KEY=<YOUR_STRIPE_KEY>\nJWT_SECRET=change_me\n"
            "API_TOKEN=your_token_here\nAPP_SECRET=${APP_SECRET}\n"
            "DB_URL=postgresql://user:changeme@localhost:5432/dev\n"
        )
        self.assertEqual(scan_secrets(parse_env_text(text)), [])
        self.assertTrue(is_placeholder("<REPLACE_ME>"))
        self.assertFalse(is_placeholder("x9K2mP7qR4vT8wY1zB5nC3fH6jL0sD2a"))

    def test_high_entropy_generic_secret(self):
        findings = scan_secrets(parse_env_text("SIGNING_SECRET=x9K2mP7qR4vT8wY1zB5nC3fH6jL0sD2a\n"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SUSPICIOUS_HIGH_ENTROPY_SECRET")
        self.assertEqual(findings[0].severity, "medium")


if __name__ == "__main__":
    unittest.main()
