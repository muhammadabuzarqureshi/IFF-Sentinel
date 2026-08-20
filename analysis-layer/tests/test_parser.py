import os
import sys
import unittest

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from parser import assemble_finding, build_fallback_finding, parse_finding_json, strip_markdown_fences


class TestParser(unittest.TestCase):
    def test_strip_markdown_fences(self):
        fenced_json = "```json\n{\"title\": \"Test\"}\n```"
        self.assertEqual(strip_markdown_fences(fenced_json), '{"title": "Test"}')

        fenced_plain = "```\n{\"title\": \"Test\"}\n```"
        self.assertEqual(strip_markdown_fences(fenced_plain), '{"title": "Test"}')

        raw = '  {"title": "Test"}  '
        self.assertEqual(strip_markdown_fences(raw), '{"title": "Test"}')

    def test_parse_finding_json_valid(self):
        raw = '{"title": "PKCE Stripping Bypass", "explanation": "Exploitable via interception.", "recommendation": "Enforce code_verifier."}'
        parsed, err = parse_finding_json(raw)
        self.assertIsNone(err)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["title"], "PKCE Stripping Bypass")
        self.assertEqual(parsed["explanation"], "Exploitable via interception.")
        self.assertEqual(parsed["recommendation"], "Enforce code_verifier.")

    def test_parse_finding_json_malformed(self):
        malformed = "Here is the finding: {not valid json}"
        parsed, err = parse_finding_json(malformed)
        self.assertIsNone(parsed)
        self.assertIsNotNone(err)

    def test_parse_finding_json_missing_fields(self):
        incomplete = '{"title": "Some Title"}'
        parsed, err = parse_finding_json(incomplete)
        self.assertIsNone(parsed)
        self.assertIn("explanation", err)

    def test_build_fallback_finding_with_snippet(self):
        probe = {
            "id": "oauth_pkce_stripping",
            "severity": "HIGH",
            "actual_behavior": "Token endpoint permitted PKCE bypass",
        }
        snippet = {
            "file": "auth/token.py",
            "line_range": [10, 20],
            "snippet": "if not code_verifier: pass",
        }
        fallback = build_fallback_finding(probe, snippet)
        self.assertEqual(fallback["probe_id"], "oauth_pkce_stripping")
        self.assertEqual(fallback["severity"], "HIGH")
        self.assertEqual(fallback["generated_by"], "fallback-template")
        self.assertIn("affected_code", fallback)
        self.assertEqual(fallback["affected_code"]["file"], "auth/token.py")

    def test_build_fallback_finding_without_snippet(self):
        probe = {
            "id": "oauth_pkce_stripping",
            "severity": "HIGH",
            "actual_behavior": "Token endpoint permitted PKCE bypass",
        }
        fallback = build_fallback_finding(probe, None)
        self.assertEqual(fallback["probe_id"], "oauth_pkce_stripping")
        self.assertEqual(fallback["generated_by"], "fallback-template")
        self.assertNotIn("affected_code", fallback)

    def test_assemble_finding_omits_absent_snippet(self):
        probe = {"id": "session_logout_invalidation", "severity": "HIGH"}
        model_content = {
            "title": "Session Replay Post-Logout",
            "explanation": "Session tokens remain valid after user logout.",
            "recommendation": "Revoke session in database/cache on logout.",
        }
        finding = assemble_finding(probe, model_content, None, generated_by="mock-fixture")
        self.assertEqual(finding["probe_id"], "session_logout_invalidation")
        self.assertEqual(finding["severity"], "HIGH")  # Deterministic copy from probe
        self.assertEqual(finding["generated_by"], "mock-fixture")
        self.assertNotIn("affected_code", finding)  # Must NOT be fabricated

    def test_parse_finding_json_escaped_newlines_and_unicode(self):
        long_exp = "Line 1: Issue detected.\\nLine 2: Attacker can exploit with unicode \u2713 and special chars <>&\\\".\\nLine 3: High impact."
        raw = f'{{"title": "Escaped Newline Test", "explanation": "{long_exp}", "recommendation": "Use \\"Strict\\" cookies."}}'
        parsed, err = parse_finding_json(raw)
        self.assertIsNone(err)
        self.assertIsNotNone(parsed)
        self.assertIn("unicode \u2713", parsed["explanation"])
        self.assertIn('"Strict"', parsed["recommendation"])

    def test_parse_finding_json_long_payload_stress(self):
        long_text = ("Detailed vulnerability analysis. " * 50).strip()  # ~1650 characters
        raw = f'{{"title": "Long Payload Test", "explanation": "{long_text}", "recommendation": "Comprehensive fix guidance."}}'
        parsed, err = parse_finding_json(raw)
        self.assertIsNone(err)
        self.assertEqual(len(parsed["explanation"]), len(long_text))


if __name__ == "__main__":
    unittest.main()
