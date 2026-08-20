import json
import os
import socket
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from analyze import run_analysis


class TestAnalyze(unittest.TestCase):
    def setUp(self):
        self.sample_probes = {
            "run_id": "test-run-12345",
            "target": "http://127.0.0.1:8080",
            "git_ref": "commit_sha_abc",
            "timestamp": "2026-08-18T12:00:00Z",
            "probes": [
                {
                    "id": "oauth_state_replay",
                    "category": "oauth",
                    "description": "Check if server rejects reused OAuth state",
                    "result": "PASS",
                    "severity": "HIGH",
                    "actual_behavior": "Server rejected replayed callback",
                },
                {
                    "id": "oauth_pkce_stripping",
                    "category": "oauth",
                    "description": "Check if token endpoint enforces PKCE",
                    "result": "FAIL",
                    "severity": "HIGH",
                    "actual_behavior": "Token endpoint permitted PKCE bypass",
                },
                {
                    "id": "api_key_rate_limiting",
                    "category": "api_key",
                    "description": "Check rate limiting",
                    "result": "ERROR",
                    "severity": "MEDIUM",
                    "actual_behavior": "Target endpoint unreachable",
                },
            ],
        }

        self.sample_snippets = {
            "oauth_pkce_stripping": {
                "file": "src/oauth/token.rs",
                "line_range": [42, 58],
                "snippet": "if code_verifier.is_none() { /* allow */ }",
            }
        }

    def test_end_to_end_analysis_contract_compliance(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            probes_file = os.path.join(tmpdir, "probes.json")
            snippets_file = os.path.join(tmpdir, "snippets.json")
            report_file = os.path.join(tmpdir, "report.json")

            with open(probes_file, "w") as f:
                json.dump(self.sample_probes, f)
            with open(snippets_file, "w") as f:
                json.dump(self.sample_snippets, f)

            def mock_gen(prompt: str) -> str:
                return json.dumps({
                    "title": "PKCE Stripping Vulnerability",
                    "explanation": "An attacker can intercept authorization codes and exchange them without proof of key ownership.",
                    "recommendation": "Require S256 code_verifier validation on all authorization code exchanges.",
                })

            report = run_analysis(
                probes_path=probes_file,
                snippets_path=snippets_file,
                out_path=report_file,
                mock_generator=mock_gen,
            )

            # Contract 2 checks
            self.assertEqual(report["run_id"], "test-run-12345")
            self.assertEqual(report["target"], "http://127.0.0.1:8080")
            self.assertEqual(report["git_ref"], "commit_sha_abc")
            self.assertEqual(report["summary"]["total_probes"], 3)
            self.assertEqual(report["summary"]["passed"], 1)
            self.assertEqual(report["summary"]["failed"], 1)
            self.assertEqual(report["summary"]["errors"], 1)

            # Only FAIL and ERROR produce findings (2 findings)
            self.assertEqual(len(report["findings"]), 2)

            pkce_finding = next(f for f in report["findings"] if f["probe_id"] == "oauth_pkce_stripping")
            self.assertEqual(pkce_finding["severity"], "HIGH")
            self.assertEqual(pkce_finding["generated_by"], "mock-fixture")
            self.assertIn("affected_code", pkce_finding)
            self.assertEqual(pkce_finding["affected_code"]["file"], "src/oauth/token.rs")

            error_finding = next(f for f in report["findings"] if f["probe_id"] == "api_key_rate_limiting")
            self.assertEqual(error_finding["severity"], "MEDIUM")
            self.assertEqual(error_finding["generated_by"], "mock-fixture")
            self.assertNotIn("affected_code", error_finding)

    def test_retry_on_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            probes_file = os.path.join(tmpdir, "probes.json")
            report_file = os.path.join(tmpdir, "report.json")

            with open(probes_file, "w") as f:
                json.dump(self.sample_probes, f)

            attempts = 0

            def flaky_mock_gen(prompt: str) -> str:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    return "Here is my analysis: not valid json"
                return json.dumps({
                    "title": "Recovered Finding",
                    "explanation": "Recovered on retry.",
                    "recommendation": "Fixed cleanly.",
                    "generated_by": "mock-fixture"
                })

            report = run_analysis(
                probes_path=probes_file,
                snippets_path=None,
                out_path=report_file,
                mock_generator=flaky_mock_gen,
            )

            # Finding should be cleanly recovered without fallback
            pkce_finding = next(f for f in report["findings"] if f["probe_id"] == "oauth_pkce_stripping")
            self.assertEqual(pkce_finding["title"], "Recovered Finding")
            self.assertEqual(pkce_finding["generated_by"], "mock-fixture")

    def test_guaranteed_fallback_when_model_corrupted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            probes_file = os.path.join(tmpdir, "probes.json")
            report_file = os.path.join(tmpdir, "report.json")

            with open(probes_file, "w") as f:
                json.dump(self.sample_probes, f)

            def bad_mock_gen(prompt: str) -> str:
                return "Totally corrupted garbage output that never parses"

            report = run_analysis(
                probes_path=probes_file,
                snippets_path=None,
                out_path=report_file,
                mock_generator=bad_mock_gen,
            )

            # Both findings should still exist via guaranteed fallback
            self.assertEqual(len(report["findings"]), 2)
            pkce_finding = next(f for f in report["findings"] if f["probe_id"] == "oauth_pkce_stripping")
            self.assertEqual(pkce_finding["severity"], "HIGH")
            self.assertEqual(pkce_finding["generated_by"], "fallback-template")
            self.assertEqual(pkce_finding["title"], "PKCE Code Verifier Stripping Bypass")
            self.assertIn("PKCE code_verifier", pkce_finding["explanation"])

    def test_offline_socket_isolation(self):
        """Offline verification: monkeypatch socket to ensure any non-loopback outbound connection is blocked."""
        orig_connect = socket.socket.connect

        def guarded_connect(sock_self, address):
            host, _port = address[0], address[1]
            if host not in ("127.0.0.1", "localhost", "::1"):
                raise RuntimeError(f"Offline security violation: Attempted outbound network connection to {host}")
            return orig_connect(sock_self, address)

        socket.socket.connect = guarded_connect
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                probes_file = os.path.join(tmpdir, "probes.json")
                report_file = os.path.join(tmpdir, "report.json")

                with open(probes_file, "w") as f:
                    json.dump(self.sample_probes, f)

                def mock_gen(prompt: str) -> str:
                    return json.dumps({
                        "title": "Offline Tested Title",
                        "explanation": "Offline execution confirmed.",
                        "recommendation": "Keep all models local.",
                    })

                report = run_analysis(
                    probes_path=probes_file,
                    snippets_path=None,
                    out_path=report_file,
                    mock_generator=mock_gen,
                )
                self.assertEqual(len(report["findings"]), 2)
        finally:
            socket.socket.connect = orig_connect

    def test_real_local_model_runner_http_invocation(self):
        """Tests LocalModelRunner over real HTTP loopback socket with local_model_server."""
        import threading
        from http.server import HTTPServer
        from local_model_server import ModelServerHandler
        from model_runner import LocalModelRunner

        test_port = 8099
        server = HTTPServer(("127.0.0.1", test_port), ModelServerHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        try:
            runner = LocalModelRunner(endpoint=f"http://127.0.0.1:{test_port}/v1/chat/completions")
            prompt = 'Probe result:\n{\n  "id": "oauth_pkce_stripping",\n  "actual_behavior": "Token endpoint permitted PKCE bypass"\n}\n'
            raw_response = runner.generate(prompt)

            self.assertIn("PKCE Downgrade and Code Verifier Stripping Bypass", raw_response)
            self.assertIn("recommendation", raw_response)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
