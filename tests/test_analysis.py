"""The report must repeat the engine's results exactly, whatever the AI model answers."""

import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import TCPServer
from textwrap import dedent

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis-layer"))

import analyze  # noqa: E402
from findings import KNOWLEDGE  # noqa: E402
from model import ModelError, check_local, read_answer  # noqa: E402

GOOD = json.dumps({"explanation": "It is open.", "recommendation": "Close it."})


def probe(probe_id, result):
    return {
        "id": probe_id,
        "result": result,
        "severity": "HIGH",
        "description": "d",
        "expected_behavior": "e",
        "actual_behavior": "it answered HTTP 200",
        "evidence": "x",
    }


def results(*probes):
    return {"run_id": "r", "target": "t", "git_ref": "g", "probes": list(probes)}


class FastServer(HTTPServer):
    def server_bind(self):
        TCPServer.server_bind(self)  # without the name lookup, which is slow on a Mac
        self.server_name, self.server_port = self.server_address[:2]


class FakeModel:
    """Answers like Ollama, with the given texts one after the other."""

    def __init__(self, *answers, status=200, headers=(), name="some-model:1b"):
        self.requests = requests = []
        answers = list(answers)

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                text = answers.pop(0) if answers else ""
                body = json.dumps({"model": name, "choices": [{"message": {"content": text}}]}).encode()
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = FastServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1/chat/completions"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


def run(data, **options):
    log = []
    return analyze.analyze(data, log=log.append, **options), "\n".join(log)


class Report(unittest.TestCase):
    def test_counts_and_results_come_from_the_engine(self):
        data = results(
            probe("session_fixation", "PASS"), probe("session_csrf_missing", "FAIL"), probe("api_key_rate_limiting", "ERROR")
        )
        report, _ = run(data, use_ai=False)
        self.assertEqual(report["summary"], {"total_probes": 3, "passed": 1, "failed": 1, "errors": 1})
        self.assertEqual([p["result"] for p in report["probes"]], ["PASS", "FAIL", "ERROR"])
        self.assertEqual([f["probe_id"] for f in report["findings"]], ["session_csrf_missing", "api_key_rate_limiting"])

    def test_a_check_that_did_not_finish_is_not_a_security_hole(self):
        with FakeModel(GOOD) as model:
            report, _ = run(results(probe("session_fixation", "ERROR")), endpoint=model.url)
        finding = report["findings"][0]
        self.assertIn("Could not check", finding["title"])
        self.assertIn("not a finding about your code", finding["explanation"])
        self.assertEqual(model.requests, [])

    def test_every_check_of_the_engine_has_a_text(self):
        source = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "probe-engine/src/probes").glob("*.rs"))
        for probe_id in KNOWLEDGE:
            self.assertIn(f'"{probe_id}"', source)
        self.assertEqual(len(KNOWLEDGE), 14)


class Model(unittest.TestCase):
    def test_uses_the_answer_and_the_real_model_name(self):
        with FakeModel(GOOD, name="C:\\models\\my-llama.gguf") as model:
            report, _ = run(results(probe("session_fixation", "FAIL")), endpoint=model.url, model="asked-for")
        finding = report["findings"][0]
        self.assertEqual(finding["ai"], {"model": "my-llama.gguf", "explanation": "It is open.", "recommendation": "Close it."})
        # The model can be wrong, so the built-in text is always there too, and the model gets to see the right fix.
        title, why, fix = KNOWLEDGE["session_fixation"]
        self.assertEqual((finding["title"], finding["explanation"], finding["recommendation"]), (title, why, fix))
        self.assertIn(fix, model.requests[0]["messages"][0]["content"])
        self.assertEqual(model.requests[0]["model"], "asked-for")

    def test_asks_again_once_after_a_bad_answer(self):
        with FakeModel("sorry", "```json\n" + GOOD + "\n```") as model:
            report, _ = run(results(probe("session_fixation", "FAIL")), endpoint=model.url)
        self.assertEqual(len(model.requests), 2)
        self.assertEqual(report["findings"][0]["ai"]["model"], "some-model:1b")

    def test_uses_built_in_text_when_the_model_is_no_help(self):
        for broken in (
            FakeModel("no", "no"),
            FakeModel(status=404),
            FakeModel(status=302, headers=[("Location", "http://example.com/")]),
        ):
            with broken as model:
                report, log = run(results(probe("session_fixation", "FAIL")), endpoint=model.url)
            self.assertNotIn("ai", report["findings"][0])
            self.assertIn("could not explain", log)

    def test_asks_only_once_when_no_model_is_running(self):
        data = results(probe("session_fixation", "FAIL"), probe("session_csrf_missing", "FAIL"))
        report, log = run(data, endpoint="http://127.0.0.1:1/v1/chat/completions")
        self.assertEqual([f.get("ai") for f in report["findings"]], [None] * 2)
        self.assertEqual(log.count("No model is running"), 1)

    def test_only_a_model_on_this_computer(self):
        for good in ("http://127.0.0.1:1/v1", "http://localhost/v1", "http://[::1]:8080/v1"):
            check_local(good)
        for bad in (
            "http://127.0.0.1.evil.example/v1",
            "http://localhost.evil.example/",
            "http://127.0.0.1@evil.example/",
            "http://localhost:1@evil.example/",
            "https://api.example.com/v1",
            "file:///etc/passwd",
            "http://[bad",
            "http://localhost:port/",
            "",
        ):
            with self.assertRaises(ValueError, msg=bad):
                check_local(bad)

    def test_bad_answers(self):
        for bad in (
            "",
            "[]",
            "{",
            '{"explanation": "x"}',
            '{"explanation": 1, "recommendation": "x"}',
            '{"explanation": " ", "recommendation": "x"}',
        ):
            with self.assertRaises(ModelError, msg=bad):
                read_answer(bad)


class Snippets(unittest.TestCase):
    def test_every_demo_snippet_points_at_the_right_code(self):
        snippets = json.loads((ROOT / "demo/snippet_map.json").read_text(encoding="utf-8"))
        self.assertEqual(len(snippets), 10)
        for probe_id, entry in snippets.items():
            snippet = analyze.load_snippet(entry, ROOT)
            self.assertIn(f"# HOLE {probe_id}:", snippet["snippet"])
            lines = (ROOT / entry["file"]).read_text(encoding="utf-8").splitlines()
            first, last = snippet["line_range"]
            self.assertEqual(dedent("\n".join(lines[first - 1 : last])), snippet["snippet"])

    def test_cannot_read_files_outside_the_source_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "secret.txt").write_text("secret")
            (Path(folder) / "src").mkdir()
            for path in ("../secret.txt", str(Path(folder) / "secret.txt")):
                with self.assertRaises(ValueError):
                    analyze.load_snippet({"file": path, "find": "secret"}, Path(folder) / "src")

    def test_missing_code_is_left_out(self):
        snippets = {"session_fixation": {"file": "demo/demo_server.py", "find": "this text is not there"}}
        report, log = run(results(probe("session_fixation", "FAIL")), snippets=snippets, source=ROOT, use_ai=False)
        self.assertNotIn("affected_code", report["findings"][0])
        self.assertIn("No code for session_fixation", log)


class CommandLine(unittest.TestCase):
    def test_bad_input_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "results.json"
            path.write_text("[]")
            old, sys.argv = sys.argv, ["analyze.py", "--probes", str(path), "--out", str(Path(folder) / "out.json"), "--no-ai"]
            try:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(analyze.main(), 2)
            finally:
                sys.argv = old
            self.assertFalse((Path(folder) / "out.json").exists())


if __name__ == "__main__":
    unittest.main()
