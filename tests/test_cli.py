"""Runs the real command line against real servers on this computer."""

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "cli" / "sentinel.py"


def sentinel(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True, text=True, encoding="utf-8")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def is_open(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


class Cli(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.port = free_port()
        config = (ROOT / "demo/demo_target.toml").read_text(encoding="utf-8").replace(":8085", f":{self.port}")
        self.config = self.folder / "target.toml"
        self.config.write_text(config, encoding="utf-8")

    def git(self, *args):
        command = [
            "git",
            "-C",
            str(self.repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ]
        return subprocess.run([*command, *args], check=True, capture_output=True, text=True).stdout.strip()

    def make_repo(self):
        """A repository where the first commit has the holes and the second one closes them."""
        self.repo = self.folder / "my repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        server = (ROOT / "demo/demo_server.py").read_text(encoding="utf-8")
        (self.repo / "server.py").write_text(server, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "with holes")
        (self.repo / "server.py").write_text(server.replace('default="before"', 'default="after"'), encoding="utf-8")
        self.git("commit", "-qam", "holes closed")
        (self.repo / "server.py").write_text("work in progress", encoding="utf-8")

    def compare(self, *extra, before="main~1", run_cmd=None):
        run_cmd = run_cmd or f"python server.py --port {self.port}"
        return sentinel(
            "compare", "--repo", self.repo, f"--before={before}", "--after=main", "--run-cmd", run_cmd,
            "--target-config", self.config, "--out-dir", self.folder / "out", "--no-ai", *extra,
        )  # fmt: skip

    def test_compare_two_commits(self):
        self.make_repo()
        snippets = self.folder / "snippets.json"
        snippets.write_text('{"session_logout_invalidation": {"file": "server.py", "find": "def logout(", "lines": 5}}')
        done = self.compare("--snippets", snippets)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

        before, after = (
            json.loads((self.folder / "out" / n / "report.json").read_text(encoding="utf-8")) for n in ("before", "after")
        )
        self.assertEqual((before["summary"]["passed"], before["summary"]["failed"]), (4, 10))
        self.assertEqual(after["summary"]["passed"], 14)
        self.assertTrue(self.git("rev-parse", "main").startswith(after["git_ref"]))
        logout = next(f for f in before["findings"] if f["probe_id"] == "session_logout_invalidation")
        self.assertIn("def logout", logout["affected_code"]["snippet"])

        # The user's repository is exactly as it was, and nothing is left running.
        self.assertEqual((self.repo / "server.py").read_text(), "work in progress")
        self.assertEqual(self.git("branch", "--show-current"), "main")
        self.assertEqual(len(self.git("worktree", "list").splitlines()), 1)
        self.assertFalse(is_open(self.port))

    def test_compare_problems(self):
        self.make_repo()
        for done, text in (
            (self.compare(before="no-such-commit"), "no commit, branch or tag called no-such-commit"),
            (self.compare(before="--help"), "called --help"),
            (self.compare(run_cmd="python missing.py"), "The server stopped with code"),
            (self.compare(run_cmd="no-such-program"), "Program not found"),
        ):
            self.assertEqual(done.returncode, 2, done.stdout)
            self.assertIn(text, done.stderr)
        self.assertEqual(len(self.git("worktree", "list").splitlines()), 1)

    def test_a_busy_port_is_an_error_and_the_other_program_keeps_running(self):
        self.make_repo()
        with socket.create_server(("127.0.0.1", self.port)):
            done = self.compare()
            self.assertTrue(is_open(self.port))
        self.assertEqual(done.returncode, 2)
        self.assertIn("already used by another program", done.stderr)

    def test_run_with_no_server(self):
        done = sentinel("run", "--target-config", self.config, "--out-dir", self.folder / "out", "--no-ai")
        self.assertEqual(done.returncode, 2, done.stdout)
        summary = json.loads((self.folder / "out/report.json").read_text(encoding="utf-8"))["summary"]
        self.assertEqual(summary, {"total_probes": 14, "passed": 0, "failed": 0, "errors": 14})

    def test_run_refuses_a_server_on_the_internet(self):
        self.config.write_text(self.config.read_text().replace(f"http://127.0.0.1:{self.port}", "https://example.com"))
        done = sentinel("run", "--target-config", self.config, "--out-dir", self.folder / "out", "--no-ai")
        self.assertEqual(done.returncode, 2)
        self.assertIn("--allow-remote", done.stderr)
        self.assertFalse((self.folder / "out/report.json").exists())


if __name__ == "__main__":
    unittest.main()
