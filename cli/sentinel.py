#!/usr/bin/env python3
"""IFF Sentinel: attacks your own login server the way a real attacker would and reports what gets through.

    python cli/sentinel.py demo                                 try it on the demo server
    python cli/sentinel.py run --target-config my_target.toml   test a server that is already running
    python cli/sentinel.py compare --repo ../my-app --before v1 --after main --run-cmd "node server.js" \\
                                   --target-config my_target.toml

Exit code: 0 all checks passed, 1 at least one failed, 2 something could not be checked.
"""

import argparse
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "probe-engine"
WINDOWS = os.name == "nt"


class Problem(Exception):
    """Something the user has to fix. Shown without a stack trace."""


def build_engine():
    exe = ENGINE / "target" / "release" / ("probe-engine.exe" if WINDOWS else "probe-engine")
    if shutil.which("cargo"):
        build = ["cargo", "build", "--release", "--locked", "--quiet", "--manifest-path", str(ENGINE / "Cargo.toml")]
        if subprocess.run(build).returncode:
            raise Problem("The probe engine could not be built. See the message from cargo above.")
    elif not exe.exists():
        raise Problem("Rust is needed to build the probe engine. Install it from https://rustup.rs and try again.")
    return exe


def test_target(engine, args, config, out, source=".", git_ref=None):
    """Runs the checks and writes probe_results.json and report.json. Returns the engine's exit code."""
    out.mkdir(parents=True, exist_ok=True)
    results = out / "probe_results.json"
    results.unlink(missing_ok=True)  # an old file must never look like the new result
    command = [engine, "--config", config, "--out", results]
    if getattr(args, "category", None):
        command += ["--category", args.category]
    if getattr(args, "allow_remote", False):
        command.append("--allow-remote")
    if git_ref:
        command += ["--git-ref", git_ref]
    code = subprocess.run([str(part) for part in command]).returncode
    if code not in (0, 1, 2) or not results.exists():
        raise Problem("The checks did not run. See the message above.")

    print("\nWriting the report")
    analyze = [sys.executable, ROOT / "analysis-layer" / "analyze.py", "--probes", results, "--out", out / "report.json"]
    analyze += ["--source", source, "--model", args.model, "--endpoint", args.endpoint]
    if args.snippets:
        analyze += ["--snippets", args.snippets]
    if args.no_ai:
        analyze.append("--no-ai")
    if subprocess.run([str(part) for part in analyze]).returncode:
        raise Problem("The report could not be written. See the message above.")
    return code


# --- Starting and stopping a server ---


def target_address(config):
    """Host and port of the first address in the target file."""
    sections = tomllib.loads(Path(config).read_text(encoding="utf-8")).values()
    urls = [v for s in sections for v in s.values() if isinstance(v, str) and v.startswith(("http://", "https://"))]
    if not urls:
        raise Problem(f"There is no address in {config}")
    parts = urlsplit(urls[0])
    if parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise Problem(f"{urls[0]} is not on this computer, so Sentinel cannot start it here.")
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def is_open(address):
    try:
        socket.create_connection(address, timeout=1).close()
        return True
    except OSError:
        return False


def split_command(text):
    parts = shlex.split(text, posix=not WINDOWS)
    if WINDOWS:
        parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] == '"' else p for p in parts]
    if not parts:
        raise Problem("The command is empty.")
    if parts[0] in ("python", "python3"):
        parts[0] = sys.executable
    program = shutil.which(parts[0])
    if not program:
        raise Problem(f"Program not found: {parts[0]}")
    return [program, *parts[1:]]


@contextmanager
def running_server(command, address, cwd, wait=30):
    """Starts a server, waits until it answers, and always stops it and everything it started."""
    if is_open(address):
        raise Problem(f"Port {address[1]} is already used by another program. Close it or choose another port.")
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
    process = subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL, **group)
    try:
        end = time.monotonic() + wait
        while not is_open(address):
            if process.poll() is not None:
                raise Problem(f"The server stopped with code {process.returncode}: {' '.join(command)}")
            if time.monotonic() > end:
                raise Problem(f"The server did not open port {address[1]} in {wait} seconds.")
            time.sleep(0.2)
        yield
    finally:
        if WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True)
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait(timeout=10)


# --- Commands ---


def run(args):
    code = test_target(build_engine(), args, Path(args.target_config), Path(args.out_dir), args.source)
    print(f"\nTo see it as a picture, open {ROOT / 'visualizer' / 'index.html'} and load {Path(args.out_dir) / 'report.json'}")
    return code


def demo(args):
    engine = build_engine()
    demo_dir = ROOT / "demo"
    config = demo_dir / "demo_target.toml"
    args.snippets = demo_dir / "snippet_map.json"
    out = demo_dir if args.save else Path(args.out_dir)
    codes = []
    for mode in ("before", "after"):
        print(f"\n=== Demo server, {'with 10 security holes' if mode == 'before' else 'with the holes closed'} ===\n")
        with running_server([sys.executable, str(demo_dir / "demo_server.py"), "--mode", mode], target_address(config), ROOT):
            codes.append(test_target(engine, args, config, out / mode, ROOT, f"demo-{mode}"))
    if args.save:
        reports = {mode: json.loads((out / mode / "report.json").read_text(encoding="utf-8")) for mode in ("before", "after")}
        data = json.dumps(reports, indent=1).replace("<", "\\u003c")
        (ROOT / "visualizer" / "demo-data.js").write_text(
            "// Made by: python cli/sentinel.py demo --save\n" + f"window.DEMO_REPORTS = {data};\n",
            encoding="utf-8",
            newline="\n",
        )
    print(f"\nReports: {out / 'before'} and {out / 'after'}")
    if codes == [1, 0]:
        print("As expected: the checks found the holes, and passed when the holes were closed.")
        return 0
    print("The demo did not give the expected result.")
    return 2


def git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise Problem(f"git {args[0]}: {result.stderr.strip()}")
    return result.stdout.strip()


def find_commit(repo, ref):
    try:
        return git(repo, "rev-parse", "--short=12", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    except Problem:
        raise Problem(f"There is no commit, branch or tag called {ref} in {repo}") from None


def compare(args):
    repo = Path(args.repo).resolve()
    if not (repo / ".git").exists():
        raise Problem(f"{repo} is not a git repository.")
    config = Path(args.target_config).resolve()
    address = target_address(config)
    # Find both commits first, so a typo does not cost a full run.
    commits = [("before", find_commit(repo, args.before)), ("after", find_commit(repo, args.after))]
    engine = build_engine()
    codes = []
    for name, commit in commits:
        print(f"\n=== {name}: {commit} {git(repo, 'log', '-1', '--format=%s', commit)} ===\n")
        # A separate copy of the code. The branch and the open changes in the repository stay as they are.
        folder = Path(tempfile.mkdtemp(prefix="iff-sentinel-"))
        copy = folder / "code"
        try:
            git(repo, "worktree", "add", "--detach", str(copy), commit)
            if args.setup_cmd and subprocess.run(split_command(args.setup_cmd), cwd=copy).returncode:
                raise Problem(f"The setup command failed: {args.setup_cmd}")
            with running_server(split_command(args.run_cmd), address, copy):
                codes.append(test_target(engine, args, config, Path(args.out_dir) / name, copy, commit))
        finally:
            subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(copy)], capture_output=True)
            shutil.rmtree(folder, ignore_errors=True)
            subprocess.run(["git", "-C", str(repo), "worktree", "prune"], capture_output=True)
    print(f"\nReports: {Path(args.out_dir) / 'before'} and {Path(args.out_dir) / 'after'}")
    return codes[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--out-dir", default="run-output")
    shared.add_argument("--model", default="qwen2.5-coder:7b", help="name of the model in Ollama")
    shared.add_argument("--endpoint", default="http://127.0.0.1:11434/v1/chat/completions", help="must be on this computer")
    shared.add_argument("--no-ai", action="store_true", help="use only the built-in explanations")

    target = argparse.ArgumentParser(add_help=False)
    target.add_argument("--target-config", required=True, help="see docs/CONFIG.md")
    target.add_argument("--snippets", help="file that says which code belongs to which check, see docs/CONFIG.md")
    target.add_argument("--category", choices=["oauth", "api_key", "session"])

    one = commands.add_parser("demo", parents=[shared], help="test the demo server, with and without its holes")
    one.add_argument("--save", action="store_true", help="update the example reports in this repository")
    one.set_defaults(action=demo)

    one = commands.add_parser("run", parents=[shared, target], help="test a server that is already running")
    one.add_argument("--source", default=".", help="folder with the code of the server, for --snippets")
    one.add_argument("--allow-remote", action="store_true", help="allow a server that is not on this computer")
    one.set_defaults(action=run)

    one = commands.add_parser("compare", parents=[shared, target], help="test two commits of a git repository")
    one.add_argument("--repo", required=True)
    one.add_argument("--before", required=True, help="commit, branch or tag")
    one.add_argument("--after", required=True, help="commit, branch or tag")
    one.add_argument("--run-cmd", required=True, help='starts the server, for example "node server.js"')
    one.add_argument("--setup-cmd", help='runs first, for example "npm ci"')
    one.set_defaults(action=compare)

    args = parser.parse_args()
    try:
        return args.action(args)
    except (Problem, OSError, tomllib.TOMLDecodeError) as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)  # keep our lines in order with those of the programs we start
    sys.exit(main())
