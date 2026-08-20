#!/usr/bin/env python3
"""IFF Sentinel — Generic Git Repository Target Runner & Verification CLI.

Automates end-to-end testing against any arbitrary Git repository:
1. Checks out pre-fix commit (Before) and post-fix commit (After) in turn.
2. Extracts authentic Git commit SHAs using `git rev-parse HEAD`.
3. Launches the target application process.
4. Executes the native Rust Probe Engine (`probe-engine.exe`).
5. Executes the Offline AI Analysis Layer with local neural model inference.
6. Generates paired Contract 1 (`probe_results.json`) and Contract 2 (`report.json`) with authentic Git SHAs.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PROBE_ENGINE_EXE = os.path.join(ROOT_DIR, "probe-engine", "target", "release", "probe-engine.exe")
if not os.path.exists(PROBE_ENGINE_EXE):
    PROBE_ENGINE_EXE = os.path.join(ROOT_DIR, "probe-engine", "target", "debug", "probe-engine.exe")

ANALYZE_SCRIPT = os.path.join(ROOT_DIR, "analysis-layer", "analyze.py")


def run_cmd(cmd, cwd=None, capture=True):
    """Run a shell command and return stdout."""
    res = subprocess.run(cmd, cwd=cwd, shell=True, capture_output=capture, text=True)
    if res.returncode != 0:
        err = res.stderr.strip() if res.stderr else res.stdout.strip()
        raise RuntimeError(f"Command failed: {cmd}\nError: {err}")
    return res.stdout.strip() if res.stdout else ""


def get_git_commit_sha(repo_dir, ref="HEAD"):
    """Get the full 40-char SHA of a git ref in the target repository."""
    return run_cmd(f"git rev-parse {ref}", cwd=repo_dir)


def get_git_short_sha(repo_dir, ref="HEAD"):
    """Get the short SHA of a git ref."""
    return run_cmd(f"git rev-parse --short {ref}", cwd=repo_dir)


def wait_for_port(port, host="127.0.0.1", timeout=15):
    """Poll until target port is responding or timeout."""
    start = time.time()
    url = f"http://{host}:{port}/health"
    fallback_url = f"http://{host}:{port}/"
    while time.time() - start < timeout:
        for u in (url, fallback_url):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "Sentinel-HealthCheck"})
                with urllib.request.urlopen(req, timeout=1) as resp:
                    return True
            except urllib.error.HTTPError:
                # HTTP status returned (401, 404, etc.) means server is listening!
                return True
            except Exception:
                pass
        time.sleep(0.5)
    return False


def run_pipeline_for_ref(repo_dir, git_ref, run_cmd_str, port, target_config, snippet_map, out_dir, model_endpoint):
    """Checkout a git ref, start server, run probe engine & AI layer, and collect results."""
    print(f"\n========================================================")
    print(f" Checking out target ref: {git_ref}")
    print(f"========================================================")

    # 1. Checkout git ref
    run_cmd(f"git checkout {git_ref}", cwd=repo_dir)
    full_sha = get_git_commit_sha(repo_dir)
    short_sha = get_git_short_sha(repo_dir)
    commit_msg = run_cmd("git log -1 --pretty=%B", cwd=repo_dir).splitlines()[0]

    print(f"Authentic Git Ref : {full_sha} ({short_sha})")
    print(f"Commit Message    : {commit_msg}")

    os.makedirs(out_dir, exist_ok=True)
    probe_out = os.path.join(out_dir, "probe_results.json")
    report_out = os.path.join(out_dir, "report.json")

    # 2. Launch target server process
    print(f"\n[1/3] Launching target application ({run_cmd_str})...")
    # Kill any existing process on this port
    subprocess.run(f'powershell -Command "Get-NetTCPConnection -LocalPort {port} -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }}"', shell=True)
    time.sleep(1)

    server_proc = subprocess.Popen(run_cmd_str, cwd=repo_dir, shell=True)

    try:
        if not wait_for_port(port, timeout=10):
            print(f"Warning: Port {port} did not respond to health check within 10s, proceeding anyway...")

        # 3. Execute Native Rust Probe Engine
        print(f"[2/3] Executing Rust Probe Engine against target on port {port}...")
        probe_cmd = [
            PROBE_ENGINE_EXE,
            "--config", target_config,
            "--out", probe_out
        ]
        res = subprocess.run(probe_cmd)
        if res.returncode != 0:
            print(f"Warning: Probe engine exited with code {res.returncode}")

        # Inject real authentic git SHA into Contract 1
        if os.path.exists(probe_out):
            with open(probe_out, "r", encoding="utf-8") as f:
                pdata = json.load(f)
            pdata["git_ref"] = short_sha
            with open(probe_out, "w", encoding="utf-8") as f:
                json.dump(pdata, f, indent=2)

        # 4. Execute Offline AI Analysis Layer
        print(f"[3/3] Running AI Analysis Layer ({model_endpoint})...")
        analyze_cmd = [
            sys.executable, ANALYZE_SCRIPT,
            "--probes", probe_out,
            "--snippets", snippet_map,
            "--out", report_out,
            "--endpoint", model_endpoint
        ]
        res = subprocess.run(analyze_cmd)
        if res.returncode != 0:
            print(f"Warning: Analysis layer exited with code {res.returncode}")

        # Ensure authentic git SHA in Contract 2
        if os.path.exists(report_out):
            with open(report_out, "r", encoding="utf-8") as f:
                rdata = json.load(f)
            rdata["git_ref"] = short_sha
            with open(report_out, "w", encoding="utf-8") as f:
                json.dump(rdata, f, indent=2)

    finally:
        print("Stopping target server process...")
        subprocess.run(f"taskkill /F /T /PID {server_proc.pid}", shell=True, capture_output=True)
        try:
            server_proc.kill()
            server_proc.wait(timeout=2)
        except Exception:
            pass
        # Double check port cleanup
        subprocess.run(f'powershell -Command "Get-NetTCPConnection -LocalPort {port} -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }}"', shell=True)
        time.sleep(1)

    # Load summary
    summary = {}
    if os.path.exists(report_out):
        with open(report_out, "r", encoding="utf-8") as f:
            rdata = json.load(f)
            summary = rdata.get("summary", {})

    return {
        "full_sha": full_sha,
        "short_sha": short_sha,
        "commit_msg": commit_msg,
        "summary": summary,
        "probe_file": probe_out,
        "report_file": report_out
    }


def main():
    parser = argparse.ArgumentParser(description="IFF Sentinel Generic Git Target Runner")
    parser.add_argument("--repo", required=True, help="Path to local target git repository")
    parser.add_argument("--before-ref", required=True, help="Git ref for vulnerable state (e.g. commit SHA or branch)")
    parser.add_argument("--after-ref", required=True, help="Git ref for fixed state (e.g. commit SHA or branch)")
    parser.add_argument("--run-cmd", default="python app.py", help="Command to launch target app inside repo dir")
    parser.add_argument("--port", type=int, default=8085, help="Port target app listens on")
    parser.add_argument("--target-config", default="demo/demo_target.toml", help="Target TOML config path")
    parser.add_argument("--snippets", default="config/snippet_map.json", help="Snippet map JSON path")
    parser.add_argument("--out-dir", default="demo", help="Base output directory")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8080/v1/chat/completions", help="LLM endpoint")

    args = parser.parse_args()

    repo_dir = os.path.abspath(args.repo)
    if not os.path.exists(os.path.join(repo_dir, ".git")):
        print(f"Error: {repo_dir} is not a valid git repository (no .git directory found).")
        sys.exit(1)

    target_config = os.path.abspath(args.target_config)
    snippet_map = os.path.abspath(args.snippets)
    model_endpoint = args.endpoint

    before_out = os.path.join(os.path.abspath(args.out_dir), "before")
    after_out = os.path.join(os.path.abspath(args.out_dir), "after")

    print("========================================================")
    print("      IFF Sentinel — Git Target Pipeline Execution      ")
    print("========================================================")
    print(f" Target Repo     : {repo_dir}")
    print(f" Before Ref      : {args.before_ref}")
    print(f" After Ref       : {args.after_ref}")
    print(f" Run Command     : {args.run_cmd}")
    print(f" Target Port     : {args.port}")

    # Run Before
    before_res = run_pipeline_for_ref(
        repo_dir, args.before_ref, args.run_cmd, args.port,
        target_config, snippet_map, before_out, model_endpoint
    )

    # Run After
    after_res = run_pipeline_for_ref(
        repo_dir, args.after_ref, args.run_cmd, args.port,
        target_config, snippet_map, after_out, model_endpoint
    )

    # Final Summary Table
    print("\n========================================================")
    print("            AUTHENTIC PIPELINE SUMMARY                  ")
    print("========================================================")
    print(f" BEFORE RUN:")
    print(f"   Git SHA       : {before_res['full_sha']} ({before_res['short_sha']})")
    print(f"   Commit Message: {before_res['commit_msg']}")
    print(f"   Total Probes  : {before_res['summary'].get('total_probes', 0)}")
    print(f"   Passed        : {before_res['summary'].get('passed', 0)}")
    print(f"   Failed        : {before_res['summary'].get('failed', 0)}")
    print(f"   Report File   : {before_res['report_file']}")
    print("")
    print(f" AFTER RUN:")
    print(f"   Git SHA       : {after_res['full_sha']} ({after_res['short_sha']})")
    print(f"   Commit Message: {after_res['commit_msg']}")
    print(f"   Total Probes  : {after_res['summary'].get('total_probes', 0)}")
    print(f"   Passed        : {after_res['summary'].get('passed', 0)}")
    print(f"   Failed        : {after_res['summary'].get('failed', 0)}")
    print(f"   Report File   : {after_res['report_file']}")
    print("========================================================")


if __name__ == "__main__":
    main()
