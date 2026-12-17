#!/usr/bin/env python3
"""Turns the results of the probe engine into report.json, with an explanation and a fix for every failed check.

Whether a check passed is decided by the probe engine, never by the AI model.
"""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from textwrap import dedent

from findings import KNOWLEDGE, build_finding
from model import DEFAULT_ENDPOINT, DEFAULT_MODEL, ModelError, ModelOffline, check_local, explain

SNIPPET_LINES = 40


def load_snippet(entry, source):
    """Reads the code for a check from the source folder, so it always matches what is really there."""
    root = Path(source).resolve()
    path = (root / entry["file"]).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"{entry['file']} is not in {root}")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = next((i for i, line in enumerate(lines) if entry["find"] in line), None)
    if start is None:
        raise ValueError(f"'{entry['find']}' is not in {entry['file']}")
    part = lines[start : start + min(int(entry.get("lines", 15)), SNIPPET_LINES)]
    while part and not part[-1].strip():
        part.pop()
    return {"file": entry["file"], "line_range": [start + 1, start + len(part)], "snippet": dedent("\n".join(part))}


def analyze(results, snippets=None, source=".", endpoint=DEFAULT_ENDPOINT, model=DEFAULT_MODEL, use_ai=True, log=print):
    if use_ai:
        check_local(endpoint)
    findings = []
    for probe in results["probes"]:
        if probe["result"] == "PASS":
            continue
        snippet = ai = None
        if probe["result"] == "FAIL":
            if probe["id"] in (snippets or {}):
                try:
                    snippet = load_snippet(snippets[probe["id"]], source)
                except (ValueError, KeyError, TypeError) as e:
                    log(f"  No code for {probe['id']}: {e}")
            if use_ai:
                try:
                    fix = KNOWLEDGE[probe["id"]][2] if probe["id"] in KNOWLEDGE else "Not known."
                    ai = explain(probe, snippet, fix, endpoint, model)
                except ModelOffline:
                    log(f"  No model is running at {endpoint}. The report has only the built-in text.")
                    use_ai = False
                except ModelError as e:
                    log(f"  The model could not explain {probe['id']}: {e}")
        findings.append(build_finding(probe, snippet, ai))
        log(f"  {probe['id']:<34}{probe['result']:<7}{'explained by ' + ai['model'] if ai else ''}")

    count = [p["result"] for p in results["probes"]].count
    return {
        "run_id": results["run_id"],
        "target": results["target"],
        "git_ref": results["git_ref"],
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_probes": len(results["probes"]),
            "passed": count("PASS"),
            "failed": count("FAIL"),
            "errors": count("ERROR"),
        },
        "probes": [{"id": p["id"], "result": p["result"]} for p in results["probes"]],
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probes", required=True, help="results file of the probe engine")
    parser.add_argument("--out", default="report.json")
    parser.add_argument("--snippets", help="file that says which code belongs to which check")
    parser.add_argument("--source", default=".", help="folder with the code of the tested server")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="must be on this computer")
    parser.add_argument("--no-ai", action="store_true", help="do not ask an AI model")
    args = parser.parse_args()
    try:
        results = json.loads(Path(args.probes).read_text(encoding="utf-8"))
        snippets = json.loads(Path(args.snippets).read_text(encoding="utf-8")) if args.snippets else None
        report = analyze(results, snippets, args.source, args.endpoint, args.model, not args.no_ai)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"[ERROR] {e or type(e).__name__}", file=sys.stderr)
        return 2
    print(f"Report: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
