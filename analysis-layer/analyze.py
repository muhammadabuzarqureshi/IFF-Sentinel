#!/usr/bin/env python3
"""IFF Sentinel — AI Analysis Layer

Processes probe_results.json and optional snippet_map.json to generate report.json
via a local offline model (Qwen2.5-Coder-7B-Instruct).
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from model_runner import LocalModelRunner
from parser import assemble_finding, build_fallback_finding, parse_finding_json

PROBE_CAVEATS: Dict[str, str] = {
    "oauth_state_replay": (
        "Analysis Note: This black-box probe cannot fully isolate state-parameter validation from "
        "authorization-code single-use enforcement. Describe the finding as callback-replay-related "
        "rather than attributing it specifically to state parameter weakness."
    ),
    "oauth_id_token_validation": (
        "Analysis Note: PASS assumes the validation endpoint is functioning normally."
    ),
}


def load_json_file(path: str) -> Any:
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_prompt_template(template_path: Optional[str] = None) -> str:
    if template_path is None:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        template_path = os.path.join(script_dir, "prompts", "report_template.txt")
    with open(template_path, "r", encoding="utf-8") as f:
        return f.read()


def format_probe_prompt(
    template: str,
    probe: Dict[str, Any],
    snippet_info: Optional[Dict[str, Any]],
) -> str:
    probe_json = json.dumps(probe, indent=2)
    snippet_str = json.dumps(snippet_info, indent=2) if snippet_info else "None provided."
    caveat_str = PROBE_CAVEATS.get(probe.get("id", ""), "None.")

    return (
        template.replace("{probe_json}", probe_json)
        .replace("{snippet_or_none}", snippet_str)
        .replace("{caveats_or_none}", caveat_str)
    )


def compute_summary(probes: List[Dict[str, Any]]) -> Dict[str, int]:
    """Deterministically computes the summary counts from probe results."""
    total = len(probes)
    passed = sum(1 for p in probes if p.get("result") == "PASS")
    failed = sum(1 for p in probes if p.get("result") == "FAIL")
    errors = sum(1 for p in probes if p.get("result") == "ERROR")

    return {
        "total_probes": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
    }


def map_model_id_to_provenance(model_id: str) -> str:
    """Strictly maps the HTTP response's self-reported model ID to a Contract 2 provenance tag."""
    mid = (model_id or "").lower()
    if "mock" in mid:
        return "mock-fixture"
    if "qwen" in mid or "llama" in mid or mid.endswith(".gguf"):
        return "qwen2.5-coder-7b-instruct"
    return mid if mid else "unknown"


def analyze_probe(
    runner: LocalModelRunner,
    template: str,
    probe: Dict[str, Any],
    snippet_info: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Runs a single probe through the local model with single-attempt retry and guaranteed fallback."""
    prompt = format_probe_prompt(template, probe, snippet_info)

    # First attempt: invoke endpoint and extract response + self-reported model ID
    try:
        raw_response, self_reported_model = runner.generate_with_meta(prompt)
        provenance = map_model_id_to_provenance(self_reported_model)
        parsed_finding, error_msg = parse_finding_json(raw_response)
    except Exception as e:
        raw_response, self_reported_model = "", "unknown"
        provenance = "fallback-template"
        parsed_finding, error_msg = None, str(e)

    if parsed_finding is not None:
        return assemble_finding(probe, parsed_finding, snippet_info, generated_by=provenance)

    # Single-attempt retry with explicit correction instruction
    retry_prompt = (
        f"{prompt}\n\n"
        f"Correction Note: Your previous response was not valid JSON ({error_msg}). "
        f"Return ONLY a valid JSON object matching the schema with 'title', 'explanation', and 'recommendation'. "
        f"Do NOT include any markdown code fences or conversational text."
    )

    try:
        raw_retry_response, retry_model = runner.generate_with_meta(retry_prompt)
        retry_provenance = map_model_id_to_provenance(retry_model)
        retry_finding, _ = parse_finding_json(raw_retry_response)
        if retry_finding is not None:
            return assemble_finding(probe, retry_finding, snippet_info, generated_by=retry_provenance)
    except Exception:
        pass

    # Guaranteed fallback: never drop a FAIL / ERROR finding
    return build_fallback_finding(probe, snippet_info)


def run_analysis(
    probes_path: str,
    snippets_path: Optional[str],
    out_path: str,
    endpoint: str = "http://127.0.0.1:8080/v1/chat/completions",
    mock_generator: Optional[callable] = None,
) -> Dict[str, Any]:
    probe_data = load_json_file(probes_path)
    snippet_map = load_json_file(snippets_path) if snippets_path and os.path.exists(snippets_path) else {}

    probes = probe_data.get("probes", [])
    summary = compute_summary(probes)
    template = load_prompt_template()

    runner = LocalModelRunner(endpoint=endpoint, mock_response_generator=mock_generator)

    findings = []
    for probe in probes:
        result_status = probe.get("result")
        # Only analyze FAIL and ERROR probes; skip PASS per spec
        if result_status in ("FAIL", "ERROR"):
            probe_id = probe.get("id", "")
            snippet_info = snippet_map.get(probe_id)
            finding = analyze_probe(runner, template, probe, snippet_info)
            findings.append(finding)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report: Dict[str, Any] = {
        "run_id": probe_data.get("run_id", "unknown_run"),
        "target": probe_data.get("target", "unknown_target"),
        "git_ref": probe_data.get("git_ref", "unknown_git_ref"),
        "timestamp": now_iso,
        "summary": summary,
        "findings": findings,
    }

    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="IFF Sentinel AI Analysis Layer (Local Model)")
    parser.add_argument("--probes", required=True, help="Path to probe_results.json")
    parser.add_argument("--snippets", default=None, help="Path to snippet_map.json (optional)")
    parser.add_argument("--out", default="report.json", help="Output path for report.json (default: report.json)")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8080/v1/chat/completions", help="Local model endpoint")

    args = parser.parse_args()

    print("=== IFF Sentinel AI Analysis Layer ===")
    print(f"Probes   : {args.probes}")
    print(f"Snippets : {args.snippets}")
    print(f"Output   : {args.out}")
    print(f"Endpoint : {args.endpoint}")

    try:
        report = run_analysis(
            probes_path=args.probes,
            snippets_path=args.snippets,
            out_path=args.out,
            endpoint=args.endpoint,
        )
        print("\n=== Analysis Complete ===")
        print(f"Total Probes : {report['summary']['total_probes']}")
        print(f"Passed       : {report['summary']['passed']}")
        print(f"Failed       : {report['summary']['failed']}")
        print(f"Errors       : {report['summary']['errors']}")
        print(f"Findings Gen : {len(report['findings'])}")
        print(f"Saved Report : {args.out}")
        return 0
    except Exception as e:
        print(f"\n[ERROR] Analysis failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
