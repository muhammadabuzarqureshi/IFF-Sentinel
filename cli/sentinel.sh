#!/usr/bin/env bash
# IFF Sentinel — End-to-End Authentication Security CLI Pipeline
set -euo pipefail

TARGET_CONFIG=""
SNIPPETS=""
OUT_DIR="./run-output"
JSON_OUTPUT=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-config)
      TARGET_CONFIG="$2"
      shift 2
      ;;
    --snippets)
      SNIPPETS="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --json)
      JSON_OUTPUT=true
      shift
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

if [[ -z "$TARGET_CONFIG" ]]; then
  echo "Usage: ./sentinel.sh --target-config <CONFIG> [--snippets <SNIPPETS>] [--out-dir <DIR>] [--json]"
  exit 1
fi

mkdir -p "$OUT_DIR"
PROBE_RESULTS="$OUT_DIR/probe_results.json"
REPORT="$OUT_DIR/report.json"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

echo "========================================================"
echo "            IFF Sentinel — Auth Security Pipeline       "
echo "========================================================"
echo " Target Config : $TARGET_CONFIG"
echo " Output Dir    : $OUT_DIR"
echo ""

# 1. Run Probe Engine
echo "[1/3] Running Probe Engine against target..."
if [[ -f "$ROOT_DIR/probe-engine/target/release/probe-engine" ]]; then
  "$ROOT_DIR/probe-engine/target/release/probe-engine" --config "$TARGET_CONFIG" --out "$PROBE_RESULTS"
else
  cargo run --release --manifest-path "$ROOT_DIR/probe-engine/Cargo.toml" -- --config "$TARGET_CONFIG" --out "$PROBE_RESULTS"
fi

# 2. Run AI Analysis Layer
echo "[2/3] Running AI Analysis Layer..."
ANALYZE_ARGS=(python3 "$ROOT_DIR/analysis-layer/analyze.py" --probes "$PROBE_RESULTS" --out "$REPORT")
if [[ -n "$SNIPPETS" && -f "$SNIPPETS" ]]; then
  ANALYZE_ARGS+=(--snippets "$SNIPPETS")
fi
"${ANALYZE_ARGS[@]}"

# 3. Summary & Visualizer
echo ""
echo "========================================================"
echo "                 EXECUTION SUMMARY                      "
echo "========================================================"
echo " Report generated at: $REPORT"
echo " Visualizer URL: file://$ROOT_DIR/visualizer/index.html"
echo "========================================================"

if [[ "$JSON_OUTPUT" == true ]]; then
  cat "$REPORT"
fi
