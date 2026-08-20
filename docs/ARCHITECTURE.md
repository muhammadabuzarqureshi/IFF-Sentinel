# IFF Sentinel — System Architecture Specification

> **"The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships."**

---

## 1. Why the Name: "Identify Friend or Foe" (IFF)

**IFF** stands for **Identify Friend or Foe** — an aviation and defense term for systems that **actively challenge an unknown contact** to determine whether it is friendly or hostile, rather than passively observing it.

This provides the exact technical metaphor for IFF Sentinel:
- Traditional AST tools only inspect static code syntax (passive observation).
- **IFF Sentinel actively fires adversarial requests at a *running* authentication implementation** to test whether the system accurately tells friend from foe:
  - Legitimate OAuth callback vs. **replayed callback state**.
  - Standard authorization code exchange vs. **stripped PKCE downgrade**.
  - Genuine OIDC token vs. **tampered / forged ID token**.
  - Properly scoped API key vs. **escalated mutating write action**.
  - Active session vs. **stolen session cookie replayed after logout**.

"Sentinel" adds the defensive watchguard and verification layer.

---

## 2. Architectural Philosophy & Design Principles

IFF Sentinel is built on three foundational design invariants:

1. **Decoupled Responsibilities**: Runtime network probing, neural vulnerability analysis, and visual reporting are strictly separated into independent layers communicating solely via deterministic JSON contracts.
2. **Zero-Telemetry Privacy Guarantee**: All AI inference executes locally on GPU via loopback (`127.0.0.1:8080`). No proprietary source code, secrets, or probe payloads are ever transmitted to cloud APIs.
3. **Deterministic Ground Truth**: High-level statistical summaries (total probes, passed, failed, error counts) are calculated deterministically from raw probe outputs and never delegated to LLM hallucination.

```mermaid
graph TD
    subgraph Target["Target Environment"]
        App["Running Auth Application / Gateway<br>(e.g., jarvis-ai-system:8085)"]
    end

    subgraph Layer1["Layer 1: Probe Engine (Rust)"]
        Config["target.toml"] --> Engine["probe-engine.exe"]
        Engine -- "14 Adversarial HTTP Probes" --> App
        App -- "HTTP Status / Headers / Body" --> Engine
        Engine --> Contract1["probe_results.json<br>(Contract 1)"]
    end

    subgraph Layer2["Layer 2: AI Analysis Layer (Python)"]
        Contract1 --> Analyzer["analyze.py"]
        SnippetMap["snippet_map.json"] --> Analyzer
        Analyzer -- "Prompt + Evidence + Source" --> LLM["llama-server.exe<br>(Qwen2.5-Coder-7B on GPU)"]
        LLM -- "Structured Finding JSON" --> Analyzer
        Analyzer --> Contract2["report.json<br>(Contract 2)"]
    end

    subgraph Layer3["Layer 3: Interactive Visualizer"]
        Contract2 --> Visualizer["visualizer/index.html<br>(2D SVG Flow & 3D Topology Canvas)"]
    end
```

---

## 2. The Three Decoupled Layers

### Layer 1: Native Rust Probe Engine (`probe-engine`)
- **Technology**: Rust 1.80+ (Native compiled binary `probe-engine.exe`).
- **Role**: Executes a battery of 14 adversarial HTTP requests against the running target service specified in `target.toml`.
- **Fault Tolerance**: Every probe is wrapped in individual error handling and panic isolation (`std::panic::catch_unwind`). If a probe encounters a network timeout or malformed target response, it records an `ERROR` state rather than crashing the entire engine.
- **Output**: Emits Contract 1 (`probe_results.json`).

### Layer 2: Offline AI Analysis Layer (`analysis-layer`)
- **Technology**: Python 3.10+ / `llama.cpp` (`llama-server.exe`).
- **Role**: Reads Contract 1, identifies `FAIL` probes, enriches each finding with exact source code snippets from `snippet_map.json`, and invokes the local `Qwen2.5-Coder-7B-Instruct` model.
- **Resilience & Fallback Engine**: If the local LLM generates invalid JSON or the server is temporarily unreachable, the analysis layer triggers a 3-tier fallback strategy (JSON extraction regex $\rightarrow$ automatic temperature-0 retry $\rightarrow$ deterministic heuristic template), guaranteeing valid Contract 2 output under all operating conditions.
- **Provenance Tracking**: Every finding includes a `"generated_by"` field explicitly identifying its origin (`qwen2.5-coder-7b-instruct`, `heuristic-fallback`, or `mock-fixture`).
- **Output**: Emits Contract 2 (`report.json`).

### Layer 3: Interactive Visualizer (`visualizer`)
- **Technology**: Pure HTML5, SVG, and Vanilla CSS/JavaScript (zero npm, zero external CDNs, single-file distribution).
- **Role**: Renders the complete authentication lifecycle as an interactive node graph with live Before/After state toggling.
- **Visual Enhancements**:
  - **2D SVG Lifecycle Maps**: Color-coded nodes (🟢 `PASS`, 🔴 `FAIL`, 🟡 `ERROR`) across OAuth, API Key, and Session flows.
  - **Side-Panel Finding Drawer**: Displays severity badge, plain-English exploitability explanation, actionable remediation advice, and syntax-highlighted code boxes with exact file and line numbers.
  - **3D Spatial Topology View**: Native canvas perspective engine rendering the multi-vector attack surface as a rotating 3D cluster.

---

## 3. Communication Contracts

### Contract 1: `probe_results.json` (Probe Engine $\rightarrow$ AI Layer)
Emitted by the Rust probe engine, Contract 1 records raw execution telemetry:

```json
{
  "run_id": "d4142140-8ae6-456a-af3f-19d583cbdd53",
  "target": "http://127.0.0.1:8085",
  "git_ref": "5d0f265",
  "timestamp": "2026-08-20T13:51:53Z",
  "probes": [
    {
      "id": "oauth_state_replay",
      "category": "oauth",
      "description": "Check if server rejects reused OAuth state / callback parameters",
      "request_sent": {
        "method": "GET",
        "url": "http://127.0.0.1:8085/oauth/callback?code=valid_auth_code_123&state=c4b8e...",
        "headers": {},
        "body": null
      },
      "expected_behavior": "Server should reject replayed callback requests with expired/used state",
      "actual_behavior": "Server accepted replayed callback (HTTP 200)",
      "result": "FAIL",
      "severity": "HIGH",
      "evidence": "First callback status: HTTP 200\nSecond callback status: HTTP 200\nSecond response body:\n{\"status\": \"callback_accepted\"}"
    }
  ]
}
```

### Contract 2: `report.json` (AI Layer $\rightarrow$ Visualizer / CI)
Emitted by the AI analysis layer, Contract 2 combines deterministic metrics with neural reasoning:

```json
{
  "run_id": "d4142140-8ae6-456a-af3f-19d583cbdd53",
  "target": "http://127.0.0.1:8085",
  "git_ref": "5d0f265",
  "timestamp": "2026-08-20T13:51:53Z",
  "summary": {
    "total_probes": 14,
    "passed": 4,
    "failed": 10,
    "errors": 0
  },
  "findings": [
    {
      "probe_id": "oauth_state_replay",
      "severity": "HIGH",
      "title": "OAuth Callback Replayed",
      "explanation": "The server accepted a replayed OAuth callback, which could be exploited by an attacker to gain unauthorized access by using a valid authorization code multiple times.",
      "recommendation": "Implement a mechanism to verify the 'state' parameter against a Redis session cache before issuing session tokens. This will prevent callback replay attacks.",
      "generated_by": "qwen2.5-coder-7b-instruct",
      "affected_code": {
        "file": "jarvis_auth.py",
        "line_range": [45, 56],
        "snippet": "def oauth_callback(query_params: dict) -> tuple[int, dict, bytes]:\n    state = query_params.get('state', [''])[0]..."
      }
    }
  ]
}
```

---

## 4. Why Decoupling Matters

1. **Independent Testability**: The Rust probe engine can be benchmarked and unit-tested without loading GPU models.
2. **Pluggable AI Backends**: The analysis layer can run against `llama-server`, Ollama, or embedded Candle neural runtimes without altering the probe binary.
3. **Auditable Artifacts**: Security teams can inspect Contract 1 (raw network truth) and Contract 2 (AI interpretation) independently to verify reasoning validity.
