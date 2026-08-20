---
marp: true
theme: uncover
class: invert
paginate: true
header: '**IFF Sentinel** — Hackathon Submission'
footer: 'Adversarial Auth Security Engine & Offline AI Vulnerability Analysis'
style: |
  section {
    background-color: #0b0f17;
    color: #f1f5f9;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    padding: 40px;
    font-size: 24px;
    text-align: left;
  }
  h1 {
    color: #38bdf8;
    font-size: 42px;
    margin-bottom: 20px;
  }
  h2 {
    color: #93c5fd;
    font-size: 32px;
    margin-bottom: 16px;
  }
  h3 {
    color: #38bdf8;
    font-size: 26px;
    margin-bottom: 10px;
  }
  strong {
    color: #38bdf8;
  }
  .highlight-box {
    background-color: #131a27;
    border-left: 4px solid #38bdf8;
    padding: 16px 20px;
    border-radius: 6px;
    margin: 15px 0;
  }
  .alert-box {
    background-color: rgba(239, 68, 68, 0.12);
    border-left: 4px solid #ef4444;
    padding: 14px 18px;
    border-radius: 6px;
    margin: 15px 0;
  }
  .success-box {
    background-color: rgba(16, 185, 129, 0.12);
    border-left: 4px solid #10b981;
    padding: 14px 18px;
    border-radius: 6px;
    margin: 15px 0;
  }
  .grid-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
  }
  .grid-3 {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 16px;
  }
  .card {
    background-color: #1a2333;
    padding: 16px;
    border-radius: 8px;
    border: 1px solid #2a374d;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 20px;
  }
  th, td {
    padding: 8px 12px;
    border: 1px solid #2a374d;
  }
  th {
    background-color: #131a27;
    color: #38bdf8;
  }
---

# IFF Sentinel
### Automated Auth Security Testing & Offline AI Analysis

> *"The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships."*

<div class="highlight-box">
  <strong>Active Adversarial Probes</strong> + <strong>Offline Local Neural Reasoning</strong> + <strong>Interactive Flow Visualizer</strong>
</div>

- **Core Focus**: OAuth 2.0 / OIDC, API Key Scopes, and Session State Machines
- **Privacy Guarantee**: 100% Offline, Zero Telemetry, GPU-Accelerated Local Model
- **Live Demo Target**: *J.A.R.V.I.S. AI System* (`aimuhammadabuzarqureshi-cloud/jarvis-ai-system`)
- **Authentic Git Ref**: `git_ref: 5d0f265` (Pre-Fix Vulnerable) vs `3bf3e19` (Post-Fix Patched)
- **Authorial Ownership**: Created and owned by Muhammad Abuzar Qureshi, tested with full authorization.

---

# Why the Name: "Identify Friend or Foe" (IFF)
## Active Interrogation vs. Passive Observation

<div class="alert-box">
  <strong>The Metaphor</strong>: "IFF" is an aviation/military system that <strong>actively challenges an unknown contact</strong> to determine whether it is friendly or hostile, rather than passively observing it.
</div>

- **Passive Scanners**: AST tools only read code syntax and flag static keywords (passive observation).
- **IFF Sentinel**: Actively fires adversarial requests at a *running* implementation and evaluates whether the system correctly tells *friend from foe*:
  - A legitimate callback vs. a **replayed OAuth state**.
  - A genuine token request vs. a **stripped PKCE code_verifier**.
  - A valid OIDC ID token vs. a **tampered / forged signature**.
  - A properly scoped API key vs. an **escalated write action**.
  - An active session vs. a **stolen cookie replayed after logout**.

---

# 1. The Problem
## When AI Coding Agents Generate Auth, Gaps Ship Silently

<div class="alert-box">
  <strong>The Reality</strong>: LLMs produce clean, syntactically valid auth code that passes standard unit tests and linters, yet routinely omits stateful security invariants.
</div>

- **Silent Logic Flaws**: Missing OAuth state checks, optional PKCE verifiers, silent refresh token reuse, and session cookies surviving logout.
- **Fails Quietly in Production**: These bugs don't fail loudly in testing; they fail against a real attacker. Grounded in real incidents where AI-generated auth code shipped and required emergency patching.
- **Review Doesn't Scale**: Most developers lack security specializations, and manual review cannot match AI code generation velocity.

---

# 2. The Solution: Three Decoupled Parts
## Active Behavioral Exploration + Contextual AI Analysis

IFF Sentinel shifts auth testing from **passive syntax scanning** to **active runtime interrogation**:

<div class="grid-3">
  <div class="card">
    <h3>1. Rust Probe Engine</h3>
    Actively interrogates running endpoints with 14 adversarial vectors across OAuth, API Keys, and Sessions with panic isolation.
  </div>
  <div class="card">
    <h3>2. Offline Local LLM</h3>
    Qwen2.5-Coder-7B on GPU via llama-server (127.0.0.1:8080) explains <em>why</em> an issue is exploitable with exact line fixes.
  </div>
  <div class="card">
    <h3>3. Interactive Visualizer</h3>
    Renders auth flows with live before/after toggle, developer finding drawer, and 3D network topology.
  </div>
</div>

<div class="success-box">
  <strong>Key Result</strong>: Deterministic proof of exploitability paired with actionable developer fixes in seconds.
</div>

---

# 3. 14-Vector Attack Matrix
## Full Scope Coverage Across 3 Authentication Lifecycles

| Protocol / Area | Vectors Probed | Key Vulnerability Caught |
|---|---|---|
| **OAuth 2.0 / OIDC**<br>*(6 Probes)* | `state_replay`, `pkce_stripping`, `redirect_uri`, `referrer_leak`, `refresh_reuse`, `id_token` | State replay, PKCE verifier bypass, open redirects |
| **API Keys**<br>*(4 Probes)* | `scope_escalation`, `entropy_check`, `rate_limiting`, `error_leakage` | Read-only keys mutating data, unthrottled scraping |
| **Session Security**<br>*(4 Probes)* | `session_fixation`, `csrf_missing`, `token_entropy`, `logout_invalidation` | Session hijack across login, replay after logout |

---

# 4. Decoupled Architecture
## Three Layers, Strict JSON Contracts, Memory-Safe

```
[ Target Auth Server / App ]
         ^
         | Adversarial HTTP Requests
 [ Probe Engine (Rust) ] -------- writes -------> [ probe_results.json ] (Contract 1)
                                                           |
                                                           v
 [ Local AI Layer (Python / Qwen2.5-Coder) ] <--- reads ---+ (Zero Network)
         |
         +----------------------- writes -------> [ report.json ] (Contract 2)
                                                           |
                                                           v
 [ Interactive Visualizer (HTML/SVG) ] <---------- renders (Before / After)
```

- **Trusted Rust Core**: Deterministic probe runner with panic isolation (`catch_unwind`).
- **Offline AI Layer**: Consumes Contract 1 + source mappings; strictly offline.
- **Zero-Dependency Visualizer**: Pure HTML5/SVG opening via `file://`.

---

# 5. Local AI & Privacy Guarantees
## Zero Telemetry for Sensitive Authentication Architectures

<div class="grid-2">
  <div class="card">
    <h3>Local Neural Execution</h3>
    <ul>
      <li><strong>Model</strong>: Qwen2.5-Coder-7B-Instruct (Q4_K_M GGUF).</li>
      <li><strong>Inference</strong>: Local GPU offload via <code>llama-server</code> strictly on <code>127.0.0.1:8080</code>.</li>
      <li><strong>Privacy</strong>: Zero tokens, keys, or code snippets ever leave the host machine.</li>
    </ul>
  </div>
  <div class="card">
    <h3>Reliability & Anti-Hallucination</h3>
    <ul>
      <li><strong>Deterministic Metrics</strong>: Summary counts calculated from probe data, never guessed by LLM.</li>
      <li><strong>Zero Code Fabrication</strong>: Source snippets omitted unless provided in snippet map.</li>
      <li><strong>Guaranteed Fallback</strong>: Multi-stage parser + retry + fallback template.</li>
    </ul>
  </div>
</div>

---

# 6. Interactive Visualizer & UX
## Instant Before-and-After Security Verification

<div class="grid-2">
  <div class="card">
    <h3>Interactive Flow Map</h3>
    <ul>
      <li>Color-coded SVG nodes: 🟢 <strong>PASS</strong>, 🔴 <strong>FAIL</strong>, 🟡 <strong>ERROR</strong>.</li>
      <li>Category tabs for OAuth, API Key, and Session lifecycles.</li>
      <li>Zero build step, zero npm, zero external CDN calls.</li>
    </ul>
  </div>
  <div class="card">
    <h3>Actionable Developer Drawer</h3>
    <ul>
      <li>Click any red stage node to open the finding breakdown.</li>
      <li>Clear exploit explanation in plain language.</li>
      <li>Exact file path, line numbers, and copy-paste remediation code.</li>
    </ul>
  </div>
</div>

<div class="highlight-box">
  <strong>One-Click Toggle</strong>: Watch the entire auth architecture transform from vulnerable red to 100% green.
</div>

---

# 7. Measurable Impact
## Eliminating Auth Vulnerabilities Before Production

<div class="grid-3">
  <div class="card">
    <h3>Account Takeover Prevention</h3>
    Eliminates OAuth callback replay and PKCE downgrade vulnerabilities prior to deployment.
  </div>
  <div class="card">
    <h3>Data Exfiltration Defense</h3>
    Enforces strict API key scope boundaries and prevents unthrottled endpoint scraping.
  </div>
  <div class="card">
    <h3>Triage Acceleration</h3>
    Reduces security review from hours of manual tracing to <strong>seconds</strong> with automated exploit proof.
  </div>
</div>

---

# 8. Differentiation
## Why AST Scanners Miss What Adversarial Probes Catch

| Capability | Traditional Static AST Scanners | IFF Sentinel |
|---|---|---|
| **Inspection Mode** | Static syntax pattern matching | Active adversarial runtime HTTP probing |
| **State Machine Flaws** | ❌ Misses multi-step sequence bugs | ✅ Proves callback replay & token reuse |
| **PKCE / Verifier Stripping** | ❌ Cannot verify token endpoint enforcement | ✅ Actively executes stripped grant requests |
| **Remediation Depth** | Generic rule descriptions | Contextual local AI fixes with source citations |
| **Telemetry & Privacy** | Cloud SaaS scanning | 100% Local & Offline (Zero Telemetry) |

---

# 9. Roadmap & Vision
## From Standalone Tester to Automated CI/CD Sentinel

<div class="grid-2">
  <div class="card">
    <h3>Protocol Expansion</h3>
    <ul>
      <li>Device Authorization Grant (RFC 8628)</li>
      <li>SAML 2.0 Web SSO Assertion Probes</li>
      <li>Passkey / WebAuthn Registration & Auth Lifecycle</li>
    </ul>
  </div>
  <div class="card">
    <h3>Ecosystem & Automation</h3>
    <ul>
      <li><strong>GitHub Actions PR Bot</strong>: Comments on PRs with interactive flow diffs & inline fix patches.</li>
      <li><strong>Native In-Process Inference</strong>: Pure Rust Candle engine option for single-binary distribution.</li>
    </ul>
  </div>
</div>

<div class="success-box" style="text-align: center; margin-top: 25px;">
  <strong>IFF Sentinel</strong>: Trust your AI coding agents. Verify with adversarial probes.
</div>
