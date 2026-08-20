# IFF Sentinel — Demo Video Script (5 Minutes Max)

> **Format**: Screencast with voiceover / picture-in-picture presenter.
> **Hosting Target**: YouTube (Unlisted).
> **Key Goal**: Tell the authentic before/after story of catching and fixing AI-generated auth flaws using active adversarial probes and offline local AI reasoning.

---

## Timeline & Scene Breakdown

```
[0:00 - 0:45] Problem: The AI Auth Vulnerability Epidemic
[0:45 - 1:45] How It Works: The 3-Layer Decoupled Architecture & Offline Privacy
[1:45 - 3:00] Live Demo Part 1: The Vulnerable "Before" Run (Red State)
[3:00 - 4:15] Live Demo Part 2: The Patched "After" Run (Green State) & Visualizer
[4:15 - 5:00] Wrap: Target Users, Value Proposition & Future Roadmap
```

---

### Scene 1: The Problem (0:00 – 0:45)

**Visuals**:
- Title slide on screen: **IFF Sentinel: Automated Auth Security Testing & Offline AI Analysis**.
- Transition to split-screen showing a typical AI coding prompt ("*Create an OAuth 2.0 callback and token exchange endpoint*") alongside the generated Python code (`server/handlers/oauth.py`).
- Highlight lines where `state` validation is omitted or `code_verifier` is optional.

**Spoken Script**:
> "AI coding agents are revolutionizing software development. They write fast, syntactically clean code that passes unit tests and linters without breaking a sweat.
>
> But when it comes to authentication, AI models routinely suffer from a critical blind spot: they omit subtle, stateful security invariants. Missing OAuth state checks, optional PKCE verifiers, stale refresh tokens that never expire, and session cookies that survive logout.
>
> These aren't syntax errors — they are silent logic flaws that ship straight to production until an attacker takes over an account.
>
> This is why we built **IFF Sentinel** — Identify Friend or Foe for your authentication flows."

---

### Scene 2: How It Works & Architecture (0:45 – 1:45)

**Visuals**:
- Clean architecture diagram animation ([`01_architecture.md`](file:///d:/hackathon/01_architecture.md)).
- Highlight the three separate layers:
  1. **Rust Probe Engine**
  2. **Offline Python AI Analysis Layer (Qwen2.5-Coder-7B on GPU)**
  3. **Interactive Single-File SVG Visualizer**

**Spoken Script**:
> "Instead of statically guessing from code syntax like traditional AST scanners, IFF Sentinel takes an active, adversarial approach.
>
> Our architecture has three decoupled layers:
>
> First, a **deterministic Rust Probe Engine**. It fires a battery of 14 adversarial HTTP requests across three core lifecycles: OAuth 2.0 and OIDC, API Key permissions, and Session state machines. It records raw runtime responses with zero external dependencies.
>
> Second, our **Offline AI Analysis Layer**. It consumes the probe results along with relevant source code mappings. Running **Qwen2.5-Coder-7B locally on GPU via `llama-server`**, it explains *why* the failure is exploitable in plain English and gives exact file and line remediation code. Because it runs strictly on localhost loopback, zero credentials, tokens, or code snippets ever leave your machine.
>
> Third, a **zero-dependency interactive Visualizer** that turns raw test data into an intuitive before-and-after flow map."

---

### Scene 3: Live Demo — The "Before" Vulnerable Run (1:45 – 3:00)

**Visuals**:
- Open terminal.
- Target context note: *[Target: J.A.R.V.I.S. AI System (`jarvis-ai-system`) at authentic git_ref: `5d0f265` (`5d0f26598f970d4046f9a6cec1b0fd67a04e3442`)]*.
- Run command:
  ```powershell
  python cli/sentinel_git.py --repo jarvis-ai-system --before-ref 5d0f265 --after-ref 3bf3e19 --run-cmd "python jarvis_auth.py --port 8085"
  ```
- Camera focuses on probe execution: see red `[FAIL]` tags appear across OAuth state replay, PKCE stripping, redirect URI manipulation, API scope escalation, and session logout.
- Summary table prints: **14 Total Probes | 4 Passed | 10 Failed**.
- Switch to browser displaying `visualizer/index.html`.
- Show red SVG diagram nodes. Click on `Callback` node to open the side drawer.
- Highlight the AI finding:
  - Severity: **HIGH**
  - Title: *OAuth Callback Replayed*
  - Explanation & Recommendation
  - Code snippet with syntax highlighting.

**Spoken Script**:
> "Let's see it in action. For this live demonstration, we are testing against **J.A.R.V.I.S. AI System**, an original open-source project created and owned by Muhammad Abuzar Qureshi — so everything you see is running with full authorial permission and legal ownership, with zero third-party code or systems involved.
>
> Here we run IFF Sentinel against the unpatched pre-fix build of the target application.
>
> In just one command, Sentinel launches the probe engine, verifies 14 attack vectors against the running server, and hands off the results to our local AI model.
>
> Immediately, Sentinel flags 10 critical failures:
> - Our OAuth callback allows state replay.
> - The token exchange accepts code grants even when the PKCE code_verifier is stripped.
> - The authorization route accepts open redirects.
> - And our logout handler forgets to revoke the server-side session in Redis.
>
> Opening the visualizer, the entire flow is highlighted in red. Clicking any node instantly shows the developer what happened, why an attacker can exploit it, and the exact lines of code to fix."

---

### Scene 4: Live Demo — The "After" Hardened Run (3:00 – 4:15)

**Visuals**:
- Switch back to terminal.
- Target context note: *[Target: J.A.R.V.I.S. AI System Patched Build at authentic git_ref: `3bf3e19` (`3bf3e197cfb00998f3c8b6cc20759af15cee313e`)]*.
- Re-run Sentinel pipeline:
  ```powershell
  .\cli\sentinel.ps1 -TargetConfig demo/demo_target.toml -Snippets config/snippet_map.json -OutDir ./run-output
  ```
- See all 14 probes output clean green `[PASS]` tags.
- Summary table prints: **14 Total Probes | 14 Passed | 0 Failed**.
- Switch back to `visualizer/index.html` and click the **After (Patched)** toggle switch.
- The diagram transitions instantly from red to 100% green across all three tabs (OAuth, API Keys, Session).

**Spoken Script**:
> "Now, our developers have applied the recommended fixes to enforce state nonces, mandate PKCE verifiers, validate API scopes, and invalidate session records upon logout.
>
> We re-run IFF Sentinel against the updated build.
>
> The probe engine executes the identical 14-vector battery. Every single probe now returns a confirmed PASS.
>
> In the visualizer, toggling to our 'After' report turns the entire architecture green. In seconds, we have verifiable, deterministic proof that the vulnerability gap is closed."

---

### Scene 5: Wrap, Value Proposition & Roadmap (4:15 – 5:00)

**Visuals**:
- Summary slide showing value metrics:
  - *14 Vectors Covered*
  - *100% Offline & Private (Zero Telemetry)*
  - *Under 10s Total Run Time*
  - *From Hours of Manual Triage to Instant Automated Proof*
- Final roadmap slide with GitHub PR bot mockup.

**Spoken Script**:
> "IFF Sentinel bridges the gap between AI development speed and enterprise-grade authentication security.
>
> It gives engineering teams a private, offline, and automated second set of eyes that catches what linters and unit tests miss.
>
> Looking ahead, we're expanding Sentinel with automated GitHub Actions PR bots and support for WebAuthn and SAML 2.0 lifecycles.
>
> Build fast with AI coding agents — and verify with IFF Sentinel. Thank you."

---

## Parameterized Swappable Variables
When switching between real tool and reference target data:
- `[REAL_TOOL_NAME]`: Social Publishing Tool (or Reference Target)
- `[PRE_FIX_SHA]`: Pre-fix Git Commit SHA (e.g. `3f9a1c4b2d`)
- `[POST_FIX_SHA]`: Post-fix Git Commit SHA (e.g. `8e2b7f0a9c`)
- `[SOURCE_PATH]`: Target handler file (e.g. `server/handlers/oauth.py` / actual repo path)
