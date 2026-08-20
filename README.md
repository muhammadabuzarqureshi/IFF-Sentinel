<div align="center">

# 🛡️ IFF Sentinel

### **Automated Authentication Security Testing & Offline AI Vulnerability Analysis**

> *"The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships."*

---

[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-orange.svg?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=for-the-badge&logo=python)](https://www.python.org/)
[![Qwen2.5-Coder-7B](https://img.shields.io/badge/Model-Qwen2.5--Coder--7B-purple.svg?style=for-the-badge)](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF)
[![Privacy 100% Offline](https://img.shields.io/badge/Privacy-100%25%20Offline%20Local-green.svg?style=for-the-badge)](docs/AI_ANALYSIS.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

</div>

---

## 📑 Table of Contents
- [🎯 Why the Name: "Identify Friend or Foe" (IFF)](#-why-the-name-identify-friend-or-foe-iff)
- [🚨 The Problem: The AI Authentication Blind Spot](#-the-problem-the-ai-authentication-blind-spot)
- [💡 The Solution: Three Decoupled Parts](#-the-solution-three-decoupled-parts)
- [🏗️ System Architecture & Data Flow](#️-system-architecture--data-flow)
- [⚔️ The 14 Attack Vectors Matrix](#️-the-14-attack-vectors-matrix)
- [📊 Interactive Visualizer (2D & 3D Topology)](#-interactive-visualizer-2d--3d-topology)
- [🚀 Quickstart & Reproduction](#-quickstart--reproduction)
- [📦 Multi-Format Deliverables Suite](#-multi-format-deliverables-suite)
- [⚖️ Authorial Ownership & Verification](#️-authorial-ownership--verification)
- [🛠️ Known Environment Notes & Linker Fix](#️-known-environment-notes--linker-fix)

---

## 🎯 Why the Name: "Identify Friend or Foe" (IFF)

```
        ┌───────────────────────────────────────────────────────────┐
        │                 IDENTIFY FRIEND OR FOE (IFF)              │
        │                                                           │
        │   Passive Syntax Scan        Active Adversarial Probing   │
        │   ┌─────────────────────┐    ┌────────────────────────┐   │
        │   │ "Code syntax looks  │ vs │ "Send replayed state,  │   │
        │   │  clean and passes   │    │  stripped PKCE, and    │   │
        │   │  unit tests."       │    │  forged ID tokens to   │   │
        │   │                     │    │  observe runtime HTTP  │   │
        │   │ ❌ Misses State Bug │    │  server decisions."    │   │
        │   └─────────────────────┘    │                        │   │
        │                              │ ✅ Proves Friend vs Foe│   │
        │                              └────────────────────────┘   │
        └───────────────────────────────────────────────────────────┘
```

**"IFF"** is an aviation and defense term for systems that **actively challenge an unknown contact** to determine whether it is friendly or hostile, rather than passively observing it.

That is the exact technical metaphor behind this project:
- **Traditional AST Scanners**: Only inspect static syntax keywords and structure (passive observation).
- **IFF Sentinel**: Actively fires adversarial runtime HTTP requests at a *running* implementation and evaluates whether the system accurately tells *friend from foe*:
  - A legitimate authorization callback vs. a **replayed OAuth state**.
  - A genuine token request vs. a **stripped PKCE code_verifier**.
  - A valid OIDC ID token vs. a **tampered / unverified signature**.
  - A properly scoped API key vs. an **escalated mutating write action**.
  - An active session vs. a **stolen cookie replayed after logout**.

**"Sentinel"** adds the automated watchguard and protective verification layer on top.

---

## 🚨 The Problem: The AI Authentication Blind Spot

AI coding agents now generate large amounts of authentication code — OAuth flows, API key handling, session management — quickly and confidently. But that code can look completely correct while containing subtle, dangerous security gaps:

```
  AI Coding Agent Prompt ──► Clean Generated Python/JS Auth Handler ──► Passes Linter & Unit Tests
                                                                                  │
                                                                                  ▼
                                                                     Ships Silently to Production
                                                                                  │
   [ Attack Vector ] ◄────────────────────────────────────────────────────────────┘
         │
         ├── 1. Missing OAuth State Check ──► Account Takeover via Callback Replay
         ├── 2. Optional PKCE Verifier   ──► Code Interception & Token Theft
         ├── 3. Unrotated Refresh Tokens ──► Permanent Persistent Backdoor
         └── 4. Stale Session on Logout  ──► Replay Attacks After User Sign-Out
```

> [!WARNING]
> **Grounded in Reality**: These bugs don't fail loudly in automated tests; they fail quietly in production against a real attacker. Grounded in real-world incidents where AI-generated OAuth code passed standard unit tests and linters, yet shipped critical logic vulnerabilities that had to be caught and patched manually.

---

## 💡 The Solution: Three Decoupled Parts

```
┌───────────────────────────────────────────────────────────────────────────────────────────┐
│                                   IFF SENTINEL SUITE                                      │
├────────────────────────────┬─────────────────────────────┬────────────────────────────────┤
│ 1. Deterministic Rust Core │ 2. Offline Local GPU AI     │ 3. Interactive Visualizer      │
├────────────────────────────┼─────────────────────────────┼────────────────────────────────┤
│ • 14 Active HTTP Probes    │ • Qwen2.5-Coder-7B (Local)  │ • Zero-Dependency HTML5 / SVG   │
│ • Panic Isolation & Safety │ • 100% Offline Loopback     │ • Live Before / After Toggle   │
│ • Emits Contract 1 JSON    │ • Explains WHY & HOW to fix │ • 3D Spatial Network Topology  │
│ • Zero External Dep        │ • Emits Contract 2 JSON     │ • Copy-Paste Remediation Drawer│
└────────────────────────────┴─────────────────────────────┴────────────────────────────────┘
```

---

## 🏗️ System Architecture & Data Flow

```mermaid
graph TD
    subgraph TargetApp["1. Target Auth Service (e.g. jarvis_auth.py:8085)"]
        Server["Live HTTP Endpoints<br>(/oauth/callback, /oauth/token, /api/v1/data, /auth/logout)"]
    end

    subgraph Layer1["Layer 1: Rust Probe Engine"]
        Config["target.toml"] --> ProbeEngine["probe-engine.exe<br>(Deterministic Runner)"]
        ProbeEngine -- "14 Adversarial Requests" --> Server
        Server -- "Status / Headers / Body" --> ProbeEngine
        ProbeEngine --> Contract1["probe_results.json<br>(Contract 1)"]
    end

    subgraph Layer2["Layer 2: Offline AI Analysis Layer"]
        Contract1 --> Analyzer["analyze.py"]
        SnippetMap["snippet_map.json"] --> Analyzer
        Analyzer -- "Evidence + Source Snippet" --> LocalLLM["llama-server.exe<br>(Qwen2.5-Coder-7B on GPU @ 127.0.0.1:8080)"]
        LocalLLM -- "Structured Finding JSON" --> Analyzer
        Analyzer --> Contract2["report.json<br>(Contract 2)"]
    end

    subgraph Layer3["Layer 3: Interactive Visualizer"]
        Contract2 --> Visualizer["visualizer/index.html<br>(2D SVG Flow Diagram & 3D Spatial Topology)"]
    end
```

---

## ⚔️ The 14 Attack Vectors Matrix

| Category | Probe ID | Severity | Threat Model & Exploitation Mechanism |
|---|---|:---:|---|
| **OAuth 2.0 / OIDC** | `oauth_state_replay` | `HIGH` | Replay of authorization callback parameters without state nonce check. |
| | `oauth_pkce_stripping` | `HIGH` | Token exchange executed with `code_verifier` parameter stripped. |
| | `oauth_redirect_uri_manipulation` | `HIGH` | Acceptance of unregistered / open redirect URIs. |
| | `oauth_token_leakage_referrer` | `MEDIUM` | Sensitive token / code exposure in URL parameters leaking via `Referer` headers. |
| | `oauth_refresh_token_reuse` | `HIGH` | Replay of previously rotated refresh tokens across token families. |
| | `oauth_id_token_validation` | `HIGH` | Tampered ID token / unverified signature validation bypass. |
| **API Keys** | `api_key_scope_escalation` | `HIGH` | Read-only API keys executing protected mutating write operations. |
| | `api_key_entropy_check` | `MEDIUM` | Low Shannon entropy / predictable API key strings. |
| | `api_key_rate_limiting` | `MEDIUM` | Missing burst rate limiting on API gateway endpoints. |
| | `api_key_error_leakage` | `LOW` | Stack trace / internal secret disclosure on malformed keys. |
| **Session Security** | `session_fixation` | `HIGH` | Session identifier preservation across the login boundary. |
| | `session_csrf_missing` | `HIGH` | State-changing operations permitted without anti-CSRF tokens. |
| | `session_token_entropy` | `MEDIUM` | Sequential / low-entropy session cookie generation. |
| | `session_logout_invalidation` | `HIGH` | Replay of session cookies after logout revocation. |

---

## 📊 Interactive Visualizer (2D & 3D Topology)

The visualizer ([`visualizer/index.html`](visualizer/index.html)) is a single-file, zero-dependency application that runs in any modern browser:

```
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│  [ Before (Vulnerable: 5d0f265) ]  ◄── LIVE TOGGLE ──►  [ After (Patched: 3bf3e19) ]        │
├─────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                             │
│   [ 1. Authorize ] ──► [ 2. Callback ] ──► [ 3. Token Exchange ] ──► [ 4. ID Token Verify ]  │
│        (PASS)              (FAIL)                  (FAIL)                    (FAIL)         │
│                              │                                                              │
│                              ▼ (Click Node)                                                 │
│   ┌─────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 🔴 Finding: OAuth Callback Replayed [HIGH SEVERITY]                                 │   │
│   │ • Exploitability: Replaying valid code/state allows unauthorized session takeover.  │   │
│   │ • Remediation: Validate incoming state parameter against Redis session cache.       │   │
│   │ • Affected Code: jarvis_auth.py (Lines 45–56)                                       │   │
│   └─────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **2D Flow Diagram**: Stage nodes color-coded with real-time finding badges.
- **Side Drawer**: Exploit explanation, severity badge, and copy-paste remediation code.
- **3D Topology Canvas**: Perspective spatial cluster demonstrating multi-vector attack surface.

---

## 🚀 Quickstart & Reproduction

### 1. Prerequisites
- **Rust Toolchain**: `cargo` & `rustc` (1.80+)
- **Python**: 3.10+ (`pip install -r requirements.txt`)
- **Local Model Runner**: `llama-server.exe` with `qwen2.5-coder-7b-instruct-q4_k_m.gguf`

### 2. Build Probe Engine
```bash
cd probe-engine
cargo build --release
cd ..
```

### 3. Start Local Inference Server (100% Offline GPU)
```bash
llama-server.exe -m models/qwen2.5-coder-7b-instruct-q4_k_m.gguf --port 8080 -ngl 33 --host 127.0.0.1 -c 4096
```

### 4. Run End-to-End Pipeline
```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File cli/sentinel.ps1 -TargetConfig demo/demo_target.toml -Snippets config/snippet_map.json -OutDir ./run-output
```

```bash
# Linux / macOS (Bash)
./cli/sentinel.sh --target-config demo/demo_target.toml --snippets config/snippet_map.json --out-dir ./run-output
```

**Automated Git Checkout & Verification:**
```bash
python cli/sentinel_git.py --repo jarvis-ai-system --before-ref 5d0f265 --after-ref 3bf3e19 --run-cmd "python jarvis_auth.py --port 8085"
```

### 5. Open Interactive Visualizer
```bash
python -m http.server 8088 --directory visualizer
# Open browser at http://localhost:8088/index.html
```

---

## 📦 Multi-Format Deliverables Suite

All documentation is available in industry-standard formats under [`docs/`](docs/):

| Deliverable | Format | File Path |
|---|:---:|---|
| **Pitch Deck (PowerPoint)** | `.pptx` | [`docs/pitch_deck.pptx`](docs/pitch_deck.pptx) |
| **Pitch Deck (PDF)** | `.pdf` | [`docs/pitch_deck.pdf`](docs/pitch_deck.pdf) |
| **Pitch Deck (Marp Source)** | `.md` | [`docs/pitch_deck.marp.md`](docs/pitch_deck.marp.md) |
| **Technical Whitepaper (Word)** | `.docx` | [`docs/technical_whitepaper.docx`](docs/technical_whitepaper.docx) |
| **Technical Whitepaper (PDF)** | `.pdf` | [`docs/technical_whitepaper.pdf`](docs/technical_whitepaper.pdf) |
| **Technical Whitepaper (HTML)** | `.html` | [`docs/technical_whitepaper.html`](docs/technical_whitepaper.html) |
| **Architecture Specification** | `.md` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **14 Probes Threat Catalog** | `.md` | [`docs/PROBES.md`](docs/PROBES.md) |
| **Local AI Analysis Specification** | `.md` | [`docs/AI_ANALYSIS.md`](docs/AI_ANALYSIS.md) |
| **Setup & Linker Guide** | `.md` | [`docs/SETUP.md`](docs/SETUP.md) |
| **Configuration Reference** | `.md` | [`docs/CONFIG_REFERENCE.md`](docs/CONFIG_REFERENCE.md) |
| **Demo Video Script & Shot List** | `.md` | [`docs/demo_video_script.md`](docs/demo_video_script.md) |

---

## ⚖️ Authorial Ownership & Verification

The demonstration and benchmark target for IFF Sentinel is **J.A.R.V.I.S. AI System** ([`jarvis-ai-system`](https://github.com/aimuhammadabuzarqureshi-cloud/jarvis-ai-system)), an original open-source project created and owned by **Muhammad Abuzar Qureshi**. 

All live probes, Git history verification, and vulnerability analyses were conducted with full authorial authorization and legal ownership. Zero third-party proprietary systems, unauthorized repositories, or external credentials were accessed.

### Verified Benchmark Provenance:
- **Pre-Fix Vulnerable Commit (`5d0f265`)**: 14 Probes $\rightarrow$ **4 Passed, 10 Failed** $\rightarrow$ 10 Findings generated by `qwen2.5-coder-7b-instruct`.
- **Post-Fix Patched Commit (`3bf3e19`)**: 14 Probes $\rightarrow$ **14 Passed, 0 Failed** $\rightarrow$ 100% Clean architecture.

---

## 🛠️ Known Environment Notes & Linker Fix

### Windows Rust Toolchain Linker Fix (`link.exe` not found)
On Windows environments without full Visual Studio C++ desktop build tools, `cargo build` may fail with `LINK : fatal error LNK1104 / link.exe not found`.

**Resolution**: Place portable GCC tools (such as [w64devkit](https://github.com/skeeto/w64devkit)) on your `PATH`:
```powershell
$env:PATH = "D:\hackathon\toolchain\w64devkit\bin;" + $env:PATH
cargo build --release
```

---

<div align="center">

**IFF Sentinel** • Created by [Muhammad Abuzar Qureshi](https://github.com/aimuhammadabuzarqureshi-cloud) • Released under the [MIT License](LICENSE)

</div>
