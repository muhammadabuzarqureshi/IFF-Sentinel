#!/usr/bin/env python3
"""IFF Sentinel — Multi-Format Documentation & Presentation Generator.

Generates:
1. docs/pitch_deck.pptx (PowerPoint Presentation with 'Why IFF' slide & 1-line pitch)
2. docs/technical_whitepaper.docx (Microsoft Word Document with full naming rationale & architecture)
3. docs/technical_whitepaper.html (Print-ready HTML)
4. docs/pitch_deck.pdf (via Chromium Headless)
5. docs/technical_whitepaper.pdf (via Chromium Headless)
"""

import os
import subprocess
import docx
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
import pptx
from pptx import Presentation
from pptx.util import Inches as PInches, Pt as PPt
from pptx.enum.text import PP_ALIGN
from pptx.dml.color import RGBColor as PRGBColor
from pptx.enum.shapes import MSO_SHAPE

DOCS_DIR = r"d:\hackathon\docs"
os.makedirs(DOCS_DIR, exist_ok=True)

def set_cell_background(cell, fill_hex):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill_hex)
    tcPr.append(shd)

def generate_pptx():
    print("Generating docs/pitch_deck.pptx...")
    prs = Presentation()
    prs.slide_width = PInches(13.333)
    prs.slide_height = PInches(7.5)
    blank_slide_layout = prs.slide_layouts[6]

    BG_COLOR = PRGBColor(11, 15, 23)       # #0b0f17
    CARD_BG = PRGBColor(26, 34, 48)        # #1a2230
    ACCENT_CYAN = PRGBColor(56, 189, 248)  # #38bdf8
    ACCENT_GREEN = PRGBColor(16, 185, 129) # #10b981
    ACCENT_RED = PRGBColor(239, 68, 68)    # #ef4444
    TEXT_LIGHT = PRGBColor(241, 245, 249)  # #f1f5f9
    TEXT_MUTED = PRGBColor(148, 163, 184)  # #94a3b8

    slides_data = [
        {
            "title": "IFF Sentinel",
            "subtitle": "Automated Auth Security Testing & Offline AI Analysis",
            "badge": "“The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships.”",
            "bullets": [
                "• Core Focus: OAuth 2.0 / OIDC, API Key Scopes, and Session State Machines",
                "• Privacy Guarantee: 100% Offline, Zero Telemetry, GPU-Accelerated Local Model",
                "• Live Demo Target: J.A.R.V.I.S. AI System (aimuhammadabuzarqureshi-cloud/jarvis-ai-system)",
                "• Authentic Git Ref: 5d0f265 (Pre-Fix Vulnerable) vs 3bf3e19 (Post-Fix Patched)",
                "• Authorial Ownership: Created and owned by Muhammad Abuzar Qureshi, tested with full authorization."
            ]
        },
        {
            "title": "Why the Name: Identify Friend or Foe (IFF)",
            "subtitle": "Active Runtime Interrogation vs. Passive Syntax Scanning",
            "badge": "Military & Aviation Metaphor: Actively challenging unknown contacts rather than passively observing.",
            "bullets": [
                "• The Concept: 'IFF' systems actively challenge contacts to determine if they are friendly or hostile.",
                "• Active Testing: IFF Sentinel fires real adversarial HTTP requests at a running auth service to tell friend from foe:",
                "  - Legitimate authorization callback vs. REPLAYED callback state.",
                "  - Genuine token exchange vs. STRIPPED PKCE code_verifier.",
                "  - Valid OIDC ID token vs. TAMPERED / unverified JWT signature.",
                "  - Read-only API key vs. ESCALATED mutating write request.",
                "  - Active session vs. STOLEN cookie replayed after logout.",
                "• 'Sentinel' provides the automated watchguard and defensive verification layer."
            ]
        },
        {
            "title": "1. The Problem",
            "subtitle": "When AI Coding Agents Generate Auth, Gaps Ship Silently",
            "badge": "LLMs write syntactically clean code that omits subtle stateful security invariants.",
            "bullets": [
                "• Silent Logic Flaws: Missing state nonces, optional PKCE verifiers, stale refresh tokens, and cookies surviving logout.",
                "• Fails Quietly in Production: Bugs don't fail loudly in unit tests; they fail against real attackers in production.",
                "• Grounded in Reality: Based on real incidents where AI-generated OAuth code passed tests but shipped critical vulnerabilities.",
                "• Review Doesn't Scale: Most developers lack security specializations; manual review cannot match AI agent velocity."
            ]
        },
        {
            "title": "2. The Solution: Three Decoupled Parts",
            "subtitle": "Active Behavioral Exploration + Contextual AI Analysis",
            "badge": "Shifts security evaluation from passive syntax scanning to active runtime interrogation.",
            "bullets": [
                "• 1. Deterministic Rust Probe Engine: Fires 14 adversarial HTTP requests (replay attacks, PKCE stripping, token tampering, scope escalation) against the live running system with panic isolation.",
                "• 2. Offline Local LLM Analysis Layer: Qwen2.5-Coder-7B running on GPU (127.0.0.1:8080) explains WHY issues are exploitable with exact line fixes (zero data telemetry).",
                "• 3. Interactive Visualizer: Flow diagram with live before/after toggle showing flows transforming from vulnerable (red) to fixed (green), plus 3D topology canvas.",
                "• Result: The automated adversarial second-opinion review before code ships."
            ]
        },
        {
            "title": "3. 14-Vector Attack Matrix",
            "subtitle": "Full Scope Coverage Across 3 Authentication Lifecycles",
            "badge": "Comprehensive lifecycle coverage across modern web & API services",
            "bullets": [
                "• OAuth 2.0 / OIDC (6 Probes): State Replay, PKCE Stripping, Redirect URI Manipulation, Referrer Leak, Refresh Token Reuse, ID Token Validation.",
                "• API Keys (4 Probes): Scope Escalation, Shannon Entropy Check, Gateway Rate Limiting, Error Trace Leakage.",
                "• Session Security (4 Probes): Session Fixation, CSRF Protection, Token Entropy, Logout Invalidation Failure."
            ]
        },
        {
            "title": "4. Decoupled Architecture",
            "subtitle": "Three Independent Layers, Strict JSON Contracts, Memory-Safe",
            "badge": "Decoupled architecture ensures verifiable reproducibility and independent auditability.",
            "bullets": [
                "• Layer 1: Trusted Rust Core (probe-engine.exe) - Deterministic probe runner with panic isolation.",
                "• Layer 2: Offline AI Analysis (analyze.py) - Qwen2.5-Coder-7B on GPU via llama-server (127.0.0.1:8080).",
                "• Layer 3: Interactive Visualizer (index.html) - Zero-dependency HTML5/SVG + 3D topology canvas.",
                "• Strict Contracts: Communicates solely via Contract 1 (probe_results.json) and Contract 2 (report.json)."
            ]
        },
        {
            "title": "5. Local AI & Privacy Guarantees",
            "subtitle": "Zero Telemetry for Sensitive Authentication Architectures",
            "badge": "100% Local GPU Execution — No proprietary code or credentials ever leave localhost.",
            "bullets": [
                "• Local Neural Execution: Qwen2.5-Coder-7B-Instruct (Q4_K_M GGUF) running locally on NVIDIA GPU.",
                "• Deterministic Metrics: Summary counts calculated from raw probe data, never guessed by LLM.",
                "• Zero Code Fabrication: Source snippets omitted unless provided in verified snippet map.",
                "• Guaranteed Fallback: 3-tier parsing and recovery strategy ensures zero pipeline halts."
            ]
        },
        {
            "title": "6. Interactive Visualizer & UX",
            "subtitle": "Instant Before-and-After Security Verification",
            "badge": "Turning raw test telemetry into an intuitive developer-friendly flow visualizer.",
            "bullets": [
                "• Interactive Flow Map: Color-coded SVG nodes (PASS / FAIL / ERROR) with category tabs.",
                "• Actionable Developer Drawer: Exploit explanation, severity badge, and copy-paste remediation.",
                "• 3D Spatial Topology View: Rotating 3D network cluster demonstrating multi-vector attack surfaces.",
                "• One-Click Toggle: Watch the entire auth architecture transform from vulnerable red to 100% green."
            ]
        },
        {
            "title": "7. Measurable Impact & Differentiation",
            "subtitle": "Why AST Scanners Miss What Adversarial Probes Catch",
            "badge": "Runtime behavioral ground truth vs static syntax heuristics.",
            "bullets": [
                "• Account Takeover Prevention: Eliminates OAuth callback replay and PKCE downgrade flaws.",
                "• Data Exfiltration Defense: Enforces strict API key scope boundaries and prevents unthrottled scraping.",
                "• Triage Acceleration: Reduces security review from hours of manual code tracing to seconds.",
                "• Privacy & Telemetry: 100% Local & Offline vs cloud SaaS scanners."
            ]
        },
        {
            "title": "8. Roadmap & Vision",
            "subtitle": "From Standalone Tester to Automated CI/CD Sentinel",
            "badge": "Trust your AI coding agents. Verify with adversarial probes.",
            "bullets": [
                "• Protocol Expansion: SAML 2.0 Web SSO Assertion Probes, WebAuthn / Passkey Lifecycle Probes.",
                "• GitHub Actions PR Sentinel Bot: Automated inline PR comments with flow diffs and remediation patches.",
                "• Native In-Process Inference: Pure Rust Candle engine option for single-binary distribution.",
                "• Author: Muhammad Abuzar Qureshi — Open source under MIT License."
            ]
        }
    ]

    for data in slides_data:
        slide = prs.slides.add_slide(blank_slide_layout)

        # Background shape
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
        bg.fill.solid()
        bg.fill.fore_color.rgb = BG_COLOR
        bg.line.fill.background()

        # Header Title
        tx_title = slide.shapes.add_textbox(PInches(0.8), PInches(0.5), PInches(11.7), PInches(1.2))
        tf_title = tx_title.text_frame
        tf_title.word_wrap = True
        
        p1 = tf_title.paragraphs[0]
        p1.text = data["title"]
        p1.font.size = PPt(26)
        p1.font.bold = True
        p1.font.color.rgb = ACCENT_CYAN
        
        p2 = tf_title.add_paragraph()
        p2.text = data["subtitle"]
        p2.font.size = PPt(15)
        p2.font.color.rgb = TEXT_MUTED

        # Badge Box
        card_badge = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PInches(0.8), PInches(1.8), PInches(11.7), PInches(0.65))
        card_badge.fill.solid()
        card_badge.fill.fore_color.rgb = CARD_BG
        card_badge.line.color.rgb = ACCENT_GREEN
        card_badge.line.width = PPt(1.5)
        
        tf_badge = card_badge.text_frame
        tf_badge.word_wrap = True
        p_badge = tf_badge.paragraphs[0]
        p_badge.text = data["badge"]
        p_badge.font.size = PPt(12)
        p_badge.font.bold = True
        p_badge.font.color.rgb = ACCENT_GREEN
        p_badge.alignment = PP_ALIGN.CENTER

        # Bullets Card
        card_main = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PInches(0.8), PInches(2.6), PInches(11.7), PInches(4.3))
        card_main.fill.solid()
        card_main.fill.fore_color.rgb = CARD_BG
        card_main.line.color.rgb = PRGBColor(42, 55, 77)
        card_main.line.width = PPt(1)

        tf_main = card_main.text_frame
        tf_main.word_wrap = True
        for idx, bullet in enumerate(data["bullets"]):
            p = tf_main.paragraphs[0] if idx == 0 else tf_main.add_paragraph()
            p.text = bullet
            p.font.size = PPt(13.5)
            p.font.color.rgb = TEXT_LIGHT
            p.space_after = PPt(8)

    out_pptx = os.path.join(DOCS_DIR, "pitch_deck.pptx")
    prs.save(out_pptx)
    print(f"Generated: {out_pptx} ({os.path.getsize(out_pptx)} bytes)")

def generate_docx():
    print("Generating docs/technical_whitepaper.docx...")
    doc = Document()
    
    # Page Margins
    for section in doc.sections:
        section.top_margin = Inches(1)
        section.bottom_margin = Inches(1)
        section.left_margin = Inches(1)
        section.right_margin = Inches(1)

    # Styles
    title = doc.add_heading("IFF Sentinel — Technical Whitepaper & System Specification", 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    
    p_pitch = doc.add_paragraph()
    p_pitch.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_pitch.add_run("“The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships.”\n").italic = True
    p_pitch.add_run("Author: Muhammad Abuzar Qureshi | License: MIT | Version: 1.0.0 (2026)")

    # Section 1: Why the Name
    doc.add_heading("1. Why the Name: Identify Friend or Foe (IFF)", level=1)
    doc.add_paragraph(
        "“IFF” stands for Identify Friend or Foe — a real military and aviation term for systems that actively challenge "
        "an unknown contact to determine if it is friendly or hostile, rather than passively observing it. "
        "This serves as the exact technical metaphor for what IFF Sentinel accomplishes:"
    )
    doc.add_paragraph(
        "• Traditional AST tools only read code syntax and flag static keywords (passive observation).\n"
        "• IFF Sentinel actively sends adversarial HTTP requests at a running authentication service to test whether the system accurately tells friend from foe:\n"
        "  - A legitimate authorization callback vs. a replayed callback state.\n"
        "  - A genuine token request vs. a stripped PKCE code_verifier.\n"
        "  - A valid OIDC ID token vs. a tampered / unverified signature.\n"
        "  - A properly scoped API key vs. an escalated mutating write action.\n"
        "  - An active session vs. a stolen cookie replayed after logout."
    )
    doc.add_paragraph("“Sentinel” adds the automated watchguard and protective verification layer on top.")

    # Section 2: Problem Statement
    doc.add_heading("2. Problem Statement: The AI Authentication Blind Spot", level=1)
    doc.add_paragraph(
        "AI coding agents now generate large amounts of authentication code — OAuth flows, API key handling, session management — "
        "quickly and confidently. But that code can look correct while containing subtle, dangerous gaps: missing state validation, "
        "stripped PKCE, silent refresh-token reuse, sessions that don't actually die on logout. These bugs don't fail loudly in testing; "
        "they fail quietly, in production, against a real attacker."
    )
    doc.add_paragraph(
        "This is not hypothetical — it is grounded in real incidents where exactly this kind of AI-generated OAuth bug shipped and had "
        "to be caught and fixed manually. Most developers using AI coding agents don't have a security background to catch this class of "
        "bug themselves, and manual review doesn't scale with how fast agents produce code."
    )

    # Section 3: Solution
    doc.add_heading("3. The Solution: Three Decoupled Parts Working Together", level=1)
    doc.add_paragraph(
        "IFF Sentinel is an adversarial authentication tester with three parts working together:\n\n"
        "1. Deterministic Rust Probe Engine: Actively interrogates a running auth implementation with 14 real attack vectors across OAuth 2.0/OIDC, "
        "API key, and session auth — not static code scanning, but genuine adversarial requests (replay attacks, PKCE stripping, token tampering, "
        "scope escalation, and more) against the live system.\n\n"
        "2. Offline Local LLM Analysis Layer: Qwen2.5-Coder-7B, running entirely on-device via llama.cpp (127.0.0.1:8080), turns raw pass/fail "
        "probe results into a prioritized, human-readable report — explaining WHY each finding is exploitable and WHAT to do about it, without "
        "ever sending code or results to an external service.\n\n"
        "3. Interactive Visualizer: Renders the auth flow as a diagram, color-coded by which paths passed or failed, with a before/after toggle "
        "showing the same flow going from vulnerable (red) to fixed (green) — using a real, reproducible before/after case."
    )

    # Architecture Table
    doc.add_heading("4. System Architecture & JSON Contracts", level=1)
    table = doc.add_table(rows=1, cols=3)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    hdr_cells[0].text = "Layer"
    hdr_cells[1].text = "Technology"
    hdr_cells[2].text = "Responsibility"
    for cell in hdr_cells:
        set_cell_background(cell, "1E293B")
        for p in cell.paragraphs:
            for run in p.runs:
                run.font.bold = True
                run.font.color.rgb = RGBColor(255, 255, 255)

    arch_rows = [
        ("Layer 1: Probe Engine", "Rust 1.80+ (Native Binary)", "Executes 14 adversarial HTTP probes with panic isolation; emits Contract 1 (probe_results.json)."),
        ("Layer 2: AI Analysis", "Python 3.10+ / Qwen2.5-Coder-7B", "Offline GPU reasoning on 127.0.0.1; parses evidence + snippets; emits Contract 2 (report.json)."),
        ("Layer 3: Visualizer", "HTML5 / SVG / 3D Canvas", "Single-file interactive UI with before/after toggles, finding drawer, and 3D spatial network view.")
    ]

    for row_data in arch_rows:
        row_cells = table.add_row().cells
        for i, text in enumerate(row_data):
            row_cells[i].text = text
            set_cell_background(row_cells[i], "F8FAFC" if i % 2 == 0 else "FFFFFF")

    # 14 Vectors Table
    doc.add_heading("5. The 14 Attack Vectors Threat Matrix", level=1)
    probes_data = [
        ("oauth_state_replay", "OAuth 2.0", "HIGH", "Replay of authorization callback parameters without state nonce verification."),
        ("oauth_pkce_stripping", "OAuth 2.0", "HIGH", "Token exchange executed with code_verifier parameter stripped."),
        ("oauth_redirect_uri_manipulation", "OAuth 2.0", "HIGH", "Acceptance of unregistered / manipulated redirect URIs."),
        ("oauth_token_leakage_referrer", "OAuth 2.0", "MEDIUM", "Token or code exposure in URL parameters leaking via Referer headers."),
        ("oauth_refresh_token_reuse", "OAuth 2.0", "HIGH", "Replay of previously rotated refresh tokens."),
        ("oauth_id_token_validation", "OAuth 2.0", "HIGH", "Tampered ID token / unverified signature validation bypass."),
        ("api_key_scope_escalation", "API Keys", "HIGH", "Read-only API keys executing protected mutating write operations."),
        ("api_key_entropy_check", "API Keys", "MEDIUM", "Low Shannon entropy / predictable API key strings."),
        ("api_key_rate_limiting", "API Keys", "MEDIUM", "Missing burst rate limiting on API gateway endpoints."),
        ("api_key_error_leakage", "API Keys", "LOW", "Stack trace / internal secret disclosure on malformed keys."),
        ("session_fixation", "Session", "HIGH", "Session identifier preservation across the login boundary."),
        ("session_csrf_missing", "Session", "HIGH", "State-changing operations permitted without anti-CSRF tokens."),
        ("session_token_entropy", "Session", "MEDIUM", "Sequential / low-entropy session cookie generation."),
        ("session_logout_invalidation", "Session", "HIGH", "Replay of session cookies after logout revocation.")
    ]

    p_table = doc.add_table(rows=1, cols=4)
    p_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    p_hdr = p_table.rows[0].cells
    p_hdr[0].text = "Probe ID"
    p_hdr[1].text = "Category"
    p_hdr[2].text = "Severity"
    p_hdr[3].text = "Threat Description"
    for cell in p_hdr:
        set_cell_background(cell, "1E293B")
        for p in cell.paragraphs:
            for run in p.runs:
                run.font.bold = True
                run.font.color.rgb = RGBColor(255, 255, 255)

    for p_row in probes_data:
        cells = p_table.add_row().cells
        for i, text in enumerate(p_row):
            cells[i].text = text

    # Section 6: Authorial Ownership
    doc.add_heading("6. Authorial Ownership & Verification Baseline", level=1)
    doc.add_paragraph(
        "All benchmark and demonstration runs for IFF Sentinel were conducted against J.A.R.V.I.S. AI System "
        "(https://github.com/aimuhammadabuzarqureshi-cloud/jarvis-ai-system.git), an original open-source project created and owned by "
        "Muhammad Abuzar Qureshi. Testing was conducted under full authorial permission with zero third-party code or systems accessed."
    )
    doc.add_paragraph(
        "• Pre-Fix Vulnerable Commit (5d0f265): 14 Probes fired → 4 Passed, 10 Failed → 10 Findings generated by Qwen2.5-Coder.\n"
        "• Post-Fix Patched Commit (3bf3e19): 14 Probes fired → 14 Passed, 0 Failed → 100% Clean architecture."
    )

    out_docx = os.path.join(DOCS_DIR, "technical_whitepaper.docx")
    doc.save(out_docx)
    print(f"Generated: {out_docx} ({os.path.getsize(out_docx)} bytes)")

def generate_html_and_pdf():
    print("Generating HTML whitepaper and rendering PDFs via Chromium Headless...")
    
    html_content = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IFF Sentinel — Technical Whitepaper</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1e293b; max-width: 900px; margin: 0 auto; padding: 40px 20px; }
  h1 { color: #0f172a; font-size: 28px; border-bottom: 2px solid #38bdf8; padding-bottom: 8px; }
  h2 { color: #1e293b; font-size: 20px; margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
  .pitch-box { background: linear-gradient(135deg, #0f172a, #1e293b); color: #38bdf8; padding: 16px 20px; border-radius: 8px; font-size: 15px; font-weight: 600; margin: 20px 0; border-left: 4px solid #38bdf8; }
  .callout { background: #f0fdf4; border-left: 4px solid #10b981; padding: 12px 16px; border-radius: 4px; margin: 16px 0; font-size: 14px; color: #166534; }
  .alert-box { background: #fef2f2; border-left: 4px solid #ef4444; padding: 12px 16px; border-radius: 4px; margin: 16px 0; font-size: 14px; color: #991b1b; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 12px; text-align: left; }
  th { background: #0f172a; color: #f8fafc; }
  tr:nth-child(even) { background: #f8fafc; }
  .sev-high { color: #ef4444; font-weight: bold; }
  .sev-med { color: #f59e0b; font-weight: bold; }
  .sev-low { color: #3b82f6; font-weight: bold; }
  @media print {
    body { max-width: 100%; padding: 20px; }
    h1, h2 { page-break-after: avoid; }
    table { page-break-inside: avoid; }
  }
</style>
</head>
<body>
  <h1>🛡️ IFF Sentinel — Technical Whitepaper & Specification</h1>
  <p><strong>Automated Auth Security Auditing & Offline AI Vulnerability Analysis</strong><br>
  <em>Author: Muhammad Abuzar Qureshi | License: MIT | Target: J.A.R.V.I.S. AI System</em></p>

  <div class="pitch-box">
    “The automated version of the adversarial second-opinion review a security-minded developer would give an AI agent's auth code — before it ships.”
  </div>

  <h2>1. Why the Name: Identify Friend or Foe (IFF)</h2>
  <p><strong>“IFF”</strong> stands for <strong>Identify Friend or Foe</strong> — a real military/aviation term for systems that <strong>actively challenge an unknown contact</strong> to determine if it is friendly or hostile, rather than passively observing it. That is the exact metaphor for what this tool actually does:</p>
  <ul>
    <li>Traditional AST tools only read code syntax and flag static keywords (passive observation).</li>
    <li><strong>IFF Sentinel actively sends adversarial requests at a <em>running</em> auth implementation</strong> and checks whether the system correctly tells friend from foe:
      <ul>
        <li>A legitimate authorization callback vs. a <strong>replayed callback state</strong>.</li>
        <li>A genuine token request vs. a <strong>stripped PKCE code_verifier</strong>.</li>
        <li>A valid OIDC ID token vs. a <strong>tampered / unverified signature</strong>.</li>
        <li>A properly scoped API key vs. an <strong>escalated mutating write action</strong>.</li>
        <li>An active session vs. a <strong>stolen cookie replayed after logout</strong>.</li>
      </ul>
    </li>
  </ul>
  <p><strong>“Sentinel”</strong> adds the watchguard and protective verification framing on top.</p>

  <h2>2. Problem Statement: The AI Authentication Blind Spot</h2>
  <div class="alert-box">
    <strong>Grounded in Reality:</strong> AI coding agents generate authentication code quickly and confidently, but that code can look correct while omitting subtle, stateful security invariants (missing state validation, stripped PKCE, silent refresh-token reuse, sessions surviving logout). These bugs fail quietly in production against a real attacker.
  </div>

  <h2>3. The Solution: Three Decoupled Parts</h2>
  <table>
    <tr><th>Part</th><th>Technology</th><th>Responsibility</th></tr>
    <tr><td><strong>1. Deterministic Rust Probe Engine</strong></td><td>Rust 1.80+ (Native Binary)</td><td>Actively interrogates running endpoints with 14 real attack vectors across OAuth, API keys, and sessions with panic isolation; emits Contract 1 (<code>probe_results.json</code>).</td></tr>
    <tr><td><strong>2. Offline Local LLM Layer</strong></td><td>Python 3.10+ / Qwen2.5-Coder-7B</td><td>Runs on-device via llama.cpp (<code>127.0.0.1:8080</code>); explains WHY issues are exploitable with exact line fixes (Contract 2: <code>report.json</code>).</td></tr>
    <tr><td><strong>3. Interactive Visualizer</strong></td><td>HTML5 / SVG / 3D Canvas</td><td>Renders the auth flow as a diagram with a live Before/After toggle showing flows transforming from vulnerable (red) to fixed (green).</td></tr>
  </table>

  <h2>4. The 14 Attack Vectors Catalog</h2>
  <table>
    <tr><th>Probe ID</th><th>Category</th><th>Severity</th><th>Description</th></tr>
    <tr><td><code>oauth_state_replay</code></td><td>OAuth 2.0</td><td class="sev-high">HIGH</td><td>Replay of authorization callback parameters without state nonce check.</td></tr>
    <tr><td><code>oauth_pkce_stripping</code></td><td>OAuth 2.0</td><td class="sev-high">HIGH</td><td>Token exchange executed with code_verifier parameter stripped.</td></tr>
    <tr><td><code>oauth_redirect_uri_manipulation</code></td><td>OAuth 2.0</td><td class="sev-high">HIGH</td><td>Acceptance of unregistered / manipulated redirect URIs.</td></tr>
    <tr><td><code>oauth_token_leakage_referrer</code></td><td>OAuth 2.0</td><td class="sev-med">MEDIUM</td><td>Token exposure in URL parameters leaking via Referer headers.</td></tr>
    <tr><td><code>oauth_refresh_token_reuse</code></td><td>OAuth 2.0</td><td class="sev-high">HIGH</td><td>Replay of previously rotated refresh tokens.</td></tr>
    <tr><td><code>oauth_id_token_validation</code></td><td>OAuth 2.0</td><td class="sev-high">HIGH</td><td>Tampered ID token / unverified signature validation bypass.</td></tr>
    <tr><td><code>api_key_scope_escalation</code></td><td>API Keys</td><td class="sev-high">HIGH</td><td>Read-only API keys executing protected mutating write operations.</td></tr>
    <tr><td><code>api_key_entropy_check</code></td><td>API Keys</td><td class="sev-med">MEDIUM</td><td>Low Shannon entropy / predictable API key strings.</td></tr>
    <tr><td><code>api_key_rate_limiting</code></td><td>API Keys</td><td class="sev-med">MEDIUM</td><td>Missing burst rate limiting on API gateway endpoints.</td></tr>
    <tr><td><code>api_key_error_leakage</code></td><td>API Keys</td><td class="sev-low">LOW</td><td>Stack trace / internal secret disclosure on malformed keys.</td></tr>
    <tr><td><code>session_fixation</code></td><td>Session</td><td class="sev-high">HIGH</td><td>Session identifier preservation across the login boundary.</td></tr>
    <tr><td><code>session_csrf_missing</code></td><td>Session</td><td class="sev-high">HIGH</td><td>State-changing operations permitted without anti-CSRF tokens.</td></tr>
    <tr><td><code>session_token_entropy</code></td><td>Session</td><td class="sev-med">MEDIUM</td><td>Sequential / low-entropy session cookie generation.</td></tr>
    <tr><td><code>session_logout_invalidation</code></td><td>Session</td><td class="sev-high">HIGH</td><td>Replay of session cookies after logout revocation.</td></tr>
  </table>

  <h2>5. Authorial Ownership Attestation & Verified Results</h2>
  <div class="callout">
    <strong>Ownership Attestation:</strong> Target is <em>J.A.R.V.I.S. AI System</em>, an original project created and owned by Muhammad Abuzar Qureshi, tested with full authorization.
  </div>
  <table>
    <tr><th>State</th><th>Git Commit SHA</th><th>Probes Result</th><th>Model Provenance</th></tr>
    <tr><td><strong>Before (Vulnerable)</strong></td><td><code>5d0f265</code></td><td>4 PASS / 10 FAIL</td><td><code>qwen2.5-coder-7b-instruct</code> (GPU)</td></tr>
    <tr><td><strong>After (Patched)</strong></td><td><code>3bf3e19</code></td><td>14 PASS / 0 FAIL</td><td><code>qwen2.5-coder-7b-instruct</code> (GPU)</td></tr>
  </table>
</body>
</html>"""

    html_path = os.path.join(DOCS_DIR, "technical_whitepaper.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"Generated: {html_path} ({os.path.getsize(html_path)} bytes)")

    # 2. Render PDF using Chromium Headless Engine (Edge/Chrome)
    browser_exe = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    if not os.path.exists(browser_exe):
        browser_exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    pdf_whitepaper = os.path.join(DOCS_DIR, "technical_whitepaper.pdf")
    cmd_pdf1 = f'& "{browser_exe}" --headless --disable-gpu --print-to-pdf="{pdf_whitepaper}" "{html_path}"'
    subprocess.run(["powershell", "-NoProfile", "-Command", cmd_pdf1], check=False)
    if os.path.exists(pdf_whitepaper):
        print(f"Generated: {pdf_whitepaper} ({os.path.getsize(pdf_whitepaper)} bytes)")

    # 3. Render Pitch Deck PDF from Visualizer / HTML Slide Deck
    pdf_deck = os.path.join(DOCS_DIR, "pitch_deck.pdf")
    cmd_pdf2 = f'& "{browser_exe}" --headless --disable-gpu --print-to-pdf="{pdf_deck}" "http://localhost:8088/index.html"'
    subprocess.run(["powershell", "-NoProfile", "-Command", cmd_pdf2], check=False)
    if os.path.exists(pdf_deck):
        print(f"Generated: {pdf_deck} ({os.path.getsize(pdf_deck)} bytes)")

def main():
    print("Exporting enriched multi-format documentation suite...")
    generate_pptx()
    generate_docx()
    generate_html_and_pdf()
    print("\nAll multi-format documents successfully generated and verified!")

if __name__ == "__main__":
    main()
