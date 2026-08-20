# IFF Sentinel — 1-Take Demo Video Recording Guide

> **Total Run Time**: 3 minutes 58 seconds (Target: ≤ 5 minutes)  
> **Master Narration Audio**: [`docs/audio/demo_narration_full_master.wav`](file:///d:/hackathon/docs/audio/demo_narration_full_master.wav) (237.9s)  
> **Scene Audio Files**: [`docs/audio/`](file:///d:/hackathon/docs/audio/)

---

## Pre-Recording Setup (2 Minutes)

1. **Terminal Window** (Left / Fullscreen):
   - Set working directory to `d:\hackathon`.
   - Have the command ready to execute:
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\cli\sentinel.ps1 -TargetConfig demo/demo_target.toml -Snippets config/snippet_map.json -OutDir ./run-output
     ```
2. **Browser Window** (Right / Tab):
   - Open [`visualizer/index.html`](file:///d:/hackathon/visualizer/index.html).
   - Verify default view is set to **OAuth 2.0 / OIDC** tab in **Before (Vulnerable)** state.
3. **Audio Setup**:
   - Play the narration audio files below (or read the script) into OBS / screen recorder mic input.

---

## Scene-by-Scene Timed Cue Sheet

### 🎬 Scene 1: Problem Statement
- **Audio Track**: [`docs/audio/scene1_problem.wav`](file:///d:/hackathon/docs/audio/scene1_problem.wav) (Duration: **46.0s** | 0:00 – 0:46)
- **On-Screen Visual**:
  - Show Slide 1 (*IFF Sentinel Title*) for 10s.
  - Switch to Slide 2 (*The Problem: When AI Coding Agents Generate Auth*) or code editor showing missing state/PKCE lines.
- **Presenter Action**: None (let audio play / read script).

---

### 🎬 Scene 2: Architecture & Local Privacy
- **Audio Track**: [`docs/audio/scene2_architecture.wav`](file:///d:/hackathon/docs/audio/scene2_architecture.wav) (Duration: **70.2s** | 0:46 – 1:56)
- **On-Screen Visual**:
  - Show Slide 4 (*Decoupled Architecture Diagram*).
  - Transition to Slide 5 (*Local AI & Zero-Telemetry Privacy Guarantees*).
  - Transition to Slide 3 (*14-Vector Attack Matrix*).
- **Presenter Action**: Point to the 3 distinct layers (Rust Engine, Offline GPU Model, Visualizer).

---

### 🎬 Scene 3: Live "Before" Vulnerable Run
- **Audio Track**: [`docs/audio/scene3_before_demo.wav`](file:///d:/hackathon/docs/audio/scene3_before_demo.wav) (Duration: **54.1s** | 1:56 – 2:50)
- **On-Screen Visual**:
  - Switch to **Terminal** (at 1:56).
  - Run the `sentinel.ps1` command.
  - Camera shows red `[FAIL]` tags across 10 probes and summary table.
  - Switch to **Browser** with `visualizer/index.html` (at 2:25).
  - Click on the red **Callback** node: show the side drawer with severity badge, exploit explanation, and code snippet.
  - Click **API Keys** tab: click on **Protected Route (Write)** node.
  - Click **Session Lifecycle** tab: click on **Logout** node.

---

### 🎬 Scene 4: Live "After" Patched Run & Green Visualizer
- **Audio Track**: [`docs/audio/scene4_after_demo.wav`](file:///d:/hackathon/docs/audio/scene4_after_demo.wav) (Duration: **37.3s** | 2:50 – 3:27)
- **On-Screen Visual**:
  - In Browser, click the **After (Patched)** toggle button at top right (at 3:05).
  - Show the entire diagram turn **100% green** with all 14 probes passed.
  - Click through **OAuth**, **API Keys**, and **Session** tabs showing clean status across all flows.

---

### 🎬 Scene 5: Wrap, Impact & Roadmap
- **Audio Track**: [`docs/audio/scene5_wrap.wav`](file:///d:/hackathon/docs/audio/scene5_wrap.wav) (Duration: **30.3s** | 3:27 – 3:58)
- **On-Screen Visual**:
  - Show Slide 7 (*Measurable Impact*).
  - Transition to Slide 9 (*Roadmap: GitHub Actions PR Bot & WebAuthn*).
  - End on final branding card (*Trust your AI coding agents. Verify with IFF Sentinel*).

---

## Quick-Access Audio Assets

| Scene | File Path | Duration | Content Summary |
|---|---|---|---|
| **Master Track** | [`docs/audio/demo_narration_full_master.wav`](file:///d:/hackathon/docs/audio/demo_narration_full_master.wav) | **3m 58s** | Complete uninterrupted 5-scene narration |
| **Scene 1** | [`docs/audio/scene1_problem.wav`](file:///d:/hackathon/docs/audio/scene1_problem.wav) | **46.0s** | AI auth blind spot & real-world vulnerability |
| **Scene 2** | [`docs/audio/scene2_architecture.wav`](file:///d:/hackathon/docs/audio/scene2_architecture.wav) | **70.2s** | 3 layers, 14 vectors, offline GPU privacy |
| **Scene 3** | [`docs/audio/scene3_before_demo.wav`](file:///d:/hackathon/docs/audio/scene3_before_demo.wav) | **54.1s** | Sentinel before run, 10 fails, red visualizer |
| **Scene 4** | [`docs/audio/scene4_after_demo.wav`](file:///d:/hackathon/docs/audio/scene4_after_demo.wav) | **37.3s** | Sentinel after run, all green visualizer toggle |
| **Scene 5** | [`docs/audio/scene5_wrap.wav`](file:///d:/hackathon/docs/audio/scene5_wrap.wav) | **30.3s** | Triage speed, PR bot roadmap, closing hook |
