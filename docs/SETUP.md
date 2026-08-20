# IFF Sentinel — Environment Setup & Installation Guide

This guide walks through configuring the complete IFF Sentinel environment, including the Rust probe engine, Python analysis layer, local model inference server, and targeting new Git repositories.

---

## 1. System Requirements

| Component | Minimum | Recommended |
|---|---|---|
| **Operating System** | Windows 10/11, Ubuntu 20.04+, macOS 12+ | Windows 11 / Ubuntu 22.04 |
| **CPU / Architecture** | x86_64 or Apple Silicon (M1/M2/M3) | 8+ Cores (AMD Ryzen / Intel Core i7+) |
| **System RAM** | 16 GB | 32 GB |
| **GPU VRAM** | CPU-only supported | NVIDIA GPU with 8+ GB VRAM (RTX 3070/4060+) |
| **Storage** | 10 GB free space | SSD / NVMe storage |

---

## 2. Step 1: Rust Toolchain & Windows Linker Fix

### Installing Rust
Install Rust 1.80+ via `rustup`:
- **Linux / macOS**: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **Windows**: Download and run [`rustup-init.exe`](https://rustup.rs).

### ⚠️ Windows Linker Fix (`link.exe` not found)
On Windows environments without full Visual Studio C++ build tools installed, running `cargo build` may produce:
```text
error: linker `link.exe` not found
```

**Resolution (Portable GCC Toolchain)**:
1. Download [w64devkit](https://github.com/skeeto/w64devkit/releases) (portable standalone C/C++ compiler and tools).
2. Extract to a local directory (e.g. `D:\hackathon\toolchain\w64devkit`).
3. Add the `bin` folder to your PowerShell session `PATH`:
   ```powershell
   $env:PATH = "D:\hackathon\toolchain\w64devkit\bin;" + $env:PATH
   ```
4. Build the probe engine:
   ```bash
   cd probe-engine
   cargo build --release
   ```
This generates a fast, standalone native binary `probe-engine\target\release\probe-engine.exe`.

---

## 3. Step 2: Python Analysis Environment

Install Python 3.10+ and the required HTTP libraries:

```bash
# Create virtual environment (optional)
python -m venv .venv
# Activate on Windows: .venv\Scripts\activate
# Activate on Linux/macOS: source .venv/bin/activate

# Install dependencies
pip install requests urllib3 toml
```

---

## 4. Step 3: Model Download & `llama-server` Setup

### 1. Download Model Weights
Download the 4-bit quantized GGUF weights for **Qwen2.5-Coder-7B-Instruct** (~4.68 GB):

- **Direct Download**: [Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf on HuggingFace](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/qwen2.5-coder-7b-instruct-q4_k_m.gguf)
- Save the file to: `models/qwen2.5-coder-7b-instruct-q4_k_m.gguf`

### 2. Download `llama.cpp` Binaries
Download the pre-compiled `llama-server` binary for your platform:
- [llama.cpp GitHub Releases](https://github.com/ggerganov/llama.cpp/releases) (e.g. `llama-bXXXX-bin-win-cuda-cu12.4-x64.zip`).
- Place `llama-server.exe` into `llama-bin/` (or add to your `PATH`).

### 3. Launch Local Inference Server
```powershell
# Windows
& "llama-bin/llama-server.exe" -m "models/qwen2.5-coder-7b-instruct-q4_k_m.gguf" -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
```

```bash
# Linux / macOS
./llama-bin/llama-server -m models/qwen2.5-coder-7b-instruct-q4_k_m.gguf -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
```

**Parameters Explained**:
- `-ngl 33`: Offloads all 33 transformer layers into GPU VRAM for maximum inference speed (~45 tokens/sec).
- `--host 127.0.0.1`: Ensures the server is locked to loopback and inaccessible externally.
- `-c 4096`: Allocates a 4096-token KV context buffer.

---

## 5. Step 4: Running the Pipeline Against a Target

### Running Pre-Configured Demo Datasets
```powershell
powershell -ExecutionPolicy Bypass -File cli/sentinel.ps1 -TargetConfig demo/demo_target.toml -Snippets config/snippet_map.json -OutDir ./run-output
```

### Targeting Any Git Repository (Automated Pre/Post Verification)
Use `cli/sentinel_git.py` to automatically clone, checkout commits, launch the application process, run probes, and analyze:

```bash
python cli/sentinel_git.py \
  --repo https://github.com/aimuhammadabuzarqureshi-cloud/jarvis-ai-system.git \
  --before-ref 5d0f265 \
  --after-ref 3bf3e19 \
  --run-cmd "python jarvis_auth.py --port 8085" \
  --target-config config/jarvis_target.toml \
  --snippets config/snippet_map.json \
  --out-dir demo
```

---

## 6. Step 5: Viewing Results in the Visualizer

1. Start a local static file server:
   ```bash
   python -m http.server 8088 --directory visualizer
   ```
2. Open your browser to: **`http://localhost:8088/index.html`**
3. Use the toggle buttons at the top to switch between **Before (Vulnerable)** and **After (Patched)** states or click **"🎙️ Play Demo & Auto-Record"** to trigger the guided audio walkthrough.
