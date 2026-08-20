#!/usr/bin/env python3
"""
IFF Sentinel — Local Inference Tooling & Model Downloader
Downloads Qwen2.5-Coder-7B-Instruct-Q4_K_M GGUF weights and llama.cpp server binary.
Supports both CUDA (GPU offload for RTX 4050) and CPU builds.
"""

import argparse
import os
import sys
import urllib.request
import zipfile

# llama.cpp release URLs (b3600 verified)
LLAMA_CUDA_ZIP_URL = "https://github.com/ggerganov/llama.cpp/releases/download/b3600/llama-b3600-bin-win-cuda-cu12.2.0-x64.zip"
LLAMA_CUDA_CUDART_URL = "https://github.com/ggerganov/llama.cpp/releases/download/b3600/cudart-llama-bin-win-cu12.2.0-x64.zip"
LLAMA_CPU_ZIP_URL = "https://github.com/ggerganov/llama.cpp/releases/download/b3600/llama-b3600-bin-win-avx2-x64.zip"
MODEL_GGUF_URL = "https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/qwen2.5-coder-7b-instruct-q4_k_m.gguf"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BIN_DIR = os.path.join(BASE_DIR, "llama-bin")
MODELS_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODELS_DIR, "qwen2.5-coder-7b-instruct-q4_k_m.gguf")


def download_with_progress(url: str, dest: str):
    print(f"\n[DOWNLOAD] {url}\n -> Saving to: {dest}")
    os.makedirs(os.path.dirname(dest), exist_ok=True)

    def reporthook(blocknum, blocksize, totalsize):
        read = blocknum * blocksize
        if totalsize > 0:
            percent = min(100.0, read * 100.0 / totalsize)
            mb_read = read / (1024 * 1024)
            mb_total = totalsize / (1024 * 1024)
            sys.stdout.write(f"\r  Progress: {percent:.1f}% ({mb_read:.1f} MB / {mb_total:.1f} MB)")
            sys.stdout.flush()

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        with urllib.request.urlopen(req) as resp, open(dest, "wb") as f:
            totalsize = int(resp.headers.get("Content-Length", 0))
            blocksize = 1024 * 1024
            blocknum = 0
            while True:
                chunk = resp.read(blocksize)
                if not chunk:
                    break
                f.write(chunk)
                blocknum += 1
                reporthook(blocknum, blocksize, totalsize)
        print("\n  [SUCCESS] Download completed successfully.")
    except Exception as e:
        print(f"\n  [ERROR] Download failed: {e}")
        if os.path.exists(dest):
            os.remove(dest)
        sys.exit(1)


def setup_llama_binary(use_cuda: bool = True):
    os.makedirs(BIN_DIR, exist_ok=True)
    server_exe = os.path.join(BIN_DIR, "llama-server.exe")

    if os.path.exists(server_exe):
        print(f"[FOUND] llama-server already exists at: {server_exe}")
        return

    url = LLAMA_CUDA_ZIP_URL if use_cuda else LLAMA_CPU_ZIP_URL
    flavor = "CUDA 12.2 (GPU Offload)" if use_cuda else "CPU (AVX2)"
    print(f"[SETUP] Downloading llama.cpp binary ({flavor})...")
    zip_path = os.path.join(BIN_DIR, "llama_release.zip")

    try:
        download_with_progress(url, zip_path)
    except Exception:
        if use_cuda:
            print("[WARN] CUDA binary download failed, falling back to CPU binary...")
            download_with_progress(LLAMA_CPU_ZIP_URL, zip_path)

    print("[SETUP] Extracting llama.cpp archive...")
    with zipfile.ZipFile(zip_path, "r") as z:
        z.extractall(BIN_DIR)

    if use_cuda:
        cudart_zip = os.path.join(BIN_DIR, "cudart.zip")
        print("[SETUP] Downloading CUDART runtime dependencies...")
        try:
            download_with_progress(LLAMA_CUDA_CUDART_URL, cudart_zip)
            print("[SETUP] Extracting CUDART runtime libraries...")
            with zipfile.ZipFile(cudart_zip, "r") as z:
                z.extractall(BIN_DIR)
        except Exception as e:
            print(f"[WARN] Optional CUDART download note: {e}")

    print(f"[SUCCESS] Binaries extracted to {BIN_DIR}")


def setup_model():
    os.makedirs(MODELS_DIR, exist_ok=True)
    if os.path.exists(MODEL_PATH):
        print(f"[FOUND] Model weights already exist at: {MODEL_PATH}")
        return

    print("[SETUP] Downloading Qwen2.5-Coder-7B-Instruct (Q4_K_M GGUF, ~4.5 GB)...")
    download_with_progress(MODEL_GGUF_URL, MODEL_PATH)


def generate_launch_script():
    """Generates launch_llama_server.bat and launch_llama_server.ps1 for 1-click startup."""
    bat_path = os.path.join(BASE_DIR, "launch_llama_server.bat")
    ps1_path = os.path.join(BASE_DIR, "launch_llama_server.ps1")

    bat_content = f"""@echo off
echo Starting llama-server with GPU offload on 127.0.0.1:8080...
llama-bin\\llama-server.exe -m models\\qwen2.5-coder-7b-instruct-q4_k_m.gguf -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
pause
"""

    ps1_content = f"""# Launch llama-server with GPU offload on loopback interface
$ModelPath = "models/qwen2.5-coder-7b-instruct-q4_k_m.gguf"
$ServerExe = "llama-bin/llama-server.exe"

if (-not (Test-Path $ServerExe)) {{
    Write-Error "[ERROR] llama-server.exe not found. Run python download_llama.py first."
    exit 1
}}

if (-not (Test-Path $ModelPath)) {{
    Write-Error "[ERROR] Model weights not found. Run python download_llama.py first."
    exit 1
}}

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host " Starting IFF Sentinel Local Inference Server (GPU)     " -ForegroundColor Cyan
Write-Host " Host: 127.0.0.1:8080 (Loopback only)                   " -ForegroundColor Cyan
Write-Host " Model: Qwen2.5-Coder-7B-Instruct (Q4_K_M)              " -ForegroundColor Cyan
Write-Host " Offload: -ngl 33                                       " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan

& $ServerExe -m $ModelPath -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
"""

    with open(bat_path, "w", encoding="utf-8") as f:
        f.write(bat_content)
    with open(ps1_path, "w", encoding="utf-8") as f:
        f.write(ps1_content)
    print(f"[SETUP] Created 1-click launch scripts: {bat_path} & {ps1_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download model weights and inference server binary.")
    parser.add_argument("--cpu", action="store_true", help="Download CPU-only binary instead of CUDA")
    parser.add_argument("--weights-only", action="store_true", help="Only download model weights")
    parser.add_argument("--server-only", action="store_true", help="Only download llama-server binary")
    args = parser.parse_args()

    if not args.weights_only:
        setup_llama_binary(use_cuda=not args.cpu)
    if not args.server_only:
        setup_model()
    generate_launch_script()
