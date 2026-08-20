# Launch llama-server with GPU offload on loopback interface
$ModelPath = "models/qwen2.5-coder-7b-instruct-q4_k_m.gguf"
$ServerExe = "llama-bin/llama-server.exe"

if (-not (Test-Path $ServerExe)) {
    Write-Error "[ERROR] llama-server.exe not found. Run python download_llama.py first."
    exit 1
}

if (-not (Test-Path $ModelPath)) {
    Write-Error "[ERROR] Model weights not found. Run python download_llama.py first."
    exit 1
}

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host " Starting IFF Sentinel Local Inference Server (GPU)     " -ForegroundColor Cyan
Write-Host " Host: 127.0.0.1:8080 (Loopback only)                   " -ForegroundColor Cyan
Write-Host " Model: Qwen2.5-Coder-7B-Instruct (Q4_K_M)              " -ForegroundColor Cyan
Write-Host " Offload: -ngl 33                                       " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan

& $ServerExe -m $ModelPath -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
