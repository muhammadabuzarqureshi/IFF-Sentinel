@echo off
echo Starting llama-server with GPU offload on 127.0.0.1:8080...
llama-bin\llama-server.exe -m models\qwen2.5-coder-7b-instruct-q4_k_m.gguf -ngl 33 --port 8080 --host 127.0.0.1 -c 4096
pause
