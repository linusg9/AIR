#!/usr/bin/env bash
# AIR Unified Platform — launcher
set -e
cd "$(dirname "$0")"

if [ ! -d "myenv" ]; then
    echo "[*] Creating virtual environment (myenv)..."
    python3 -m venv myenv
fi

source myenv/bin/activate
pip install -q -r requirements.txt

echo "[*] Starting AIR Unified backend on http://127.0.0.1:5000 (this machine only) ..."
echo "[*] (Optional) For the AI Assistant tab, run 'ollama serve' and 'ollama pull llama3.1' in another terminal."
cd backend
python3 app.py
