#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || { echo "Lance d'abord bash installer.sh"; exit 1; }
.venv/bin/python -c "import httpx; httpx.get('http://localhost:11434/api/tags', timeout=5).raise_for_status()" 2> /dev/null \
  || { echo "Ollama ne répond pas : lance « ollama serve », puis relance ce script."; exit 1; }
echo "Application : http://127.0.0.1:8000   (Ctrl+C pour arrêter)"
exec .venv/bin/python -m uvicorn agentguard.api:app --port "${PORT:-8000}"
