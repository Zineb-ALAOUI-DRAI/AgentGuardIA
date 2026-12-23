#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
if ! command -v ollama > /dev/null; then
  echo "Ollama est absent : installe-le depuis https://ollama.com/download, puis relance ce script."
  exit 1
fi
ollama pull llama3.2
echo "Installation terminée. Lance maintenant : bash lancer.sh"
