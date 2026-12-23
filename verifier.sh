#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
.venv/bin/python -m pytest -q
.venv/bin/python -m scripts.validate_dataset
.venv/bin/python -m scripts.demo_tickets
.venv/bin/python -m agentguard.evaluate
echo "Toutes les vérifications sont passées."
