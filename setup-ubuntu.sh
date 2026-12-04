#!/usr/bin/env sh
set -eu
if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi
$SUDO apt-get update -y || true
$SUDO apt-get install -y python3 python3-pip python3-venv git curl wget ca-certificates || true
if python3 -m venv .venv; then . ./.venv/bin/activate; fi
python3 -m pip install --upgrade pip || true
python3 -m pip install -r requirements.txt
echo "Done. Run: python3 app/app.py"
