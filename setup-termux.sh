#!/data/data/com.termux/files/usr/bin/sh
# Termux-only quick setup.
set -eu
pkg update -y || true
pkg install -y python python-pip git curl wget openssh || true
python3 -m pip install --upgrade pip 2>/dev/null || true
python3 -m pip install -r requirements.txt 2>/dev/null || python3 -m pip install --break-system-packages -r requirements.txt
echo "Done. Run: python3 app/app.py  (or cd app && python3 app.py)"
