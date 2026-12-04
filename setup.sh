#!/usr/bin/env sh
# netscan-routerpanel universal setup: Termux / Ubuntu / Kali / any Debian-like + Termux.
# Usage: sh setup.sh
set -eu

OS="$(uname -s 2>/dev/null || echo unknown)"
PKG=""
PY=python3

say() { printf '\n\033[1m[netscan]\033[0m %s\n' "$*"; }

say "Detecting environment..."
if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX}/bin" ] && command -v pkg >/dev/null 2>&1; then
    say "Termux detected"
    PKG="termux"
elif command -v apt-get >/dev/null 2>&1; then
    if [ -f /etc/os-release ] && grep -qi kali /etc/os-release; then
        say "Kali Linux detected"
        PKG="kali"
    else
        say "Ubuntu/Debian detected"
        PKG="debian"
    fi
elif command -v apt >/dev/null 2>&1; then
    PKG="debian"
elif command -v dnf >/dev/null 2>&1; then
    PKG="fedora"
elif command -v pacman >/dev/null 2>&1; then
    PKG="arch"
else
    say "Unknown distro; assuming Python 3 is present."
    PKG="unknown"
fi

install_pkgs() {
    case "$PKG" in
        termux)
            pkg update -y || true
            pkg install -y python python-pip git curl wget openssh || true
            ;;
        kali|debian)
            if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi
            $SUDO apt-get update -y || true
            $SUDO apt-get install -y python3 python3-pip python3-venv git curl wget ca-certificates || true
            ;;
        fedora)
            if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi
            $SUDO dnf install -y python3 python3-pip git curl wget || true
            ;;
        arch)
            if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi
            $SUDO pacman -Sy --noconfirm python python-pip git curl wget || true
            ;;
        *) : ;;
    esac
}

say "Installing base packages..."
install_pkgs

say "Checking Python..."
"$PY" --version || { echo "Python 3 required"; exit 1; }

# pip
if ! "$PY" -m pip --version >/dev/null 2>&1; then
    say "Bootstrapping pip..."
    "$PY" -m ensurepip --upgrade || true
fi

say "Installing Python requirements..."
# Try venv first (Kali/Ubuntu externally-managed), fall back to user install.
if "$PY" -m venv .venv 2>/dev/null; then
    . ./.venv/bin/activate
    "$PY" -m pip install --upgrade pip || true
    "$PY" -m pip install -r requirements.txt
    VENV_MSG="source .venv/bin/activate"
else
    "$PY" -m pip install --user -r requirements.txt 2>/dev/null || "$PY" -m pip install -r requirements.txt 2>/dev/null || "$PY" -m pip install --break-system-packages -r requirements.txt
    VENV_MSG=""
fi

say "Done!"
printf '\nRun:\n'
[ -n "$VENV_MSG" ] && printf '  %s\n' "$VENV_MSG"
printf '  python3 app/app.py   (or: cd app && python3 app.py)\n'
printf '  open http://127.0.0.1:8765\n'
