# Requirements

## Runtime
- **Python 3.9+** (app uses `list[dict]`, no `from __future__`).
- **Network access** (scan only networks you own / are authorized to test).
- Shell: `sh` (Termux sh / bash / dash).

## System packages (auto-installed by setup.sh)
- Termux: `python`, `python-pip`, `git`, `curl`, `wget`, `openssh`
- Ubuntu/Kali: `python3`, `python3-pip`, `python3-venv`, `git`, `curl`, `wget`, `ca-certificates`
- Fedora: `python3`, `python3-pip`, `git`, `curl`, `wget`
- Arch: `python`, `python-pip`, `git`, `curl`, `wget`

## Python packages (`requirements.txt`, pip auto-installed)
- **`requests`** (`>=2.31`) — **required for router SSID + login probing.**
  Core IP scanning works with **stdlib only**, but SSID/login checks need `requests`.
  Without it, app starts but `_HAVE_REQUESTS=False` and router probing is disabled.

## Termux notes
- `pkg install python`
- On Termux, `/tmp`,`/usr`,`/etc` are NOT usable; `$TMPDIR` is used. `pip` may need `--break-system-packages`.
- Running from `/sdcard/...` is fine; Python can't always write `__pycache__` there (just a warning).

## Ubuntu/Kali notes
- **Kali** marks env "externally-managed": setup uses `.venv` OR `pip install --break-system-packages`.
- No root needed for scanning; `sudo` only for `apt-get` package install.
- Port 8765 must be free.

## Not required
- No hardcoded credentials. No secrets committed.
- No root / adb / Shizuku.
