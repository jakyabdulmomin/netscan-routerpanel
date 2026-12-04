# netscan-routerpanel — IP scanner + router SSID + login check

Local mini app: scan an IP range on ports **80/8080**, find connected hosts, then
read **Wi-Fi SSID** + try router-login (Tenda / Netis / Netcore / D-Link + HTTP
**Basic/Digest**). Works on **Termux (Android)**, **Ubuntu**, **Kali**.

> **Scan only networks you own / are authorized to test.** No secrets are stored
> or sent anywhere but the target router. No hardcoded credentials.

---

## Requirements
See **[REQUIREMENTS.md](REQUIREMENTS.md)**.
Short version: **Python 3.9+** + **`requests`** (`pip install requests`) + network.
Setup scripts auto-install system + Python packages.

## Quick install

### git clone
```bash
git clone https://github.com/jakyabdulmomin/netscan-routerpanel.git
cd netscan-routerpanel
sh setup.sh          # auto-detect Termux/Ubuntu/Kali
```

### wget (no git)
```bash
mkdir netscan-routerpanel && cd netscan-routerpanel
wget https://github.com/jakyabdulmomin/netscan-routerpanel/archive/refs/heads/main.zip
# or raw single scripts:
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/setup.sh
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/app/app.py
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/app/router_ssid.py
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/app/scanner.py
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/app/index.html
wget https://raw.githubusercontent.com/jakyabdulmomin/netscan-routerpanel/main/requirements.txt
sh setup.sh
```

### per-OS
```bash
sh setup-termux.sh   # Android / Termux
sh setup-ubuntu.sh   # Ubuntu / Debian
sh setup-kali.sh     # Kali Linux
```

---

## Run
```bash
# after setup (it may create .venv):
[ -f .venv/bin/activate ] && . .venv/bin/activate

python3 app/app.py          # from repo root
# or
cd app && python3 app.py
```
Open in browser:
- this device: **http://127.0.0.1:8765**
- another device on same LAN: `http://<device-ip>:8765` (app binds `0.0.0.0`; only on trusted networks)

---

## Usage

### 1. Scan connections
- **start_ip** (e.g. `10.125.133.0`) / **stop_ip** (e.g. `10.125.136.255`), `start <= stop`
- ports default `80,8080`
- writes `connected.txt`, returns connectable `IP:port`

### 2. Find SSID + login
- optional custom **usernames** / **passwords** (one per line; blank allowed; nothing hardcoded)
- output `scan_result.txt`:
```
IP-ADDRESS:PORT, SSID, LOGIN_USERNAME, LOGIN_PASSWORD
```
- login-capable first, then `# connected but no login`
- empty field = unknown

### Credential ordering (router_ssid.py)
```
1) custom #1:          (custom_username_1, custom_password_1)
2) backend defaults:   blank first, then list below
3) rest custom combos: user-major
```
match => **not tried twice** (dedup keeps first).
- username defaults: `(blank), admin, username, user, ADMIN, USERNAME, USER`
- password defaults: `(blank), admin, password, ADMIN, 12345, Password, PASSWORD, 11111, 00000`
- fresh session per attempt / `cookies.clear()` to avoid poisoning locked routers
- password-only routers (Tenda/Netis/Netcore): **shudhu password**, no username field; blank/custom/backend ordering; **no username sent**

### Supported router types
- **Tenda** (`/login/Auth`, password-only, base64; `goform/getWifi`, `goform/getWAN`)
- **Netis** (`/cgi-bin/login.cgi`, password-only; `skk_get.cgi wl_link=0`, `pppUsername`, base64/single-quoted JSON)
- **Netcore** (`/netcore_get.cgi`, `netcore.js`, `mimotype`, often no login; `ssid`, `pppoe_username`, `pullCommon`)
- **D-Link / Basic / Digest** (`WWW-Authenticate`, `HTTPBasicAuth`, `HTTPDigestAuth`, Boa `Content-Encoding: gzip` tolerated, `_safe_text`, `stream=True`, `Accept-Encoding: identity`)
- **not** all Angular/D-Link DIR-615 firmwares are supported (no known SSID API; e.g. D-Link DIR-615 `.22` style is out of scope)

### API
- `POST /api/scan` `{start_ip, stop_ip, ports, timeout}` → `{connected, output_file}`
- `POST /api/ssid` `{targets?, usernames, passwords, timeout}` → `{results, output_text, output_file}`
- `GET /download/scan_result.txt`, `GET /download/connected.txt`, `GET /health`, `GET /api/last`
- CORS `*` on API responses

### Modules
- `app/app.py` — local server on `127.0.0.1:8765`/`0.0.0.0:8765`
- `app/scanner.py` — stdlib TCP-connect range scanner
- `app/router_ssid.py` — `probe_target`, `probe_all`

---

## License
Use only on networks you own/administer.
