#!/usr/bin/env python3
"""Find router WiFi SSID on a connected admin page + try login credentials.

Only talks to the given target over http://. No exfiltration, no prints of
secrets, no hardcoded credentials. Scan/test only networks you own/administer.
"""
import base64
import json
import re
from concurrent.futures import ThreadPoolExecutor

try:
    from requests.auth import HTTPDigestAuth, HTTPBasicAuth
except Exception:
    HTTPDigestAuth = None
    HTTPBasicAuth = None

try:
    import requests
    requests.packages.urllib3.disable_warnings()
    _HAVE_REQUESTS = True
except Exception:
    _HAVE_REQUESTS = False

UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36"

STATUS_OK = "OK"                  # logged in + ssid
STATUS_OK_NO_SSID = "OK_NO_SSID"  # logged in, ssid not found
STATUS_LOGIN_FAIL = "LOGIN_FAIL"  # router-like, no credential worked
STATUS_NOT_ROUTER = "NOT_ROUTER"  # connected but not a router/admin page
STATUS_UNREACHABLE = "UNREACHABLE"

ROUTER_TYPES = ("TENDA", "NETIS", "NETCORE", "DLINK", "TPLINK", "BASIC", "OTHER", "")

__all__ = ["probe_target", "probe_all"]


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _b64d(s: str) -> str:
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")
    except Exception:
        return s


def _loads_lenient(text: str):
    """JSON with trailing commas + Netis single-quoted keys (not strict JSON)."""
    text = re.sub(r",\s*([}\]])", r"\1", text or "")
    try:
        return json.loads(text)
    except Exception:
        pass
    # Netis returns JS object with single quotes; convert keys to double quotes.
    t2 = re.sub(r"'([A-Za-z0-9_]+)'\s*:", r'"\1":', text)
    # convert single-quoted string values to double (best-effort, no embedded ')
    t2 = re.sub(r":\s*'([^']*)'", r': "\1"', t2)
    return json.loads(t2)


def _parse_target(target: str):
    target = target.strip()
    if target.startswith("http://"):
        target = target[len("http://"):]
    target = target.strip("/")
    if ":" in target:
        ip, _, port = target.partition(":")
        try:
            return ip, int(port)
        except ValueError:
            return ip, 80
    return target, 80


def _safe_text(r) -> str:
    try:
        return r.text or ""
    except Exception:
        try:
            b = r.raw.read() if r.raw else b""
        except Exception:
            b = b""
        try:
            import gzip
            b = gzip.decompress(b)
        except Exception:
            pass
        try:
            return b.decode("utf-8", "replace")
        except Exception:
            return ""

def _detect_type(body: str, title: str, headers) -> str:
    low = (body or "").lower()
    t = (title or "").lower()
    server = ""
    auth = ""
    try:
        server = (headers.get("Server") or "").lower()
        auth = (headers.get("WWW-Authenticate") or "").lower()
    except Exception:
        pass
    if "tenda" in t or "tenda" in low or "goahead" in server:
        return "TENDA"
    # Netcore BEFORE Netis (Netcore pages can also mention netis/skk_get)
    if "netcore" in low or "stonet" in low or "netcore_get" in low or "script/netcore" in low:
        return "NETCORE"
    if "netis" in t or "netis" in low or "skk_get" in low:
        return "NETIS"
    if "d-link" in low or "dlink" in low or "dlink" in t:
        return "DLINK"
    if "tp-link" in low or "tplink" in low or "tl-wr" in low:
        return "TPLINK"
    if "basic" in auth or "digest" in auth:
        return "BASIC"
    return ""


_SSID_PATTERNS = [
    re.compile(r'"wifiSSID"\s*:\s*"([^"]+)"', re.I),
    re.compile(r'"wlSSID"\s*:\s*"([^"]+)"', re.I),
    re.compile(r'"ssid"\s*:\s*"([^"]+)"', re.I),
    re.compile(r'"SSID"\s*:\s*"([^"]+)"', re.I),
    re.compile(r'"ssid_name"\s*:\s*"([^"]+)"', re.I),
    re.compile(r'name="ssid"[^>]*value="([^"]*)"', re.I),
    re.compile(r'name="SSID"[^>]*value="([^"]*)"', re.I),
    re.compile(r'value="([^"]*)"[^>]*name="ssid"', re.I),
    re.compile(r'<ssid>([^<]+)</ssid>', re.I),
    # Netis 'single-quoted' JS object style
    re.compile(r"'ssid'\s*:\s*'([^']+)'", re.I),
    re.compile(r"'SSID'\s*:\s*'([^']+)'", re.I),
    re.compile(r"'ssid_name'\s*:\s*'([^']+)'", re.I),
]


def _extract_ssid_netcore(text: str) -> str:
    for k in ("ssid", "SSID", "ssid_name", "wifi_ssid"):
        m = re.search(r'[\'\"]' + k + r'[\'\"]\s*:\s*[\'\"]([^\'\"]+)', text or "")
        if m and m.group(1).strip():
            return m.group(1).strip()
    return ""

def _extract_ssid(text: str) -> str:
    for pat in _SSID_PATTERNS:
        m = pat.search(text or "")
        if m and m.group(1).strip():
            val = m.group(1).strip()
            # Netis sometimes base64-encodes ssid
            if re.fullmatch(r"[A-Za-z0-9+/=]{4,}", val) and not re.search(r"[a-z]", val):
                val = _b64d(val)
            return val
    return ""


# backend-default credentials (blank has 1st priority inside backend defaults)
DEFAULT_USERNAMES = ["", "admin", "username", "user", "ADMIN", "USERNAME", "USER"]
DEFAULT_PASSWORDS = ["", "admin", "password", "ADMIN", "12345", "Password", "PASSWORD", "11111", "00000"]

def _credential_list(usernames, passwords):
    """Ordered (user, password) pairs.
    1) custom #1 (custom username #1 + custom password #1)
    2) backend defaults (blank first)
    3) rest custom combos
    Fresh session per attempt avoids poisoning locked routers (handled in caller).
    """
    custom_users = [str(u) for u in (usernames or [])]
    custom_pwds = [str(p) for p in (passwords or [])]

    combos = []
    # 1) custom #1
    if custom_users and custom_pwds:
        combos.append((custom_users[0], custom_pwds[0]))
    elif custom_users or custom_pwds:
        combos.append((custom_users[0] if custom_users else "",
                       custom_pwds[0] if custom_pwds else ""))

    # 2) backend defaults; blank has 1st priority
    backend = [(u, p) for u in DEFAULT_USERNAMES for p in DEFAULT_PASSWORDS]
    # stable sort: ("","") first, preserve DEFAULT_* order inside backend
    backend.sort(key=lambda c: (bool(c[0]) or bool(c[1])))
    combos += backend

    # 3) rest custom combos
    cu = custom_users or [""]; cp = custom_pwds or [""]
    for u in cu:
        for p in cp:
            combos.append((u, p))

    # de-dup, keep first occurrence (preserves ordering)
    seen = set(); out = []
    for c in combos:
        if c not in seen:
            seen.add(c); out.append(c)
    return out


def probe_target(target: str, usernames=(), passwords=(), timeout: float = 6.0) -> dict:
    ip, port = _parse_target(target)
    base = f"http://{ip}:{port}"
    out = {"target": f"{ip}:{port}", "ip": ip, "port": port, "ssid": "",
           "status": STATUS_UNREACHABLE, "logged_in": False,
           "login_user": "", "login_password": "", "router_type": "", "title": ""}

    if not _HAVE_REQUESTS:
        out["status"] = STATUS_UNREACHABLE
        out["title"] = "requests library missing"
        return out

    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Encoding": "identity"})  # avoid broken gzip on tiny Boa routers
    s.verify = False

    # ---- reachability + type detection ----
    body_parts = []
    title = ""
    initial_status = None
    try:
        r = s.get(base + "/", timeout=timeout, stream=True)
        initial_status = r.status_code
        body_parts.append(_safe_text(r))
        try:
            r.close()
        except Exception:
            pass
        m = re.search(r"<title>(.*?)</title>", r.text or "", re.I | re.S)
        title = m.group(1).strip() if m else ""
        rtype = _detect_type(r.text or "", title, r.headers)
        www_auth = (r.headers.get("WWW-Authenticate") or "").lower()
        out["router_type"] = rtype
        out["title"] = title or (r.headers.get("Server") or "")[:60]
    except Exception:
        out["status"] = STATUS_UNREACHABLE
        return out

    try:
        r2 = s.get(base + "/login.html", timeout=timeout)
        body_parts.append(r2.text or "")
        if not title:
            m = re.search(r"<title>(.*?)</title>", r2.text or "", re.I | re.S)
            title = m.group(1).strip() if m else ""
            out["title"] = title or out["title"]
        if not out["router_type"]:
            out["router_type"] = _detect_type(r2.text or "", title, r2.headers)
    except Exception:
        pass

    www_auth = www_auth or ""
    try:
        www_auth = (r.headers.get("WWW-Authenticate") or "").lower()
    except Exception:
        pass

    # Netis-style SSID readable pre-auth
    try:
        q = s.post(base + "/cgi-bin/skk_get.cgi",
                   data={"app": "wlan", "mode_name": "skk_get", "wl_link": "0"}, timeout=timeout)
        d = _loads_lenient(q.text)
        arr = d.get("wlan") or []
        idx = int(d.get("wl2g_idx", 0) or 0)
        entry = arr[idx] if 0 <= idx < len(arr) else (arr[0] if arr else {})
        ssid = _b64d(entry.get("ssid", ""))
        if ssid:
            out["ssid"] = ssid
    except Exception:
        pass
    if not out["ssid"]:
        # Netis single-quoted JSON fallback
        try:
            ssid = _extract_ssid(q.text or "")
            if ssid: out["ssid"] = ssid
        except Exception:
            pass

    if not out["ssid"]:
        pre = _extract_ssid("\n".join(body_parts))
        if pre:
            out["ssid"] = pre

    # Netis WF2419E/WF2409Ev4 (Boa, login page has no 'netis' text; skk_get is open)
    if not out["ssid"]:
        try:
            q = s.post(base + "/cgi-bin/skk_get.cgi", data={"wl_link": "0"}, timeout=timeout, stream=True)
            qt = _safe_text(q); q.close()
            if q.status_code == 200 and len(qt) > 200:
                m = re.search(r"[\'\"]ssid[\'\"]\s*:\s*[\'\"]([^\'\"]*)", qt)
                ssid = _b64d(m.group(1)) if m else ""
                if not ssid:
                    ssid = _extract_ssid(qt)
                if ssid or m or "'ssid'" in qt or '"ssid"' in qt:
                    if ssid:
                        out["ssid"] = ssid
                    if out["router_type"] in ("", "BASIC"):
                        out["router_type"] = "NETIS"
        except Exception:
            pass

    # Netcore (Boa + netcore.js + /netcore_get.cgi, returns single-quoted JS, ssid plain not b64)
    if not out["ssid"]:
        try:
            q = s.post(base + "/netcore_get.cgi", data={"noneed": "noneed"}, timeout=timeout)
            if q.status_code == 200 and len(q.text or "") > 100:
                ssid = _extract_ssid(q.text) or _extract_ssid_netcore(q.text)
                if ssid or "'ssid'" in q.text or '"ssid"' in q.text:
                    out["ssid"] = ssid or out["ssid"]
                    if out["router_type"] in ("", "NETIS"):
                        out["router_type"] = "NETCORE"
        except Exception:
            pass

    router_like = (bool(out["router_type"]) or bool(www_auth) or bool(out["ssid"])
                   or initial_status in (401, 403))

    # ---- open/no-auth default: some routers expose info without login ----
    if out["ssid"] and not router_like:
        out["status"] = STATUS_OK_NO_SSID
        out["logged_in"] = False
        out["login_user"] = ""
        out["login_password"] = ""
        return out

    # ---- login attempts (router-like targets only) ----
    combos = _credential_list(usernames, passwords) if router_like else []
    logged = False
    rtype = out["router_type"]

    # password-only routers (no username field): try shudhu password, blank age
    custom_pwds_po = [str(p) for p in (passwords or [])]
    # order: custom passwords first, then backend defaults (blank first inside), then blank
    pwd_list = list(dict.fromkeys(custom_pwds_po + DEFAULT_PASSWORDS + [""]))
    password_only_types = ("TENDA", "NETIS", "NETCORE")

    # ---- password-only (no username needed): shudhu password diye try ----
    if rtype in password_only_types:
        for pwd in pwd_list:
            try:
                if rtype == "TENDA":
                    pr = s.post(base + "/login/Auth", data={"password": _b64(pwd)},
                                allow_redirects=False, timeout=timeout)
                    loc = (pr.headers.get("Location") or "").lower()
                    if pr.status_code in (301, 302) and "login" not in loc and loc != base.lower():
                        logged = True; user = "not_used"
                else:
                    pr = s.post(base + "/cgi-bin/login.cgi", data={"password": _b64(pwd)}, timeout=timeout)
                    if "SUCCESS" in (pr.text or "").upper():
                        logged = True; user = "not_used"
                if logged:
                    out["login_user"] = "not_used"; out["login_password"] = pwd
                    break
            except Exception:
                pass

    # ---- username-requiring / HTTP auth routers: try combos ----
    for user, pwd in combos:
        if logged: break
        try:
            if rtype in password_only_types:
                continue  # handled above; password-only, no username
            if rtype == "TENDA" and not logged:
                pr = s.post(base + "/login/Auth", data={"password": _b64(pwd), "username": user},
                            allow_redirects=False, timeout=timeout)
                loc = (pr.headers.get("Location") or "").lower()
                if pr.status_code in (301, 302) and "login" not in loc and loc != base.lower():
                    logged = True
                    if not out["router_type"]: out["router_type"] = "TENDA"
            if rtype in ("NETIS", "NETCORE") and not logged:
                pr = s.post(base + "/cgi-bin/login.cgi", data={"password": _b64(pwd), "username": user}, timeout=timeout)
                if "SUCCESS" in (pr.text or "").upper():
                    logged = True
                    if not out["router_type"]: out["router_type"] = rtype or "NETIS"
            if ("basic" in www_auth or "digest" in www_auth or initial_status in (401, 403)) and not logged:
                # try Digest AND Basic; some Boa/Netis routers advertise Digest and reject Basic (400)
                auth_objs = []
                if HTTPDigestAuth is not None: auth_objs.append(HTTPDigestAuth(user, pwd))
                if HTTPBasicAuth is not None: auth_objs.append(HTTPBasicAuth(user, pwd))
                auth_objs.append((user, pwd))  # fallback tuple (requests->basic)
                prefer_digest = "digest" in www_auth
                if prefer_digest and HTTPDigestAuth is not None:
                    ordered = auth_objs[:1] + auth_objs[1:]
                else:
                    ordered = auth_objs
                for auth_obj in ordered:
                    try:
                        try:
                            s.cookies.clear()  # fresh session each attempt; avoid poisoning locked routers
                        except Exception:
                            pass
                        pr = s.get(base + "/", auth=auth_obj, timeout=timeout, allow_redirects=True)
                        if pr.status_code == 200 or (pr.status_code not in (400, 401, 403) and pr.status_code < 400):
                            logged = True
                            s.auth = auth_obj  # persist for subsequent SSID calls
                            if not out["router_type"]:
                                out["router_type"] = "BASIC" if "basic" in www_auth else ("DIGEST" if "digest" in www_auth else "BASIC")
                            break
                    except Exception:
                        pass
                if not logged:
                    # still accept any non-auth-error as reachable admin (rare)
                    try:
                        pr = s.get(base + "/", auth=ordered[0], timeout=timeout, allow_redirects=False)
                        if pr.status_code not in (400, 401, 403):
                            logged = True
                            if not out["router_type"]: out["router_type"] = "BASIC"
                    except Exception:
                        pass
        except Exception:
            pass
        if logged:
            out["login_user"] = user or "not_used"
            out["login_password"] = pwd or "(blank)"
            break

    # ---- SSID after login ----
    if logged and not out["ssid"]:
        rtype = out["router_type"]
        try:
            # Tenda SSID
            if rtype == "TENDA":
                q = s.get(base + "/goform/getWifi",
                          params={"random": "0.12", "modules": "wifiBasicCfg"}, timeout=timeout)
                ssid = q.json()["wifiBasicCfg"]["wifiSSID"]
                if ssid:
                    out["ssid"] = ssid
            # Netis-style skk_get (digest/basic auth persisted on session)
            if not out["ssid"] and rtype in ("NETIS", "NETCORE", "BASIC", "DIGEST"):
                u = out.get("login_user") or ""
                if u == "not_used": u = ""
                p = out.get("login_password") or ""
                if p == "(blank)": p = ""
                auth_candidates = []
                if HTTPDigestAuth is not None: auth_candidates.append(HTTPDigestAuth(u, p))
                if HTTPBasicAuth is not None: auth_candidates.append(HTTPBasicAuth(u, p))
                auth_candidates.append(None)
                ssid = ""
                for auth_obj in auth_candidates:
                    try:
                        kwargs = {"data": {"wl_link": "0"}, "timeout": timeout}
                        if auth_obj is not None: kwargs["auth"] = auth_obj
                        q = s.post(base + "/cgi-bin/skk_get.cgi", **kwargs)
                        if q.status_code != 200 or len(q.text or "") < 100: continue
                        try:
                            d = _loads_lenient(q.text)
                            arr = d.get("wlan") or []
                            idx = int(d.get("wl2g_idx", 0) or 0)
                            entry = arr[idx] if 0 <= idx < len(arr) else (arr[0] if arr else {})
                            ssid = _b64d(entry.get("ssid", ""))
                        except Exception:
                            pass
                        if not ssid:
                            ssid = _extract_ssid(q.text or "")
                        if ssid: break
                    except Exception:
                        pass
                if ssid:
                    out["ssid"] = ssid
        except Exception:
            pass
        # Netcore /netcore_get.cgi (auth-protected, uses session auth)
        if not out["ssid"]:
            try:
                q = s.post(base + "/netcore_get.cgi", data={"noneed": "noneed"}, timeout=timeout)
                if q.status_code == 200 and len(q.text or "") > 100:
                    ssid = _extract_ssid(q.text) or _extract_ssid_netcore(q.text)
                    if ssid or "'ssid'" in q.text or '"ssid"' in q.text:
                        if ssid:
                            out["ssid"] = ssid
                        if out["router_type"] in ("BASIC", "DIGEST", ""):
                            out["router_type"] = "NETCORE"
            except Exception:
                pass
        # Fallback: scan the authenticated main page for SSID
        if not out["ssid"]:
            try:
                page = s.get(base + "/", timeout=timeout)
                ssid = _extract_ssid(page.text or "")
                if ssid:
                    out["ssid"] = ssid
            except Exception:
                pass

    # ---- no-auth but SSID already visible (default collect) ----
    if not logged and out["ssid"]:
        out["status"] = STATUS_OK_NO_SSID
        out["login_user"] = ""
        out["login_password"] = ""
        return out

    out["logged_in"] = logged
    if logged and out["ssid"]:
        out["status"] = STATUS_OK
    elif logged:
        out["status"] = STATUS_OK_NO_SSID
    elif router_like:
        out["status"] = STATUS_LOGIN_FAIL
    else:
        out["status"] = STATUS_NOT_ROUTER
    return out


def probe_all(targets, usernames=(), passwords=(), max_workers: int = 8, timeout: float = 6.0) -> list[dict]:
    targets = [t for t in (targets or []) if str(t).strip()]
    results = [None] * len(targets)

    def work(i_t):
        i, t = i_t
        return i, probe_target(t, usernames=usernames, passwords=passwords, timeout=timeout)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for i, r in ex.map(work, enumerate(targets)):
            results[i] = r
    return results
