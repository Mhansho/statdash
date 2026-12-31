#!/usr/bin/env python3
"""
statdash — a tiny, dependency-free server status dashboard.

One file, two roles:

  hub    serves the dashboard page and collects reports from agents
  agent  sends this machine's CPU / RAM / disk / network stats to a hub

Run it with no arguments for the interactive installer:

    sudo python3 statdash.py

It asks a few questions, writes a config, installs a systemd service and
starts it.  Managed commands:

    statdash.py --run        run in the foreground (what systemd calls)
    statdash.py --uninstall  stop the service and remove config
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------- constants

__version__ = "2.2.0"

UPDATE_URL = ("https://raw.githubusercontent.com/Mhansho/statdash/"
              "main/statdash.py")

CONFIG_DIR = os.environ.get("STATDASH_DIR", "/etc/statdash")
CONFIG_PATH = os.environ.get("STATDASH_CONFIG", os.path.join(CONFIG_DIR, "config.json"))
SERVICE_NAME = "statdash"
DEFAULT_PORT = 8899
OFFLINE_AFTER = 180          # seconds without a report -> OFFLINE
REPORT_EVERY = 60            # agent report interval
MAX_NODES = 256              # bound hub memory if reports invent node ids
MAX_REPORT_BODY = 65536      # reports are query-string only; bodies are drained
SESSION_COOKIE = "statdash_session"
SESSION_DAYS = 30
LOGIN_MAX_FAILURES = 5       # failed logins per IP before a lockout
LOGIN_LOCKOUT = 300          # seconds an IP stays locked out
MAX_SERVICES = 200           # bound one report's service list
REPORT_SIGNATURE_WINDOW = 300  # seconds a signed report stays valid
MAX_REPORT_NONCES = 10000    # bound replay-protection memory on the hub
SERVICE_STATES = ("running", "stopped", "failed", "unknown")
CADDYFILE = "/etc/caddy/Caddyfile"


# --------------------------------------------------------------- dashboard

HTML_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>statdash</title>
<script>try{if(localStorage.getItem("statdash-theme")==="light")document.documentElement.dataset.theme="light";}catch(e){}</script>
<style>
:root{--bg:#0a0e14;--card:#11161d;--text:#e6edf3;--muted:#8b949e;--border:#30363d;--track:#21262d;--accent:#58a6ff}
html[data-theme="light"]{--bg:#f6f8fa;--card:#ffffff;--text:#1f2328;--muted:#656d76;--border:#d0d7de;--track:#eaeef2;--accent:#0969da}
body{background:var(--bg);color:var(--text);font-family:sans-serif;margin:0;padding:12px}
.top{display:flex;align-items:center;justify-content:center;gap:12px;max-width:600px;margin:0 auto}
h1{font-size:22px;margin:10px 0}
#theme{background:var(--card);color:var(--text);border:1px solid var(--border);border-radius:20px;padding:6px 14px;font-size:14px;cursor:pointer}
.card{border:1px solid var(--border);border-radius:12px;padding:12px;margin:12px auto;max-width:600px;background:var(--card)}
.on{color:#3fb950}.off{color:#f85149}
.big{font-size:28px;font-weight:bold;text-align:center}
small{color:var(--muted)}
.metrics{display:flex;flex-wrap:wrap;justify-content:space-around;gap:10px;margin-top:10px}
.metric{display:flex;align-items:center;gap:8px}
.mlabel{text-align:right}
.mlabel b{display:block}
.mlabel small{white-space:nowrap}
.ring{position:relative;width:64px;height:64px;flex:none}
.ring svg{width:64px;height:64px;transform:rotate(-90deg)}
.ring circle{fill:none;stroke-width:7}
.ring .track{stroke:var(--track)}
.ring .value{stroke:var(--accent);stroke-linecap:round}
.ring .warn{stroke:#d29922}
.ring .danger{stroke:#f85149}
.ring b{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:15px}
.net{font-size:15px;margin-top:10px;text-align:center}
.age{text-align:center}
.tabs{display:flex;justify-content:center;gap:8px;margin:4px auto 0}
.tab{background:var(--card);color:var(--muted);border:1px solid var(--border);border-radius:20px;padding:7px 20px;font-size:15px;cursor:pointer}
.tab.active{color:var(--text);border-color:var(--accent);font-weight:bold}
.svc{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:10px;justify-content:center}
.svc span{font-size:15px;white-space:nowrap}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.dot.running{background:#3fb950}.dot.failed{background:#f85149}
.dot.stopped{background:#8b949e}.dot.unknown{background:#d29922}
a{color:var(--muted)}
</style></head><body>
<div class="top"><h1>Server Status</h1><button id="theme" type="button"></button></div>
<div class="tabs"><button class="tab active" id="tab-servers" type="button">Servers</button><button class="tab" id="tab-services" type="button">Services</button></div>
<div id="box"><div class="card">loading...</div></div>
<script>
var LABELS=__LABELS__;
function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function gb(v){return parseFloat(Number(v||0).toFixed(1));}
function capacity(used,total){
  if(!total)return "";
  if(used)return gb(used)+" / "+gb(total)+" GB";
  return gb(total)+" GB";
}
function ring(val){
  var c=163.4,off=(c*(1-val/100)).toFixed(1);
  var cls=val>=85?"value danger":(val>=65?"value warn":"value");
  return '<div class="ring"><svg viewBox="0 0 64 64"><circle class="track" cx="32" cy="32" r="26"/><circle class="'+cls+'" cx="32" cy="32" r="26" stroke-dasharray="'+c+'" stroke-dashoffset="'+off+'"/></svg><b>'+val+'%</b></div>';
}
var view="servers";
function renderServices(d,now){
  var keys=Object.keys(d).sort(),h="",any=false;
  for(var i=0;i<keys.length;i++){
    var sid=keys[i],v=d[sid],list=v.services||[];
    if(!list.length)continue;
    any=true;
    var age=Math.max(0,Math.floor(now-(v.ts||now)));
    var ok=age<__OFFLINE_AFTER__;
    h+='<div class="card"><div class="big">'+esc(LABELS[sid]||sid)+' '+(ok?'<span class="on">ONLINE</span>':'<span class="off">OFFLINE</span>')+'</div><div class="svc">';
    for(var j=0;j<list.length;j++){
      var st=list[j].state||"unknown";
      var extra=list[j].count>1?' ('+(list[j].running||0)+'/'+list[j].count+')':'';
      h+='<span><i class="dot '+esc(st)+'"></i>'+esc(list[j].name)+extra+' <small>'+esc(st)+'</small></span>';
    }
    h+='</div></div>';
  }
  if(!any)h='<div class="card">no services monitored yet</div>';
  document.getElementById("box").innerHTML=h;
}
function render(d,now){
  if(view==="services"){renderServices(d,now);return;}
  var keys=Object.keys(d).sort();
  if(!keys.length){document.getElementById("box").innerHTML='<div class="card">waiting...</div>';return;}
  var h="";
  for(var i=0;i<keys.length;i++){
    var sid=keys[i],v=d[sid];
    var age=Math.max(0,Math.floor(now-(v.ts||now)));
    var ok=age<__OFFLINE_AFTER__;
    var st=ok?'<span class="on">ONLINE</span>':'<span class="off">OFFLINE</span>';
    var name=esc(LABELS[sid]||sid);
    h+='<div class="card"><div class="big">'+name+' '+st+'</div><div class="metrics">';
    var rows=[
      ["cpu",v.cpu||0,v.cpu_cores?v.cpu_cores+(v.cpu_cores===1?" core":" cores"):""],
      ["ram",v.ram||0,capacity(v.ram_used_gb,v.ram_total_gb)],
      ["disk",v.disk||0,capacity(v.disk_used_gb,v.disk_total_gb)]
    ];
    for(var j=0;j<rows.length;j++){
      var val=Math.max(0,Math.min(100,Number(rows[j][1])||0));
      h+='<div class="metric"><div class="mlabel"><b>'+rows[j][0]+'</b><small>'+(rows[j][2]||"&nbsp;")+'</small></div>'+ring(val)+'</div>';
    }
    h+='</div><div class="net">\u2191 net up : '+(v.up||0)+' kb/s | \u2193 net down : '+(v.down||0)+' kb/s</div>';
    h+='<div class="age"><small>'+age+' sec ago</small></div></div>';
  }
  document.getElementById("box").innerHTML=h;
}
var lastData=null;
function load(){
  var x=new XMLHttpRequest();
  x.open("GET","/data",true);
  x.onreadystatechange=function(){
    if(x.readyState===4&&x.status===200){
      try{lastData=JSON.parse(x.responseText);render(lastData,Date.now()/1000);}catch(e){}
    }else if(x.readyState===4&&x.status===401){
      window.location.href="/";
    }else if(x.readyState===4&&lastData){
      render(lastData,Date.now()/1000);
    }
  };
  x.send();
}
var themeBtn=document.getElementById("theme");
function themeLabel(){themeBtn.textContent=document.documentElement.dataset.theme==="light"?"\u263e Dark":"\u2600 Light";}
themeBtn.onclick=function(){
  var next=document.documentElement.dataset.theme==="light"?"dark":"light";
  document.documentElement.dataset.theme=next;
  try{localStorage.setItem("statdash-theme",next);}catch(e){}
  themeLabel();
};
themeLabel();
function setView(next){
  view=next;
  document.getElementById("tab-servers").className="tab"+(next==="servers"?" active":"");
  document.getElementById("tab-services").className="tab"+(next==="services"?" active":"");
  if(lastData)render(lastData,Date.now()/1000);
}
document.getElementById("tab-servers").onclick=function(){setView("servers");};
document.getElementById("tab-services").onclick=function(){setView("services");};
load();
setInterval(load,15000);
</script>
<p style="text-align:center"><small>statdash __VERSION__ · <a href="/logout">logout</a></small></p></body></html>
"""

# Shown instead of an HTTP Basic Auth challenge when a browser has no
# session yet: in-app browsers (e.g. Telegram's) often never display the
# Basic Auth prompt and just show the bare 401 page.
LOGIN_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>statdash login</title>
<script>try{if(localStorage.getItem("statdash-theme")==="light")document.documentElement.dataset.theme="light";}catch(e){}</script>
<style>
:root{--bg:#0a0e14;--card:#11161d;--text:#e6edf3;--muted:#8b949e;--border:#30363d;--accent:#58a6ff}
html[data-theme="light"]{--bg:#f6f8fa;--card:#ffffff;--text:#1f2328;--muted:#656d76;--border:#d0d7de;--accent:#0969da}
body{background:var(--bg);color:var(--text);font-family:sans-serif;margin:0;padding:12px}
.card{border:1px solid var(--border);border-radius:12px;padding:20px;margin:60px auto;max-width:340px;background:var(--card)}
h1{font-size:22px;text-align:center;margin-top:0}
label{display:block;margin:14px 0 4px 0;color:var(--muted);font-size:14px}
input{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-size:16px}
button{width:100%;margin-top:20px;padding:11px;border:0;border-radius:8px;background:var(--accent);color:#fff;font-size:16px;font-weight:bold}
.err{color:#f85149;text-align:center}
</style></head><body>
<div class="card"><h1>statdash</h1>
__ERROR__
<form method="post" action="/login">
<label for="user">Username</label>
<input id="user" name="user" autocomplete="username" autocapitalize="none" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Log in</button>
</form></div></body></html>
"""


# ------------------------------------------------------------------ config

def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_config(cfg):
    directory = os.path.dirname(os.path.abspath(CONFIG_PATH))
    os.makedirs(directory, exist_ok=True)
    # Create the temp file mode 600 from the start: it holds the password,
    # so there must be no window where it exists with wider permissions.
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".config-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, CONFIG_PATH)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _token_hash(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def create_agent_token(cfg, name):
    """Create a per-agent token; only its hash is stored in the config."""
    token = secrets.token_urlsafe(32)
    agents = cfg.setdefault("agents", {})
    agents[name] = {
        "token_hash": _token_hash(token),
        "token_hint": token[:4] + "..." + token[-4:],
        "created": int(time.time()),
    }
    return token


def agent_for_token(cfg, token):
    if not token:
        return None
    digest = _token_hash(token)
    for name, info in (cfg.get("agents") or {}).items():
        if isinstance(info, dict) and hmac.compare_digest(
                digest, str(info.get("token_hash", ""))):
            return name
    return None


# Signed reports: the agent proves it holds its token without sending
# the token itself. The HMAC key is the token's SHA-256 digest, which
# is exactly what the hub already stores, so existing tokens keep
# working and the hub still never stores a usable token. A timestamp
# bounds how long a captured report can be replayed, and a random
# nonce makes each report single-use inside that window.
REPORT_NONCES = {}           # (identity, nonce) -> expiry epoch
REPORT_NONCES_LOCK = threading.Lock()


def _report_signature(key_hex, params):
    canonical = urllib.parse.urlencode(sorted(
        (str(key), str(value)) for key, value in params.items()))
    message = ("statdash-report-v1\n" + canonical).encode()
    return hmac.new(bytes.fromhex(key_hex), message,
                    hashlib.sha256).hexdigest()


def sign_report(token, params, ts=None, nonce=None):
    """Return report params signed with the agent token (not sent)."""
    signed = {str(key): str(value) for key, value in params.items()}
    signed.pop("token", None)
    signed.pop("sig", None)
    signed["ts"] = str(int(time.time()) if ts is None else int(ts))
    signed["nonce"] = nonce or secrets.token_urlsafe(18)
    signed["sig"] = _report_signature(_token_hash(token), signed)
    return signed


def _signed_report_identity(cfg, params, now=None):
    """Verify a signed report.

    Returns (agent_name, False) for a per-agent token, (None, True)
    for the legacy shared token, or None when the signature, the
    timestamp or the nonce does not check out. The nonce is only
    claimed by _claim_report_nonce once the caller has also passed
    any other check, so a rejected attempt cannot burn it.
    """
    if "token" in params:
        return None
    signature = str(params.get("sig", ""))
    nonce = str(params.get("nonce", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", signature):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce):
        return None
    try:
        ts = int(params.get("ts", ""))
    except (TypeError, ValueError):
        return None
    now = int(time.time()) if now is None else int(now)
    if abs(now - ts) > REPORT_SIGNATURE_WINDOW:
        return None
    unsigned = {key: value for key, value in params.items()
                if key != "sig"}
    # Check every agent so timing does not reveal which one matched.
    matched = None
    for name, info in (cfg.get("agents") or {}).items():
        key_hex = str(info.get("token_hash", "")) \
            if isinstance(info, dict) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", key_hex):
            continue
        if hmac.compare_digest(
                _report_signature(key_hex, unsigned), signature):
            matched = name
    if matched is not None:
        return matched, False
    shared = cfg.get("token")
    if shared and hmac.compare_digest(
            _report_signature(_token_hash(shared), unsigned), signature):
        return None, True
    return None


def _claim_report_nonce(identity, params, now=None):
    """Record a signed report's nonce; False when it was replayed."""
    now = int(time.time()) if now is None else int(now)
    key = (str(identity), str(params.get("nonce", "")))
    with REPORT_NONCES_LOCK:
        expired = [seen for seen, expiry in REPORT_NONCES.items()
                   if expiry < now]
        for seen in expired:
            del REPORT_NONCES[seen]
        if key in REPORT_NONCES or len(REPORT_NONCES) >= MAX_REPORT_NONCES:
            return False
        REPORT_NONCES[key] = int(params.get("ts", now)) \
            + REPORT_SIGNATURE_WINDOW
        return True


# --------------------------------------------------------------------- hub

DATA = {}
DATA_LOCK = threading.Lock()
CFG = {}
LOGIN_FAILURES = {}          # ip -> [failure count, locked-until epoch]
LOGIN_LOCK = threading.Lock()


class HubHandler(BaseHTTPRequestHandler):
    server_version = "statdash/%s" % __version__
    # Drop idle/abandoned clients instead of blocking the whole server on them.
    timeout = 15

    def _credentials(self):
        return str(CFG.get("user", "")), str(CFG.get("password", ""))

    def _check_credentials(self, got_user, got_password):
        user, password = self._credentials()
        return (hmac.compare_digest(got_user.encode(), user.encode())
                and hmac.compare_digest(got_password.encode(),
                                        password.encode()))

    def _authorized(self):
        """HTTP Basic Auth, as agents have always used for /report."""
        user, _password = self._credentials()
        if not user:
            return True
        scheme, _, credentials = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "basic" or not credentials.strip():
            return False
        try:
            raw = base64.b64decode(credentials.strip(), validate=True)
        except Exception:
            return False
        if b":" not in raw:
            return False
        got_user, _, got_password = raw.partition(b":")
        user_b, password_b = user.encode(), _password.encode()
        return (hmac.compare_digest(got_user, user_b)
                and hmac.compare_digest(got_password, password_b))

    def _session_token(self, expiry):
        # Signed with a key derived from the credentials, so changing the
        # password invalidates every existing session and no server-side
        # session storage is needed.
        user, password = self._credentials()
        key = hashlib.sha256(
            ("statdash\0%s\0%s" % (user, password)).encode()).digest()
        signature = hmac.new(key, str(expiry).encode(),
                             hashlib.sha256).hexdigest()
        return "%d.%s" % (expiry, signature)

    def _has_session(self):
        user, _password = self._credentials()
        if not user:
            return True
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return False
        morsel = cookie.get(SESSION_COOKIE)
        if morsel is None:
            return False
        expiry_text, _, _signature = morsel.value.partition(".")
        try:
            expiry = int(expiry_text)
        except ValueError:
            return False
        if expiry < int(time.time()):
            return False
        return hmac.compare_digest(morsel.value, self._session_token(expiry))

    def _authorized_browser(self):
        """Dashboard access: Basic Auth still works, or a login session."""
        return self._authorized() or self._has_session()

    def _client_ip(self):
        return self.client_address[0] if self.client_address else "?"

    def _login_locked(self):
        with LOGIN_LOCK:
            entry = LOGIN_FAILURES.get(self._client_ip())
            return bool(entry and entry[1] > time.time())

    def _login_failed(self):
        now = time.time()
        with LOGIN_LOCK:
            # Bound memory: forget entries whose lockout has expired.
            for ip in [key for key, value in LOGIN_FAILURES.items()
                       if value[1] and value[1] <= now]:
                del LOGIN_FAILURES[ip]
            entry = LOGIN_FAILURES.setdefault(self._client_ip(), [0, 0])
            entry[0] += 1
            if entry[0] >= LOGIN_MAX_FAILURES:
                entry[0] = 0
                entry[1] = now + LOGIN_LOCKOUT

    def _login_succeeded(self):
        with LOGIN_LOCK:
            LOGIN_FAILURES.pop(self._client_ip(), None)

    def _too_many_logins(self):
        self._send(429, b"429 Too Many Login Attempts\n",
                   headers={"Retry-After": str(LOGIN_LOCKOUT)})

    def _session_cookie_header(self, value, max_age):
        parts = ["%s=%s" % (SESSION_COOKIE, value), "Path=/", "HttpOnly",
                 "SameSite=Lax", "Max-Age=%d" % max_age]
        # Only mark Secure behind an HTTPS proxy; on plain http://IP:port
        # a Secure cookie would never be sent back.
        if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
            parts.append("Secure")
        return "; ".join(parts)

    def _send(self, status, body=b"", content_type="text/plain; charset=utf-8",
              headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _redirect(self, location, headers=None):
        merged = {"Location": location}
        merged.update(headers or {})
        self._send(303, b"", headers=merged)

    def _login_page(self, error=False):
        message = ('<p class="err">Wrong username or password.</p>'
                   if error else "")
        page = LOGIN_PAGE.replace("__ERROR__", message)
        self._send(401 if error else 200, page.encode(),
                   "text/html; charset=utf-8")

    def _need_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="statdash", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "17")
        self.end_headers()
        self.wfile.write(b"401 Unauthorized\n")

    def _read_body(self, maximum):
        """Read a request body up to `maximum` bytes, or None if unusable."""
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError:
            return None
        if length < 0 or length > maximum:
            return None
        chunks = []
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(8192, remaining))
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _drain_body(self):
        """Read and discard a report body; return False if it is unusable."""
        return self._read_body(MAX_REPORT_BODY) is not None

    def _do_login(self):
        user, _password = self._credentials()
        if not user:
            self._redirect("/")
            return
        body = self._read_body(8192)
        if body is None:
            self._send(413, b"413 Payload Too Large\n")
            return
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"),
                                     keep_blank_values=True)
        if self._login_locked():
            self._too_many_logins()
            return
        if not self._check_credentials(form.get("user", [""])[0],
                                       form.get("password", [""])[0]):
            self._login_failed()
            self._login_page(error=True)
            return
        self._login_succeeded()
        max_age = SESSION_DAYS * 24 * 60 * 60
        token = self._session_token(int(time.time()) + max_age)
        self._redirect("/", headers={
            "Set-Cookie": self._session_cookie_header(token, max_age)})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            self._do_login()
            return
        if parsed.path != "/report":
            self._send(404, b"404 Not Found\n")
            return
        if not self._drain_body():
            self._send(413, b"413 Payload Too Large\n")
            return
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        token = query.get("token", [""])[0]

        # Per-agent tokens are created from the hub menu; reload the
        # config so a token added while the hub runs works at once.
        try:
            fresh = load_config()
            if isinstance(fresh.get("agents"), dict):
                CFG["agents"] = fresh["agents"]
        except Exception:
            pass
        if "sig" in query:
            # Signed report: the token itself never travels. Reject
            # duplicated parameters so what was signed is unambiguous.
            if any(len(values) != 1 for values in query.values()):
                self._send(403, b"403 Forbidden\n")
                return
            params = {key: values[0] for key, values in query.items()}
            identity = _signed_report_identity(CFG, params)
            if identity is None:
                self._send(403, b"403 Forbidden\n")
                return
            agent_name, shared_token = identity
            if shared_token and not self._authorized():
                self._need_auth()
                return
            if not _claim_report_nonce(agent_name or "shared", params):
                self._send(403, b"403 Forbidden\n")
                return
            node_id = agent_name or "".join(
                ch for ch in query.get("id", [""])[0].strip()[:32]
                if ch.isprintable()) or "unknown"
        elif agent_for_token(CFG, token):
            # Older agents still send their token; they keep working
            # until they update, then sign instead.
            node_id = agent_for_token(CFG, token)
        elif self._authorized():
            # Legacy agents still report with the dashboard credentials,
            # plus the optional shared token when one is configured.
            want_token = CFG.get("token")
            if want_token and not hmac.compare_digest(
                    token, str(want_token)):
                self._send(403, b"403 Forbidden\n")
                return
            node_id = "".join(
                ch for ch in query.get("id", [""])[0].strip()[:32]
                if ch.isprintable()) or "unknown"
        else:
            self._need_auth()
            return

        def finite_float(key):
            try:
                value = float(query.get(key, ["0"])[0])
            except (TypeError, ValueError):
                return 0.0
            return value if math.isfinite(value) else 0.0

        def num(key):
            return max(0, min(100, int(finite_float(key))))

        def rate(key, maximum=10 ** 9):
            return max(0, min(maximum, int(finite_float(key))))

        def capacity(key):
            return round(max(0.0, min(10 ** 7, finite_float(key))), 2)

        services = []
        for item in query.get("services", [""])[0].split(","):
            parts = item.split(":")
            if len(parts) < 2:
                continue
            name = "".join(ch for ch in parts[0].strip()[:64]
                           if ch.isprintable() and ch not in ",:")
            state = parts[1]
            if not name or state not in SERVICE_STATES:
                continue
            entry = {"name": name, "state": state}
            if len(parts) >= 4:
                try:
                    entry["running"] = max(0, min(MAX_SERVICES, int(parts[2])))
                    entry["count"] = max(0, min(MAX_SERVICES, int(parts[3])))
                except ValueError:
                    pass
            services.append(entry)
            if len(services) >= MAX_SERVICES:
                break

        hidden = []
        for item in query.get("hidden", [""])[0].split(","):
            parts = item.split(":")
            if len(parts) < 2:
                continue
            name = "".join(ch for ch in parts[0].strip()[:64]
                           if ch.isprintable() and ch not in ",:")
            if name and parts[1] in SERVICE_STATES:
                hidden.append({"name": name, "state": parts[1]})
            if len(hidden) >= MAX_SERVICES:
                break

        report = {
            "services": services,
            "hidden": hidden,
            "ip": self._client_ip(),
            "cpu": num("cpu"), "ram": num("ram"), "disk": num("disk"),
            "cpu_cores": rate("cpu_cores", maximum=100000),
            "ram_used_gb": capacity("ram_used_gb"),
            "ram_total_gb": capacity("ram_total_gb"),
            "disk_used_gb": capacity("disk_used_gb"),
            "disk_total_gb": capacity("disk_total_gb"),
            "up": rate("up"), "down": rate("down"), "ts": int(time.time()),
        }
        with DATA_LOCK:
            if node_id not in DATA and len(DATA) >= MAX_NODES:
                stale = [key for key, value in DATA.items()
                         if report["ts"] - value.get("ts", 0) > OFFLINE_AFTER]
                for key in stale:
                    del DATA[key]
            if node_id not in DATA and len(DATA) >= MAX_NODES:
                self._send(503, b"503 Too Many Nodes\n")
                return
            DATA[node_id] = report
        try:
            state_path = os.path.join(
                os.path.dirname(os.path.abspath(CONFIG_PATH)),
                "agents-state.json")
            snapshot = {}
            if os.path.exists(state_path):
                with open(state_path, "r", encoding="utf-8") as fh:
                    snapshot = json.load(fh)
            snapshot[node_id] = {
                "ip": report["ip"], "last_seen": report["ts"],
                "services": report["services"], "hidden": report["hidden"],
            }
            with open(state_path, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh)
        except Exception:
            pass

        self._send(200, b"ok")

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/logout":
            self._redirect("/", headers={
                "Set-Cookie": self._session_cookie_header("", 0)})
            return
        if path not in ("/", "/data"):
            self._send(404, b"404 Not Found\n")
            return
        if self.headers.get("Authorization") and self._login_locked():
            self._too_many_logins()
            return
        if not self._authorized_browser():
            if self.headers.get("Authorization"):
                # A wrong Basic Auth password counts toward the same
                # lockout as a wrong login-form password.
                self._login_failed()
            if path == "/data":
                # The dashboard script sends the browser back to "/",
                # which shows the login form.
                self._send(401, b"401 Unauthorized\n")
            else:
                self._login_page()
            return
        if self.headers.get("Authorization"):
            self._login_succeeded()

        if path == "/data":
            with DATA_LOCK:
                snapshot = {key: dict(value) for key, value in DATA.items()}
            self._send(200, json.dumps(snapshot).encode(),
                       "application/json")
            return

        labels = CFG.get("labels")
        if not isinstance(labels, dict):
            labels = {}
        # Escape characters that could break out of the <script> block.
        labels_json = (json.dumps(labels)
                       .replace("&", "\\u0026")
                       .replace("<", "\\u003c")
                       .replace(">", "\\u003e"))
        page = (HTML_PAGE.replace("__LABELS__", labels_json)
                .replace("__OFFLINE_AFTER__", str(OFFLINE_AFTER))
                .replace("__VERSION__", __version__))
        self._send(200, page.encode(), "text/html; charset=utf-8")

    def log_message(self, fmt, *args):
        pass


def run_hub():
    global CFG
    CFG = load_config()
    try:
        port = int(CFG.get("port", DEFAULT_PORT))
    except (TypeError, ValueError):
        sys.exit("invalid hub port in config: %r" % (CFG.get("port"),))
    if not 1 <= port <= 65535:
        sys.exit("invalid hub port in config: %r" % (port,))
    print("statdash hub %s listening on port %d" % (__version__, port),
          flush=True)
    ThreadingHTTPServer((str(CFG.get("bind", "0.0.0.0")), port),
                        HubHandler).serve_forever()


# ------------------------------------------------------------------- agent

def _read_cpu_times():
    with open("/proc/stat", "r", encoding="utf-8") as fh:
        fields = fh.readline().split()[1:]
    values = [int(x) for x in fields]
    if len(values) < 4:
        raise ValueError("unexpected /proc/stat format")
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    # guest/guest_nice (fields 9-10) are already counted in user/nice,
    # so summing every field would double-count them.
    return sum(values[:8]), idle


def _read_net_bytes():
    total_rx = total_tx = 0
    with open("/proc/net/dev", "r", encoding="utf-8") as fh:
        for line in fh:
            if ":" not in line:
                continue
            name, data = line.split(":", 1)
            if name.strip() == "lo":
                continue
            cols = data.split()
            if len(cols) >= 9:
                try:
                    total_rx += int(cols[0])
                    total_tx += int(cols[8])
                except ValueError:
                    continue
    return total_rx, total_tx


def _read_cpu_cores():
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def _read_mem():
    """Return (percent used, used GiB, total GiB)."""
    info = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            key, _, rest = line.partition(":")
            parts = rest.split()
            if not parts:
                continue
            try:
                info[key.strip()] = int(parts[0])
            except ValueError:
                continue
    total_kb = info.get("MemTotal") or 0
    available_kb = info.get("MemAvailable", info.get("MemFree", 0))
    if not total_kb:
        return 0, 0, 0
    used_kb = max(0, min(total_kb, total_kb - available_kb))
    percent = int(used_kb * 100 / total_kb)
    return percent, used_kb / 1024 / 1024, total_kb / 1024 / 1024


def _read_disk(path="/"):
    """Return (percent used, used GiB, total GiB)."""
    st = os.statvfs(path)
    total_blocks = st.f_blocks or 1
    used_blocks = max(0, min(total_blocks, st.f_blocks - st.f_bfree))
    percent = int(used_blocks * 100 / total_blocks)
    block_size = st.f_frsize or st.f_bsize
    gib = 1024 ** 3
    return (percent, used_blocks * block_size / gib,
            total_blocks * block_size / gib)


def collect_node_stats(state):
    """Return a stats dict and update the rolling `state` used for deltas."""
    now = time.time()

    total, idle = _read_cpu_times()
    cpu = 0
    if state.get("cpu_total") is not None:
        d_total = total - state["cpu_total"]
        d_idle = idle - state["cpu_idle"]
        if d_total > 0:
            d_idle = max(0, min(d_total, d_idle))
            cpu = max(0, min(100, int(100 * (d_total - d_idle) / d_total)))
    state["cpu_total"], state["cpu_idle"] = total, idle

    rx, tx = _read_net_bytes()
    up = down = 0
    if state.get("net_time") is not None:
        dt = now - state["net_time"]
        if dt >= 1:
            up = max(0, int((tx - state["net_tx"]) * 8 / dt / 1000))
            down = max(0, int((rx - state["net_rx"]) * 8 / dt / 1000))
    state["net_time"], state["net_rx"], state["net_tx"] = now, rx, tx

    ram, ram_used_gb, ram_total_gb = _read_mem()
    disk, disk_used_gb, disk_total_gb = _read_disk()
    return {
        "cpu": cpu,
        "cpu_cores": _read_cpu_cores(),
        "ram": ram,
        "ram_used_gb": round(ram_used_gb, 2),
        "ram_total_gb": round(ram_total_gb, 2),
        "disk": disk,
        "disk_used_gb": round(disk_used_gb, 2),
        "disk_total_gb": round(disk_total_gb, 2),
        "up": up,
        "down": down,
    }


def _systemctl_output(*args):
    try:
        result = subprocess.run(["systemctl"] + list(args),
                                capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout


def _service_state(active):
    return {"active": "running", "failed": "failed",
            "inactive": "stopped"}.get(active, "unknown")


def _unit_details(names):
    """Read each unit's description and ExecStart via systemctl show.

    This is how related services are recognised even when their names
    give nothing away: tunnel instances usually run the same binary
    with config files from the same folder.
    """
    details = {}
    if not names:
        return details
    output = _systemctl_output(
        "show", "-p", "Id", "-p", "Description", "-p", "ExecStart",
        "-p", "WorkingDirectory",
        *["%s.service" % name for name in names])
    current = {}
    for line in output.splitlines() + [""]:
        if not line.strip():
            unit = current.get("Id", "")
            if unit.endswith(".service"):
                details[unit[:-len(".service")]] = current
            current = {}
            continue
        key, _, value = line.partition("=")
        current[key] = value
    return details


def _group_label(name, detail):
    """Family label for a service, or None if it stands alone."""
    if "@" in name:
        return name.split("@", 1)[0]
    exec_start = (detail or {}).get("ExecStart", "")
    match = re.search(r"path=([^ ;]+)", exec_start)
    binary = os.path.basename(match.group(1)) if match else ""
    binary = re.sub(r"\.(py|sh)$", "", binary)
    haystack = (name + " " + (detail or {}).get("Description", "")).lower()
    if binary and binary.lower() in haystack and binary not in (
            "python", "python3", "bash", "sh", "node"):
        return binary
    prefix = re.split(r"[-_]", name, 1)[0]
    return prefix if prefix != name else None


def _aggregate(members):
    states = [member["state"] for member in members]
    running = states.count("running")
    if "failed" in states:
        state = "failed"
    elif running == len(states):
        state = "running"
    elif running:
        state = "unknown"
    elif all(item == "stopped" for item in states):
        state = "stopped"
    else:
        state = "unknown"
    return state, running


def group_services(services, details=None, manual_groups=None):
    """Collapse related services into one entry per family.

    Grouping uses, in order: manual groups from the config, the
    template prefix (backhaul@iran -> backhaul), the binary named in
    the unit's ExecStart when it also appears in the unit name or
    description (tunnel instances running one binary), and a shared
    name prefix.  A label only becomes a group when at least two
    services share it; member names never leave the agent.
    """
    details = details or {}
    manual = {}
    for label, members in (manual_groups or {}).items():
        for member in members or []:
            manual[str(member)] = str(label)
    labels = {}
    counts = {}
    for service in services:
        label = manual.get(service["name"]) or _group_label(
            service["name"], details.get(service["name"]))
        labels[service["name"]] = label
        if label:
            counts[label] = counts.get(label, 0) + 1
    grouped = {}
    order = []
    for service in services:
        label = labels[service["name"]]
        if not label or counts.get(label, 0) < 2:
            label = service["name"]
        if label not in grouped:
            grouped[label] = []
            order.append(label)
        grouped[label].append(service)
    result = []
    for label in order:
        members = grouped[label]
        state, running = _aggregate(members)
        result.append({
            "name": label, "state": state, "count": len(members),
            "running": running,
            "members": [member["name"] for member in members],
        })
    rank = {"running": 0, "failed": 1, "unknown": 2, "stopped": 3}
    result.sort(key=lambda item: (rank[item["state"]], item["name"]))
    return result


def discover_services():
    """List systemd services on this machine, grouped by family.

    Running and failed groups come first, then the rest alphabetically.
    Template units themselves (name@.service) and statdash are left
    out; template instances (name@iran.service) are grouped.
    """
    found = {}
    for line in _systemctl_output(
            "list-units", "--type=service", "--all",
            "--no-legend", "--plain").splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        name = parts[0][:-len(".service")]
        if name.endswith("@") or name == SERVICE_NAME:
            continue
        found[name] = _service_state(parts[2])
    for line in _systemctl_output(
            "list-unit-files", "--type=service",
            "--no-legend", "--plain").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].endswith(".service"):
            continue
        name = parts[0][:-len(".service")]
        if name.endswith("@") or name == SERVICE_NAME or parts[1] == "masked":
            continue
        found.setdefault(name, "stopped")
    services = [{"name": name, "state": state}
                for name, state in found.items()]
    return group_services(services, _unit_details(list(found)))


def collect_services(wanted, manual_groups=None):
    """Return grouped [{name, state, count, running}] to report.

    `wanted` is the config list: ["*"] means every service systemd
    knows about, anything else is an explicit list of service names
    (with or without the .service suffix), including names added by
    hand.  Related services collapse into one group entry, so member
    names (for example individual tunnels) are never reported.
    """
    if not wanted:
        return []
    if wanted == ["*"]:
        return discover_services()[:MAX_SERVICES]
    names = []
    for name in wanted:
        name = str(name).strip()
        if name.endswith(".service"):
            name = name[:-len(".service")]
        if name and name not in names:
            names.append(name)
    if not names:
        return []
    output = _systemctl_output(
        "is-active", *["%s.service" % name for name in names])
    states = output.split()
    services = []
    for index, name in enumerate(names[:MAX_SERVICES]):
        active = states[index] if index < len(states) else ""
        services.append({"name": name, "state": _service_state(active)})
    return group_services(services, _unit_details(names), manual_groups)


def collect_report_services(wanted, manual_groups=None):
    """Return (shown, hidden) individual services for one report.

    Shown are the monitored services, one line each with its own name
    (a tunnel's default name already carries its port).  Hidden are
    the other services discovered on this machine, so the hub menu
    can list what the dashboard does not show.
    """
    shown_groups = collect_services(wanted, manual_groups)
    shown_names = []
    for group in shown_groups:
        shown_names.extend(group.get("members", [group["name"]]))
    if wanted == ["*"]:
        return shown_groups, []
    # Re-read member states individually for the shown lines.
    shown = []
    if shown_names:
        output = _systemctl_output(
            "is-active", *["%s.service" % name for name in shown_names])
        states = output.split()
        for index, name in enumerate(shown_names[:MAX_SERVICES]):
            active = states[index] if index < len(states) else ""
            shown.append({"name": name, "state": _service_state(active)})
    hidden = []
    for group in discover_services():
        for name in group.get("members", [group["name"]]):
            if name not in shown_names:
                hidden.append({"name": name, "state": group["state"]})
    return shown, hidden[:MAX_SERVICES]


def choose_services(services, input_fn=input, print_fn=print):
    """Ask which discovered services to monitor; return the config list."""
    if not services:
        print_fn("\nno systemd services found on this server; "
                 "skipping service monitoring")
        return []
    print_fn("\nServices found on this server:")
    for index, service in enumerate(services, 1):
        label = service["name"]
        if service.get("count", 1) > 1:
            label += " (%d services)" % service["count"]
        print_fn("%3d. [%-7s] %s" % (index, service["state"], label))
    while True:
        answer = input_fn(
            'Which services do you want to monitor? '
            'Numbers separated by commas, "all", or "none": ').strip().lower()
        if answer == "all":
            return ["*"]
        if answer in ("", "none"):
            return []
        try:
            picked = [int(part) for part in answer.replace(" ", ",").split(",")
                      if part]
        except ValueError:
            picked = []
        if picked and all(1 <= number <= len(services) for number in picked):
            chosen = []
            for number in picked:
                for name in services[number - 1].get(
                        "members", [services[number - 1]["name"]]):
                    if name not in chosen:
                        chosen.append(name)
            return chosen
        print_fn("please enter numbers from the list, \"all\", or \"none\"")


def run_agent():
    cfg = load_config()
    if not cfg.get("hub"):
        sys.exit("agent config is missing the hub URL")
    hub = str(cfg["hub"]).rstrip("/")
    node_id = cfg.get("id") or socket.gethostname()
    token = cfg.get("token", "")
    state = {}

    auth_header = None
    if cfg.get("user"):
        # Send credentials even with an empty password: a hub configured
        # that way still expects the Authorization header.
        blob = ("%s:%s" % (cfg["user"], cfg.get("password", ""))).encode()
        auth_header = "Basic " + base64.b64encode(blob).decode()

    print("statdash agent %s -> %s  (id=%s)" % (__version__, hub, node_id),
          flush=True)

    # Prime the CPU/network counters so the first report already carries
    # real rates instead of a misleading 0% / 0 kbps for a whole minute.
    try:
        collect_node_stats(state)
        time.sleep(1)
    except Exception as exc:
        print("initial sample failed: %s" % exc, flush=True)

    next_report = time.monotonic()
    while True:
        try:
            stats = collect_node_stats(state)
            query = {"id": node_id, "cpu": stats["cpu"],
                     "cpu_cores": stats["cpu_cores"], "ram": stats["ram"],
                     "ram_used_gb": stats["ram_used_gb"],
                     "ram_total_gb": stats["ram_total_gb"],
                     "disk": stats["disk"],
                     "disk_used_gb": stats["disk_used_gb"],
                     "disk_total_gb": stats["disk_total_gb"],
                     "up": stats["up"], "down": stats["down"]}
            shown, hidden = collect_report_services(
                cfg.get("services") or [], cfg.get("service_groups"))
            if shown:
                query["services"] = ",".join(
                    "%s:%s" % (item["name"], item["state"]) for item in shown)
            if hidden:
                query["hidden"] = ",".join(
                    "%s:%s" % (item["name"], item["state"]) for item in hidden)
            if token:
                # Sign the report; the token itself is never sent.
                query = sign_report(token, query)
            url = "%s/report?%s" % (hub, urllib.parse.urlencode(query))
            request = urllib.request.Request(url, data=b"")   # data => POST
            if auth_header:
                request.add_header("Authorization", auth_header)
            with urllib.request.urlopen(request, timeout=10) as resp:
                resp.read()
            print("sent %.0f%% cpu  %.0f%% ram  %.0f%% disk"
                  % (stats["cpu"], stats["ram"], stats["disk"]), flush=True)
        except Exception as exc:                       # keep trying forever
            print("report failed: %s" % exc, flush=True)
        # Schedule from a monotonic clock so a slow hub does not make the
        # reporting interval drift ever longer.
        next_report += REPORT_EVERY
        delay = next_report - time.monotonic()
        if delay <= 0:
            next_report = time.monotonic()
            delay = REPORT_EVERY
        time.sleep(delay)


# -------------------------------------------------------------- installer

def ask(prompt, default=None):
    suffix = " [%s]" % default if default else ""
    value = input("%s%s: " % (prompt, suffix)).strip()
    return value or (default or "")


def _systemd_quote(value):
    """Quote one ExecStart argument for systemd (spaces, %, quotes)."""
    escaped = (str(value).replace("\\", "\\\\").replace('"', '\\"')
               .replace("%", "%%"))
    return '"%s"' % escaped


def systemd_unit(role):
    script = os.path.abspath(__file__)
    # Resolve a concrete interpreter now: a service must not depend on
    # `/usr/bin/env python3` resolving inside systemd's minimal PATH.
    interpreter = sys.executable or "/usr/bin/python3"
    # Prefer the system interpreter when the installer ran inside a venv:
    # a service must not depend on some unrelated virtualenv staying put.
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            interpreter = candidate
            break
    return (
        "[Unit]\n"
        "Description=statdash (%s)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=%s %s --run\n"
        "Restart=always\n"
        "RestartSec=5\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ) % (role, _systemd_quote(interpreter), _systemd_quote(script))


def install_service(role):
    unit_path = "/etc/systemd/system/%s.service" % SERVICE_NAME
    with open(unit_path, "w", encoding="utf-8") as fh:
        fh.write(systemd_unit(role))
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", SERVICE_NAME], check=True)
    # Restart, not just start: re-running setup on a running service must
    # pick up the new config (port, bind, password) instead of keeping
    # the old process serving the old settings.
    subprocess.run(["systemctl", "restart", SERVICE_NAME], check=True)
    install_command()
    print("\nservice %s installed and running" % SERVICE_NAME)


COMMAND_PATH = "/usr/local/bin/statdash"


def _command_is_ours(target=COMMAND_PATH):
    """True if the statdash command is a link/wrapper this installer made."""
    if os.path.islink(target):
        return os.path.basename(os.readlink(target)) == "statdash.py"
    if os.path.isfile(target):
        try:
            with open(target, "r", encoding="utf-8", errors="ignore") as fh:
                return "statdash control wrapper" in fh.read(4096)
        except OSError:
            return False
    return False


def install_command():
    """Drop a `statdash` command on PATH so the user never needs the path again."""
    script = os.path.abspath(__file__)
    target = COMMAND_PATH

    if os.path.lexists(target) and not _command_is_ours(target):
        print("warning: %s already exists and was not created by statdash; "
              "leaving it untouched" % target)
        return

    # Prefer a plain symlink: it keeps the script's own shebang and survives
    # the interpreter being swapped later. Fall back to a wrapper if /usr/local
    # is not writable for some reason.
    try:
        if os.path.lexists(target):
            os.remove(target)
        os.symlink(script, target)
    except OSError:
        wrapper = (
            "#!/bin/sh\n"
            "# statdash control wrapper (generated by the installer)\n"
            'exec "%s" "%s" "$@"\n'
        ) % (sys.executable.replace('"', '\\"'),
             script.replace('"', '\\"'))
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(wrapper)
        os.chmod(target, 0o755)

    print("command installed: %s" % target)


def _systemctl(*args):
    try:
        return subprocess.run(["systemctl"] + list(args),
                              capture_output=True, text=True)
    except OSError as exc:
        print("could not run systemctl: %s" % exc)
        return None


def service_state():
    result = _systemctl("is-active", SERVICE_NAME)
    if result is None:
        return "unknown"
    return result.stdout.strip() or "unknown"


def _version_tuple(text):
    """(1, 2, 3) for '1.2.3', or None when it is not a plain version."""
    parts = str(text).strip().split(".")
    if not parts or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def _downloaded_version(source):
    """Version declared by a downloaded statdash.py, or None.

    The download is only trusted after it parses as Python and still
    looks like this program, so a captive portal or an error page can
    never replace the installed script.
    """
    try:
        compile(source, "statdash.py", "exec")
    except (SyntaxError, ValueError):
        return None
    if "statdash" not in source or "def run_hub" not in source:
        return None
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', source, re.M)
    return match.group(1) if match else None


def update_self(url=UPDATE_URL, script_path=None, restart=None):
    """Replace this script with the newest one from GitHub, then restart.

    Returns a process exit code. The old file is kept next to the new
    one as ``statdash.py.bak`` and is put back if the service does not
    restart cleanly on the new version.
    """
    script = os.path.realpath(script_path or __file__)
    print("statdash %s — checking for a newer version..." % __version__)
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "statdash/%s" % __version__})
        with urllib.request.urlopen(request, timeout=30) as response:
            source = response.read().decode("utf-8")
    except Exception as exc:  # network, TLS, HTTP status, bad encoding
        print("update failed, nothing changed: %s" % exc)
        return 1

    new_version = _downloaded_version(source)
    new_tuple = _version_tuple(new_version) if new_version else None
    if new_tuple is None:
        print("update failed, nothing changed: "
              "the download is not a valid statdash.py")
        return 1
    if new_tuple <= (_version_tuple(__version__) or ()):
        print("already up to date (%s)" % __version__)
        return 0

    backup = script + ".bak"
    directory = os.path.dirname(script) or "."
    try:
        mode = os.stat(script).st_mode & 0o777
        shutil.copyfile(script, backup)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".statdash-",
                                   suffix=".py")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(source)
            os.chmod(tmp, mode | 0o111)
            os.replace(tmp, script)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
    except OSError as exc:
        print("update failed, nothing changed: %s" % exc)
        return 1

    restart = restart or (lambda: _systemctl("restart", SERVICE_NAME))
    result = restart()
    if result is None or result.returncode != 0:
        print("the new version did not restart cleanly — "
              "putting %s back" % __version__)
        try:
            shutil.copyfile(backup, script)
            restart()
        except OSError as exc:
            print("rollback failed too: %s (backup kept at %s)"
                  % (exc, backup))
        return 1
    print("updated %s -> %s and restarted (old version kept at %s)"
          % (__version__, new_version, backup))
    return 0



def _agents_state():
    path = os.path.join(os.path.dirname(os.path.abspath(CONFIG_PATH)),
                        "agents-state.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def add_token(cfg, input_fn=input, print_fn=print):
    name = input_fn("Agent name: ").strip()
    if not name:
        print_fn("cancelled")
        return 1
    if name in (cfg.get("agents") or {}):
        print_fn("an agent named %s already exists" % name)
        return 1
    token = create_agent_token(cfg, name)
    save_config(cfg)
    print_fn("\nToken for %s:\n\n  %s\n" % (name, token))
    print_fn("Copy it now and paste it on the agent during setup; "
             "it will not be shown again.")
    return 0


def agents_menu(cfg, input_fn=input, print_fn=print):
    state = _agents_state()
    registered = cfg.get("agents") or {}
    names = sorted(set(registered) | set(state))
    if not names:
        print_fn("no agents yet; use add token to create one")
        return 0
    now = int(time.time())
    print_fn("\nAgents:")
    for index, name in enumerate(names, 1):
        info = state.get(name) or {}
        online = now - info.get("last_seen", 0) < OFFLINE_AFTER
        hint = (registered.get(name) or {}).get("token_hint", "-")
        print_fn("%3d. %-20s ip: %-16s %-8s token: %s" % (
            index, name, info.get("ip", "-"),
            "online" if online else "offline", hint))
    answer = input_fn("Agent number for details, or Enter to go back: ").strip()
    if not answer.isdigit() or not 1 <= int(answer) <= len(names):
        return 0
    name = names[int(answer) - 1]
    info = state.get(name) or {}
    print_fn("\n%s" % name)
    print_fn("  services shown:")
    for item in info.get("services") or []:
        print_fn("    %-30s %s" % (item["name"], item["state"]))
    print_fn("  services hidden:")
    for item in info.get("hidden") or []:
        print_fn("    %-30s %s" % (item["name"], item["state"]))
    if name in registered:
        revoke = input_fn(
            "Type 'revoke' to delete this agent's token, "
            "or Enter to keep it: ").strip().lower()
        if revoke == "revoke":
            del cfg["agents"][name]
            save_config(cfg)
            print_fn("token for %s revoked" % name)
    return 0


def main_menu(cfg, role, input_fn=input, print_fn=print):
    options = ["start", "stop", "restart", "status", "logs"]
    options += ["agents", "add token", "domain"] if role == "hub" else ["services"]
    options += ["update", "uninstall"]
    while True:
        print_fn("\nstatdash %s  (%s)  [%s]" % (
            __version__, role, service_state()))
        for index, option in enumerate(options, 1):
            print_fn("%3d. %s" % (index, option))
        print_fn("  0. exit")
        answer = input_fn("Choose: ").strip()
        if answer in ("0", ""):
            return 0
        if not answer.isdigit() or not 1 <= int(answer) <= len(options):
            continue
        choice = options[int(answer) - 1]
        if choice == "agents":
            agents_menu(load_config(), input_fn, print_fn)
        elif choice == "add token":
            add_token(load_config(), input_fn, print_fn)
        elif choice == "domain":
            enable_domain(load_config(), input_fn, print_fn)
        elif choice == "uninstall":
            confirm = input_fn(
                "Remove statdash from this machine? [y/N]: ").strip().lower()
            if confirm == "y":
                uninstall()
                return 0
        else:
            control(choice)

def control(action="status"):
    """Handle `statdash` run from the shell once a config exists."""
    if not os.path.exists(CONFIG_PATH):
        print("statdash is not set up on this machine yet.")
        print("run:  sudo %s" % os.path.basename(__file__))
        return 1

    cfg = load_config()
    role = cfg.get("role", "?")
    result = None

    if action in ("start", "up"):
        result = _systemctl("enable", "--now", SERVICE_NAME)
    elif action == "stop":
        result = _systemctl("disable", "--now", SERVICE_NAME)
    elif action == "restart":
        result = _systemctl("restart", SERVICE_NAME)
    elif action == "logs":
        try:
            result = subprocess.run(
                ["journalctl", "-u", SERVICE_NAME, "-n", "50", "--no-pager"])
        except OSError as exc:
            print("could not run journalctl: %s" % exc)
            return 1
        return result.returncode
    elif action == "services":
        if role != "agent":
            print("service monitoring is chosen on each agent, not the hub")
            return 2
        cfg["services"] = choose_services(discover_services())
        save_config(cfg)
        result = _systemctl("restart", SERVICE_NAME)
        print("monitoring: %s" % (
            "all services" if cfg["services"] == ["*"]
            else ", ".join(cfg["services"]) or "none"))
        return 0 if result is not None and result.returncode == 0 else 1
    elif action == "agents":
        if role != "hub":
            print("agents are managed on the hub")
            return 2
        return agents_menu(cfg)
    elif action == "domain":
        if role != "hub":
            print("the domain is set on the hub")
            return 2
        if os.geteuid() != 0:
            print("run it as root:  sudo statdash domain")
            return 1
        return enable_domain(cfg)
    elif action in ("add-token", "add_token"):
        if role != "hub":
            print("tokens are created on the hub")
            return 2
        return add_token(cfg)
    elif action == "update":
        if os.geteuid() != 0:
            print("run the update as root:  sudo statdash update")
            return 1
        return update_self()
    elif action not in ("status",):
        print("usage: statdash "
              "[start|stop|restart|status|logs|agents|add-token|domain|services|update|uninstall]")
        return 2

    if action == "status" and sys.stdin.isatty() and sys.stdout.isatty():
        return main_menu(cfg, role)

    state = service_state()

    # `statdash` on its own should leave the service running, not just report it.
    if action == "status" and state != "active":
        print("statdash was not running — starting it")
        result = _systemctl("enable", "--now", SERVICE_NAME)
        state = service_state()

    print("statdash %s  (%s)  [%s]" % (__version__, role, state))
    if role == "hub":
        if cfg.get("domain"):
            https_port = cfg.get("https_port", 443)
            site = cfg["domain"] if https_port == 443 else "%s:%d" % (
                cfg["domain"], https_port)
            print("dashboard: https://%s" % site)
        else:
            print("dashboard: http://<this-server-ip>:%s"
                  % cfg.get("port", DEFAULT_PORT))
        print("user:      %s" % cfg.get("user", "(no auth)"))
    else:
        print("reporting to: %s  as '%s'" % (cfg.get("hub"), cfg.get("id")))

    if result is None and action != "status":
        return 1
    if result is not None and result.returncode != 0:
        if getattr(result, "stderr", ""):
            print(result.stderr.strip())
        return result.returncode
    if action in ("start", "up", "restart", "status") and state != "active":
        return 1
    return 0



DIM = "\033[2m"
RESET = "\033[0m"


def _port_in_use(port):
    """Name of the process listening on a TCP port, or None if free."""
    try:
        result = subprocess.run(
            ["ss", "-tlnp", "sport = :%d" % port],
            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        result = None
    if result is not None and result.returncode == 0:
        for line in result.stdout.splitlines()[1:]:
            match = re.search(r'users:\(\("([^"]+)"', line)
            return match.group(1) if match else "another program"
        return None
    # Fallback: try to bind it ourselves.
    probe = socket.socket()
    try:
        probe.bind(("0.0.0.0", port))
        return None
    except OSError:
        return "another program"
    finally:
        probe.close()


def setup_domain_https(domain, hub_port, https_port=443):
    """Install Caddy and serve the dashboard at https://domain.

    Caddy obtains and renews the Let's Encrypt certificate by itself,
    so renewal needs no extra script.  Returns True on success.
    """
    if not shutil.which("caddy"):
        print("installing caddy...")
        installed = False
        for command in (["apt-get", "update"],):
            subprocess.run(command)
        for command in (["apt-get", "install", "-y", "caddy"],
                        ["dnf", "install", "-y", "caddy"],
                        ["yum", "install", "-y", "caddy"]):
            if shutil.which(command[0]):
                result = subprocess.run(command)
                if result.returncode == 0 and shutil.which("caddy"):
                    installed = True
                    break
        if not installed:
            print("could not install caddy automatically; "
                  "install it and run setup again")
            return False
    site = domain if https_port == 443 else "%s:%d" % (domain, https_port)
    caddyfile = CADDYFILE
    block = "\n%s {\n    reverse_proxy 127.0.0.1:%d\n}\n" % (site, hub_port)
    try:
        existing = ""
        if os.path.exists(caddyfile):
            with open(caddyfile, "r", encoding="utf-8") as fh:
                existing = fh.read()
        if site not in existing:
            os.makedirs(os.path.dirname(caddyfile), exist_ok=True)
            with open(caddyfile, "a", encoding="utf-8") as fh:
                fh.write(block)
    except OSError as exc:
        print("could not write %s: %s" % (caddyfile, exc))
        return False
    subprocess.run(["systemctl", "enable", "caddy"])
    # Restart even if Caddy was already running: enable --now would
    # leave the old config loaded and the new site unserved.
    result = subprocess.run(["systemctl", "restart", "caddy"])
    if result.returncode != 0:
        print("caddy did not start; check: journalctl -u caddy")
        return False
    print("https ready: https://%s" % site)
    print("the certificate is obtained and renewed automatically")
    return True


def _choose_https_port(domain, input_fn=input, print_fn=print):
    """Pick the https port for domain, or None for port-only.

    443 is used when free, or when Caddy itself holds it (the new site
    just joins the running Caddy).  Another program on 443 offers 8443
    when that is free; with both busy there is no https option.
    """
    busy = _port_in_use(443)
    if not busy or busy == "caddy":
        return 443
    print_fn("\nport 443 is already used by %s" % busy)
    busy_8443 = _port_in_use(8443)
    if busy_8443:
        print_fn("port 8443 is also used by %s, so https cannot be "
                 "set up now" % busy_8443)
        return None
    print_fn(" 1. Use https port 8443 > %shttps://%s:8443%s"
             % (DIM, domain, RESET))
    print_fn(" 2. Port only, no domain")
    answer = input_fn("Choose 1 or 2 [1]: ").strip()
    return None if answer == "2" else 8443


def _revert_domain(cfg, previous):
    """Undo a failed domain setup so the dashboard stays reachable."""
    for key in ("bind", "domain", "https_port"):
        if key in previous:
            cfg[key] = previous[key]
        else:
            cfg.pop(key, None)
    save_config(cfg)
    _systemctl("restart", SERVICE_NAME)


def enable_domain(cfg, input_fn=input, print_fn=print):
    """Put an existing hub behind https://domain, keeping its agents.

    On any failure the previous config is restored and the service
    restarted, so a bad domain or a failed Caddy install can never
    leave the hub listening only on localhost with no way in.
    """
    if cfg.get("domain"):
        print_fn("current domain: %s" % cfg["domain"])
    while True:
        domain = input_fn(
            "Domain (e.g. dash.example.com), empty to cancel: "
        ).strip().lower()
        if not domain:
            print_fn("cancelled")
            return 1
        if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
            break
        print_fn("please enter a domain like dash.example.com")
    print_fn("make sure the DNS record for %s points to this server"
             % domain)
    https_port = _choose_https_port(domain, input_fn, print_fn)
    if https_port is None:
        print_fn("domain not set; the dashboard stays as it was")
        return 1
    previous = {key: cfg[key] for key in ("bind", "domain", "https_port")
                if key in cfg}
    cfg["bind"] = "127.0.0.1"
    cfg["domain"] = domain
    cfg["https_port"] = https_port
    save_config(cfg)
    if not setup_domain_https(domain, cfg.get("port", DEFAULT_PORT),
                              https_port):
        _revert_domain(cfg, previous)
        print_fn("\ndomain setup did not finish; the dashboard is "
                 "back on port %s as before"
                 % cfg.get("port", DEFAULT_PORT))
        return 1
    _systemctl("restart", SERVICE_NAME)
    site = domain if https_port == 443 else "%s:%d" % (domain, https_port)
    print_fn("\nopen  https://%s  and log in as %s"
             % (site, cfg.get("user", "admin")))
    print_fn("agents must now report to https://%s -- update the hub "
             "URL on each existing agent, the old ip:port no longer "
             "answers" % site)
    return 0


def install_hub():
    print("\nHow do you want to reach the dashboard?")
    print(" 1. Port only")
    print(" 2. If you have a domain > %smore secure%s" % (DIM, RESET))
    mode = ""
    while mode not in ("port", "domain"):
        answer = ask("Choose 1 or 2", "1").lower()
        if answer in ("1", "port"):
            mode = "port"
        elif answer in ("2", "domain"):
            mode = "domain"
        else:
            print("please answer 1 (port) or 2 (domain)")

    domain = ""
    https_port = 443
    if mode == "domain":
        while True:
            domain = ask("Domain (e.g. dash.example.com)", "").lower()
            if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
                break
            print("please enter a domain like dash.example.com")
        print("make sure the DNS record for %s points to this server"
              % domain)
        https_port = _choose_https_port(domain)
        if https_port is None:
            mode = "port"
            domain = ""
            https_port = 443

    while True:
        port = ask("Dashboard port", str(DEFAULT_PORT))
        try:
            port_number = int(port, 10)
        except ValueError:
            continue
        if 1 <= port_number <= 65535:
            break
    user = ask("Dashboard username", "admin")
    while not user or ":" in user:
        # A colon would make the username impossible to match in
        # HTTP Basic credentials, which are split on the first colon.
        print("username must be non-empty and contain no ':'")
        user = ask("Dashboard username", "admin")
    password = ""
    while not password:
        password = getpass.getpass("Dashboard password: ")
        if password:
            if getpass.getpass("Repeat password: ") != password:
                print("passwords do not match, try again")
                password = ""

    cfg = {"role": "hub", "port": port_number, "user": user,
           "password": password, "labels": {}}
    # Re-running setup on an existing hub must not wipe its agents:
    # their tokens and labels carry over to the new config.
    try:
        existing = load_config()
    except Exception:
        existing = {}
    if existing.get("role") == "hub":
        for key in ("agents", "labels"):
            if isinstance(existing.get(key), dict) and existing[key]:
                cfg[key] = existing[key]
    if domain:
        # Behind the reverse proxy the hub only listens locally, so
        # the raw dashboard port is not reachable from outside.
        cfg["bind"] = "127.0.0.1"
        cfg["domain"] = domain
        cfg["https_port"] = https_port
    save_config(cfg)
    install_service("hub")
    if domain:
        if setup_domain_https(domain, port_number, https_port):
            site = domain if https_port == 443 else "%s:%d" % (
                domain, https_port)
            print("\nopen  https://%s  and log in as %s" % (site, user))
            print("agents report to https://%s" % site)
        else:
            # Never leave a fresh hub bound to localhost with no
            # https in front of it: fall back to port-only so the
            # dashboard is reachable and setup can be retried.
            _revert_domain(cfg, {})
            print("\ndomain setup did not finish; the dashboard is "
                  "on http://<this-server-ip>:%s for now, run "
                  "sudo statdash domain to try again" % port_number)
    else:
        print("\nopen  http://<this-server-ip>:%s  and log in as %s"
              % (port_number, user))


def install_agent():
    while True:
        hub = ask("Hub URL (e.g. http://1.2.3.4:8899)", "")
        parsed = urllib.parse.urlparse(hub)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            break
        print("please enter a full hub URL, e.g. http://1.2.3.4:8899")
    node_id = ask("Node name (shown on the dashboard)", socket.gethostname())

    print("\nPaste the agent token created on the hub "
          "(statdash -> add token).")
    print("Leave it empty only for a legacy hub that still uses the "
          "dashboard username and password.")
    token = getpass.getpass("Agent token: ").strip()
    user = password = ""
    if not token:
        user = ask("Hub username", "")
        if not user:
            print("warning: with no token and no username, reports will "
                  "fail if the hub requires a login")
        password = getpass.getpass("Hub password: ") if user else ""

    services = choose_services(discover_services())
    manual = ask("Extra service names to monitor, separated by commas "
                 "(optional)", "")
    for name in manual.split(","):
        name = name.strip()
        if name.endswith(".service"):
            name = name[:-len(".service")]
        if name and services != ["*"] and name not in services:
            services.append(name)

    cfg = {"role": "agent", "hub": hub, "id": node_id,
           "services": services}
    if token:
        cfg["token"] = token
    if user:
        cfg["user"] = user
        cfg["password"] = password

    save_config(cfg)
    install_service("agent")
    print("\nthis node will report to %s as '%s'" % (hub, node_id))


def install():
    if os.geteuid() != 0:
        sys.exit("run this installer as root (sudo python3 %s)" % os.path.basename(__file__))

    print("\nstatdash setup")
    print("----------------")
    print(" 1. hub    (dashboard; agents report to this server)")
    print(" 2. agent  (reports to a hub)")
    role = ""
    while role not in ("hub", "agent"):
        answer = ask("Choose 1 or 2", "1").lower()
        if answer in ("1", "h", "hub", "dashboard"):
            role = "hub"
        elif answer in ("2", "a", "agent", "node"):
            role = "agent"
        else:
            print("please answer 1 (hub) or 2 (agent)")

    if role == "hub":
        install_hub()
    else:
        install_agent()


def uninstall():
    if os.geteuid() != 0:
        sys.exit("run as root")
    _systemctl("disable", "--now", SERVICE_NAME)
    paths = ["/etc/systemd/system/%s.service" % SERVICE_NAME, CONFIG_PATH]
    if _command_is_ours():
        paths.append(COMMAND_PATH)
    for path in paths:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    _systemctl("daemon-reload")
    print("statdash removed")


# -------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(description="statdash — server status dashboard")
    parser.add_argument("--run", action="store_true", help="run with the saved config")
    parser.add_argument("--uninstall", action="store_true", help="remove the service and config")
    parser.add_argument("action", nargs="?", default=None,
                        help="start | stop | restart | status | logs | "
                             "services | update | uninstall")
    args = parser.parse_args()

    if args.uninstall or args.action == "uninstall":
        uninstall()
        return

    try:
        if args.run:
            cfg = load_config()
            if cfg.get("role") == "hub":
                run_hub()
            elif cfg.get("role") == "agent":
                run_agent()
            else:
                sys.exit("invalid role in config: %r (expected 'hub' or 'agent')"
                         % (cfg.get("role"),))
            return

        # `statdash` with no arguments: install if this host has no config yet,
        # otherwise report state and make sure the service is up.
        if os.path.exists(CONFIG_PATH) or args.action:
            sys.exit(control(args.action or "status"))

        install()
    except FileNotFoundError:
        sys.exit("config not found: %s" % CONFIG_PATH)
    except (OSError, ValueError) as exc:
        sys.exit("could not read config %s: %s" % (CONFIG_PATH, exc))
    except EOFError:
        sys.exit("\nsetup cancelled")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped")
