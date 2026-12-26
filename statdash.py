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
import hmac
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------- constants

__version__ = "0.0.3"

CONFIG_DIR = os.environ.get("STATDASH_DIR", "/etc/statdash")
CONFIG_PATH = os.environ.get("STATDASH_CONFIG", os.path.join(CONFIG_DIR, "config.json"))
SERVICE_NAME = "statdash"
DEFAULT_PORT = 8899
OFFLINE_AFTER = 180          # seconds without a report -> OFFLINE
REPORT_EVERY = 60            # agent report interval
DEFAULT_HUB_PORT_NOTE = "8999"


# --------------------------------------------------------------- dashboard

HTML_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>statdash</title>
<style>
body{background:#0a0e14;color:#e6edf3;font-family:sans-serif;margin:0;padding:12px}
h1{font-size:22px;text-align:center}
.card{border:1px solid #30363d;border-radius:12px;padding:12px;margin:12px auto;max-width:600px;background:#11161d}
.on{color:#3fb950}.off{color:#f85149}
.bar{height:10px;background:#21262d;border-radius:5px;overflow:hidden;margin:4px 0 8px 0}
.fill{height:100%;background:#58a6ff}
.big{font-size:28px;font-weight:bold}
small{color:#8b949e}
.net{font-size:15px;margin-top:6px}
</style></head><body>
<h1>Server Status</h1>
<div id="box"><div class="card">loading...</div></div>
<script>
var LABELS=__LABELS__;
function esc(s){return String(s).replace(/</g,"&lt;");}
function gb(v){return parseFloat(Number(v||0).toFixed(1));}
function capacity(used,total){
  if(!total)return "";
  if(used)return " ("+gb(used)+" / "+gb(total)+" GB)";
  return " ("+gb(total)+" GB)";
}
function render(d,now){
  var keys=Object.keys(d).sort();
  if(!keys.length){document.getElementById("box").innerHTML='<div class="card">waiting...</div>';return;}
  var h="";
  for(var i=0;i<keys.length;i++){
    var sid=keys[i],v=d[sid];
    var age=Math.floor(now-v.ts);
    var ok=age<180;
    var st=ok?'<span class="on">ONLINE</span>':'<span class="off">OFFLINE</span>';
    var name=esc(LABELS[sid]||sid);
    h+='<div class="card"><div class="big">'+name+' '+st+'</div>';
    var rows=[
      ["cpu",v.cpu||0,v.cpu_cores?" ("+v.cpu_cores+(v.cpu_cores===1?" core":" cores")+")":""],
      ["ram",v.ram||0,capacity(v.ram_used_gb,v.ram_total_gb)],
      ["disk",v.disk||0,capacity(v.disk_used_gb,v.disk_total_gb)]
    ];
    for(var j=0;j<rows.length;j++){var k=rows[j][0],val=rows[j][1];h+='<div>'+k+' : '+val+'%'+rows[j][2]+'</div><div class="bar"><div class="fill" style="width:'+val+'%"></div></div>';}
    h+='<div class="net">net up : '+(v.up||0)+' kbps | net down : '+(v.down||0)+' kbps</div>';
    h+='<div><small>'+age+' sec ago</small></div></div>';
  }
  document.getElementById("box").innerHTML=h;
}
function load(){
  var x=new XMLHttpRequest();
  x.open("GET","/data",true);
  x.onreadystatechange=function(){
    if(x.readyState===4&&x.status===200){
      try{render(JSON.parse(x.responseText),Date.now()/1000);}catch(e){}
    }
  };
  x.send();
}
load();
setInterval(load,15000);
</script>
<p style="text-align:center"><small>statdash</small></p></body></html>
"""


# ------------------------------------------------------------------ config

def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.chmod(tmp, 0o600)          # holds the dashboard password
    os.replace(tmp, CONFIG_PATH)


# --------------------------------------------------------------------- hub

DATA = {}
CFG = {}


class HubHandler(BaseHTTPRequestHandler):
    server_version = "statdash/%s" % __version__
    # Drop idle/abandoned clients instead of blocking the whole server on them.
    timeout = 15

    def _authorized(self):
        user = str(CFG.get("user", "")).encode()
        password = str(CFG.get("password", "")).encode()
        if not user:
            return True
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(hdr[6:].strip(), validate=True)
        except Exception:
            return False
        if b":" not in raw:
            return False
        got_user, _, got_password = raw.partition(b":")
        return (hmac.compare_digest(got_user, user)
                and hmac.compare_digest(got_password, password))

    def _need_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="statdash", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"401 Unauthorized\n")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/report":
            self.send_response(404)
            self.end_headers()
            return

        if not self._authorized():
            self._need_auth()
            return

        query = urllib.parse.parse_qs(parsed.query)

        # optional shared token: only enforced when the hub config sets one
        want_token = CFG.get("token")
        if want_token and query.get("token", [""])[0] != want_token:
            self.send_response(403)
            self.end_headers()
            return

        node_id = query.get("id", ["unknown"])[0][:32]

        def num(key):
            try:
                value = int(float(query.get(key, ["0"])[0]))
            except ValueError:
                return 0
            return max(0, min(100, value))

        def rate(key):
            try:
                return max(0, int(float(query.get(key, ["0"])[0])))
            except ValueError:
                return 0

        def capacity(key):
            try:
                return round(max(0.0, float(query.get(key, ["0"])[0])), 2)
            except ValueError:
                return 0

        DATA[node_id] = {
            "cpu": num("cpu"), "ram": num("ram"), "disk": num("disk"),
            "cpu_cores": rate("cpu_cores"),
            "ram_used_gb": capacity("ram_used_gb"),
            "ram_total_gb": capacity("ram_total_gb"),
            "disk_used_gb": capacity("disk_used_gb"),
            "disk_total_gb": capacity("disk_total_gb"),
            "up": rate("up"), "down": rate("down"), "ts": int(time.time()),
        }

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        if not self._authorized():
            self._need_auth()
            return

        if self.path == "/data":
            body = json.dumps(DATA).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        labels = CFG.get("labels") or {}
        page = HTML_PAGE.replace("__LABELS__", json.dumps(labels))
        body = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def run_hub():
    global CFG
    CFG = load_config()
    port = int(CFG.get("port", DEFAULT_PORT))
    ThreadingHTTPServer(("0.0.0.0", port), HubHandler).serve_forever()


# ------------------------------------------------------------------- agent

def _read_cpu_times():
    with open("/proc/stat", "r", encoding="utf-8") as fh:
        fields = fh.readline().split()[1:]
    values = [int(x) for x in fields]
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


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
                total_rx += int(cols[0])
                total_tx += int(cols[8])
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
            info[key.strip()] = int(rest.split()[0])
    total_kb = info.get("MemTotal") or 0
    available_kb = info.get("MemAvailable", info.get("MemFree", 0))
    if not total_kb:
        return 0, 0, 0
    used_kb = max(0, total_kb - available_kb)
    percent = int(used_kb * 100 / total_kb)
    return percent, used_kb / 1024 / 1024, total_kb / 1024 / 1024


def _read_disk(path="/"):
    """Return (percent used, used GiB, total GiB)."""
    st = os.statvfs(path)
    total_blocks = st.f_blocks or 1
    used_blocks = st.f_blocks - st.f_bfree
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


def run_agent():
    cfg = load_config()
    hub = str(cfg["hub"]).rstrip("/")
    node_id = cfg.get("id") or socket.gethostname()
    token = cfg.get("token", "")
    state = {}

    auth_header = None
    if cfg.get("user") and cfg.get("password"):
        blob = ("%s:%s" % (cfg["user"], cfg["password"])).encode()
        auth_header = "Basic " + base64.b64encode(blob).decode()

    print("statdash agent -> %s  (id=%s)" % (hub, node_id), flush=True)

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
            if token:
                query["token"] = token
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
        time.sleep(REPORT_EVERY)


# -------------------------------------------------------------- installer

def ask(prompt, default=None):
    suffix = " [%s]" % default if default else ""
    value = input("%s%s: " % (prompt, suffix)).strip()
    return value or (default or "")


def systemd_unit(role):
    script = os.path.abspath(__file__)
    # Resolve a concrete interpreter now: a service must not depend on
    # `/usr/bin/env python3` resolving inside systemd's minimal PATH.
    interpreter = sys.executable or "/usr/bin/python3"
    # Prefer the system interpreter when the installer ran inside a venv:
    # a service must not depend on some unrelated virtualenv staying put.
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3"):
        if os.path.exists(candidate):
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
    ) % (role, interpreter, script)


def install_service(role):
    unit_path = "/etc/systemd/system/%s.service" % SERVICE_NAME
    with open(unit_path, "w", encoding="utf-8") as fh:
        fh.write(systemd_unit(role))
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", SERVICE_NAME], check=True)
    install_command()
    print("\nservice %s installed and running" % SERVICE_NAME)


def install_command():
    """Drop a `statdash` command on PATH so the user never needs the path again."""
    script = os.path.abspath(__file__)
    target = "/usr/local/bin/statdash"

    # Prefer a plain symlink: it keeps the script's own shebang and survives
    # the interpreter being swapped later. Fall back to a wrapper if /usr/local
    # is not writable for some reason.
    try:
        if os.path.islink(target) or os.path.exists(target):
            os.remove(target)
        os.symlink(script, target)
    except OSError:
        wrapper = (
            "#!/bin/sh\n"
            "# statdash control wrapper (generated by the installer)\n"
            'exec %s "%s" "$@"\n'
        ) % (sys.executable, script)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(wrapper)
        os.chmod(target, 0o755)

    print("command installed: %s" % target)


def service_state():
    result = subprocess.run(["systemctl", "is-active", SERVICE_NAME],
                            capture_output=True, text=True)
    return result.stdout.strip() or "unknown"


def control(action="status"):
    """Handle `statdash` run from the shell once a config exists."""
    if not os.path.exists(CONFIG_PATH):
        print("statdash is not set up on this machine yet.")
        print("run:  sudo %s" % os.path.basename(__file__))
        return 1

    cfg = load_config()
    role = cfg.get("role", "?")

    if action in ("start", "up"):
        subprocess.run(["systemctl", "enable", "--now", SERVICE_NAME])
    elif action == "stop":
        subprocess.run(["systemctl", "disable", "--now", SERVICE_NAME])
    elif action == "restart":
        subprocess.run(["systemctl", "restart", SERVICE_NAME])
    elif action == "logs":
        subprocess.run(["journalctl", "-u", SERVICE_NAME, "-n", "50", "--no-pager"])
        return 0
    elif action not in ("status",):
        print("usage: statdash [start|stop|restart|status|logs|uninstall]")
        return 2

    state = service_state()

    # `statdash` on its own should leave the service running, not just report it.
    if action == "status" and state != "active":
        print("statdash was not running — starting it")
        subprocess.run(["systemctl", "enable", "--now", SERVICE_NAME])
        state = service_state()

    print("statdash %s  (%s)  [%s]" % (__version__, role, state))
    if role == "hub":
        print("dashboard: http://<this-server-ip>:%s" % cfg.get("port", DEFAULT_PORT))
        print("user:      %s" % cfg.get("user", "(no auth)"))
    else:
        print("reporting to: %s  as '%s'" % (cfg.get("hub"), cfg.get("id")))
    return 0


def install_hub():
    port = ask("Dashboard port", str(DEFAULT_PORT))
    while not port.isdigit() or not (1 <= int(port) <= 65535):
        port = ask("Dashboard port", str(DEFAULT_PORT))
    user = ask("Dashboard username", "admin")
    password = ""
    while not password:
        password = getpass.getpass("Dashboard password: ")
        if password:
            if getpass.getpass("Repeat password: ") != password:
                print("passwords do not match, try again")
                password = ""

    save_config({"role": "hub", "port": int(port), "user": user,
                 "password": password, "labels": {}})
    install_service("hub")
    print("\nopen  http://<this-server-ip>:%s  and log in as %s" % (port, user))


def install_agent():
    hub = ask("Hub URL (e.g. http://1.2.3.4:8899)", "")
    while not hub.startswith(("http://", "https://")):
        hub = ask("Hub URL (e.g. http://1.2.3.4:8899)", "http://")
    node_id = ask("Node name (shown on the dashboard)", socket.gethostname())

    print("\nThe hub asks for a username and password to open the dashboard.")
    print("Enter the same credentials so this agent can send its reports.")
    user = ask("Hub username", "")
    password = getpass.getpass("Hub password: ") if user else ""

    cfg = {"role": "agent", "hub": hub, "id": node_id}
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
    role = ""
    while role not in ("hub", "agent"):
        role = ask("Is this server the HUB (dashboard) or an AGENT (reports to a hub)? [hub/agent]", "hub").lower()
        if role in ("h", "hub", "dashboard"):
            role = "hub"
        elif role in ("a", "agent", "node"):
            role = "agent"
        else:
            print("please answer 'hub' or 'agent'")

    if role == "hub":
        install_hub()
    else:
        install_agent()


def uninstall():
    if os.geteuid() != 0:
        sys.exit("run as root")
    subprocess.run(["systemctl", "disable", "--now", SERVICE_NAME])
    for path in ("/etc/systemd/system/%s.service" % SERVICE_NAME, CONFIG_PATH):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    subprocess.run(["systemctl", "daemon-reload"])
    print("statdash removed")


# -------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(description="statdash — server status dashboard")
    parser.add_argument("--run", action="store_true", help="run with the saved config")
    parser.add_argument("--uninstall", action="store_true", help="remove the service and config")
    parser.add_argument("action", nargs="?", default=None,
                        help="start | stop | restart | status | logs | uninstall")
    args = parser.parse_args()

    if args.uninstall or args.action == "uninstall":
        uninstall()
        return

    if args.run:
        cfg = load_config()
        if cfg.get("role") == "hub":
            run_hub()
        else:
            run_agent()
        return

    # `statdash` with no arguments: install if this host has no config yet,
    # otherwise report state and make sure the service is up.
    if os.path.exists(CONFIG_PATH) or args.action:
        sys.exit(control(args.action or "status"))

    install()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped")
