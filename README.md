# statdash

A tiny, dependency-free server status dashboard. One file, two roles.


No agents to install, no database, no Docker. The hub is a single Python
stdlib HTTP server; every monitored server runs the same file as an agent
and pushes a small report once a minute.

## Changelog

### 2.2.0

- agents sign each report with HMAC-SHA256 instead of sending their
  token: the token itself never travels, a captured report cannot be
  altered, and its timestamp plus single-use nonce stop it being
  replayed. Existing tokens keep working — the hub verifies with the
  token hash it already stores — and older agents that still send
  their token keep reporting until they update

### 2.1.1

- **domain** in the hub menu (or `sudo statdash domain`) puts an
  existing hub behind https without reinstalling, keeping its agents
  and tokens; re-running hub setup also preserves them now
- a failed domain setup no longer strands the hub on localhost: the
  previous config is restored and the dashboard stays reachable on
  its port
- port 443 held by Caddy itself is reused instead of forcing 8443,
  and 8443 is checked before it is offered; an already-running Caddy
  is restarted so the new site is actually served
- re-running setup restarts the service so the new config takes
  effect, and status shows the https address when a domain is set

### 2.1.0

- hub setup asks how the dashboard should be reached: **Port only**,
  or **If you have a domain > more secure**. With a domain, setup
  installs Caddy, obtains and auto-renews a Let's Encrypt
  certificate, and serves the dashboard at `https://your-domain`
  with no port in the address; the hub then listens only on
  localhost, so the raw dashboard port is closed from outside.
  If port 443 is already used by another program, setup says which
  one and offers https on 8443 or falling back to port only

### 2.0.0

- running `statdash` (or `sudo statdash`) opens a numbered menu:
  start/stop/restart/status/logs, plus **agents** and **add token**
  on the hub, **services** on an agent, update and uninstall.
  Direct commands like `statdash update` keep working
- per-agent tokens: create one on the hub with **add token** (shown
  once, stored only as a hash), paste it during agent setup, and the
  agent reports with its own token — no dashboard password and no
  port to choose on the agent. The hub **agents** menu lists each
  agent's IP, online state and token hint (`ab3f...9x2k`), its shown
  and hidden services, and can revoke a token
- agents report their hidden (discovered but unmonitored) services
  too, one line per service with its own name
- legacy agents reporting with the dashboard username/password keep
  working for now
- setup starts with a numbered hub/agent choice

### 1.1.2

- login rate limit: after 5 failed dashboard logins from one IP
  (login form or Basic Auth), that IP is locked out for 5 minutes
  with HTTP 429; a successful login clears the counter

### 1.1.1

- `sudo statdash update` downloads the newest `statdash.py` from GitHub,
  checks it really is a newer statdash before touching anything, keeps
  the old file as `statdash.py.bak`, replaces the installed script in
  place and restarts the service — and puts the old version back if the
  restart fails. No more re-downloading by hand or guessing which copy
  of the file systemd is running
- related services are grouped in the Services tab: tunnel instances
  (template units like `backhaul@iran`, or several units running the
  same binary from their ExecStart) show as one entry such as
  `backpack (2/3)`, and individual member names are never reported.
  Manual groups can be set with `"service_groups"` in the agent config

### 1.1.0

- new **Services** tab next to Servers: each agent reports whether the
  systemd services it monitors are running, stopped or failed, shown
  with a green/grey/red dot per service
- agent setup now scans the server for systemd services, lists what it
  found (running and failed first), and asks which ones to monitor —
  by number, `all`, or `none`; extra service names can be added by hand
- change the selection later with `statdash services` on the agent
- older agents keep working; they simply show no services

### 1.0.1

- network rates now show an up/down arrow (`↑ net up`, `↓ net down`)
  and use the `kb/s` unit format

### 1.0.0

- CPU / RAM / disk are now ring gauges with the percentage inside the
  ring and the label (plus core count or used / total GB) beside it;
  rings turn amber at 65% and red at 85%
- dark / light mode toggle, remembered in the browser
- still deliberately light for old hardware: one dependency-free page
  (~5 KB), plain SVG rings, no libraries, fonts, images or animations,
  and the same 15 second refresh

### 0.1.0

Debug and hardening pass, with regression tests (`tests/test_statdash.py`):

- hub: reject non-finite report values (`nan`/`inf` previously broke the
  JSON feed), bound report bodies and the number of nodes kept in memory,
  guard the shared node table with a lock, return real 404s for unknown
  paths, accept `/data` with a query string, treat the Basic auth scheme
  case-insensitively, compare the optional token in constant time, and
  escape node names/labels so they cannot break out of the page script
- dashboard: keep ageing the last known data when the hub stops answering
  so nodes still turn OFFLINE instead of freezing on ONLINE, clamp bar
  widths and ages, and show the running version
- agent: prime the CPU/network counters so the first report is real
  instead of 0, stop double-counting guest CPU time, tolerate malformed
  `/proc` lines, send credentials even with an empty password, and keep
  the one-minute schedule from drifting when the hub is slow
- installer/config: write the config atomically with mode 600 from the
  start, quote systemd `ExecStart` paths (spaces and `%`), never overwrite
  an unrelated `/usr/local/bin/statdash`, remove our command on uninstall,
  validate the hub port/username and agent hub URL, report service-control
  failures with a non-zero exit, and fail with a clear message on a
  missing or invalid config instead of a traceback

### 0.0.3

- each metric now shows the node's capacity next to its percentage:
  CPU core count, and used / total GB for RAM and disk
  (for example `cpu : 12% (1 core)`, `disk : 71% (14.2 / 20 GB)`)
- agents report the new capacity fields; older agents keep working and
  simply show percentages without capacities

### 0.0.2

- the hub now uses `ThreadingHTTPServer`, so one slow or abandoned client can
  no longer freeze the whole dashboard
- the handler sets a 15 second socket `timeout`, so idle connections (port
  scanners, half-open browsers) are dropped instead of being waited on forever

### 0.0.1

- first release: hub + agent in a single file

## How it works

    agent ──── POST /report?id=web1&cpu=12&cpu_cores=1&ram=48&ram_used_gb=3.8&ram_total_gb=8&disk=71&disk_used_gb=14.2&disk_total_gb=20&up=940&down=2200 ────> hub
    browser ──── GET /  (HTTP Basic auth) ────────────────────────────────────────> hub

- the **hub** keeps the latest report per node in memory and serves a page
  that refreshes itself every 15 seconds
- the **agent** reads `/proc/stat`, `/proc/meminfo`, `/proc/net/dev` and
  `df`-equivalent syscalls, computes CPU / RAM / disk percentages and
  network rates from consecutive samples, and POSTs them
- a node is shown as **OFFLINE** when its last report is older than 180 seconds
- both the page and the JSON endpoint require HTTP Basic auth

## Requirements

- Python 3.8 or newer (stdlib only — no pip installs)
- systemd, and root to run the installer

## Install the hub

On the machine that will show the dashboard:

```
curl -fsSLO https://raw.githubusercontent.com/Mhansho/statdash/main/statdash.py
sudo python3 statdash.py
```

It asks for the dashboard port (press Enter to accept `8899`), a username
and a password, then writes `/etc/statdash/config.json` (mode 600),
installs and starts a systemd service.

Open `http://<server-ip>:8899` and log in.

## Install an agent

On every machine you want to monitor:

```
curl -fsSLO https://raw.githubusercontent.com/Mhansho/statdash/main/statdash.py
sudo python3 statdash.py
```

Answer **agent**, then give it the hub URL (`http://1.2.3.4:8899`), a node
name (defaults to the hostname) and the same username/password the hub
uses — the report endpoint is authenticated with it.

Each agent needs outgoing HTTP access to the hub. Nothing else is exposed on
the agent; it only makes an outbound POST once a minute.

## Everyday use

After the installer finishes it drops a `statdash` command on your PATH, so
you never have to type the script path again:

```
statdash            # make sure it is running, show status and URL
statdash restart    # restart the service
statdash logs       # last 50 log lines
statdash services   # (agent) choose which services to monitor
sudo statdash update  # download the newest version and restart
statdash stop       # stop and disable
statdash uninstall  # remove the service and config
```

Bare `statdash` is the "just make it work" command: if the service is not
running it starts it, then prints the version, role, state and the dashboard
URL (hub) or the node name and hub URL (agent).

## Configuration

`/etc/statdash/config.json` is written by the installer.

Hub:

```json
{
  "role": "hub",
  "port": 8899,
  "user": "admin",
  "password": "…",
  "labels": {"web1": "Web Server"}
}
```

`labels` is optional and only changes the display name on the page. If
`user` is empty the dashboard is served without auth (not recommended).

Agent:

```json
{
  "role": "agent",
  "hub": "http://1.2.3.4:8899",
  "id": "web1",
  "user": "admin",
  "password": "…"
}
```

## Manage the service

```
systemctl status statdash
systemctl restart statdash
journalctl -u statdash -f
sudo python3 statdash.py --uninstall     # remove service + config
```

## Endpoints

| method | path | auth | purpose |
|---|---|---|---|
| GET | `/` | Basic | the dashboard page |
| GET | `/data` | Basic | JSON of the latest report per node |
| POST | `/report?id=&cpu=&cpu_cores=&ram=&ram_used_gb=&ram_total_gb=&disk=&disk_used_gb=&disk_total_gb=&up=&down=` | Basic | agent → hub report |

`up` and `down` are kilobits per second (kb/s). The capacity fields
(`cpu_cores`, `*_used_gb`, `*_total_gb`) are optional; when present the
dashboard shows them next to each percentage.

## Security notes

- agent reports are HMAC-signed with the per-agent token, so the token
  itself is never sent; legacy agents still use the dashboard Basic
  credentials. Put the hub behind https (see the domain setup) or a
  VPN / private network if you do not want readings travelling in
  clear text
- `/etc/statdash/config.json` is created mode 600 because it holds the
  password
- the hub is a small threaded server meant for a handful of nodes; do not
  expose it to the open internet without putting something in front of it

## Tests

```
python3 -m unittest discover -s tests -v
```

## License

MIT
