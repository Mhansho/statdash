import base64
import http.client
import importlib.util
import json
import pathlib
import threading
import time
import unittest
import urllib.parse
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("statdash", ROOT / "statdash.py")
statdash = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(statdash)


class HubTest(unittest.TestCase):
    def setUp(self):
        statdash.DATA.clear()
        statdash.LOGIN_FAILURES.clear()
        statdash.REPORT_NONCES.clear()
        statdash.CFG = {"user": "admin", "password": "secret",
                        "labels": {"web1": "</script><script>alert(1)</script>"}}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                          statdash.HubHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, path, data=None, auth=True, scheme="Basic"):
        req = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.port, path), data=data)
        if auth:
            blob = base64.b64encode(b"admin:secret").decode()
            req.add_header("Authorization", "%s %s" % (scheme, blob))
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_report_capacities_and_finite_values(self):
        status, _ = self.request(
            "/report?id=web1&cpu=12&cpu_cores=1&ram=48"
            "&ram_used_gb=3.8&ram_total_gb=8&disk=71"
            "&disk_used_gb=14.2&disk_total_gb=20&up=nan&down=inf",
            data=b"")
        self.assertEqual(status, 200)
        status, body = self.request("/data?cache=1")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["web1"]["cpu_cores"], 1)
        self.assertEqual(data["web1"]["disk_total_gb"], 20.0)
        self.assertEqual(data["web1"]["up"], 0)
        self.assertEqual(data["web1"]["down"], 0)

    def test_auth_scheme_is_case_insensitive(self):
        status, _ = self.request("/data", scheme="basic")
        self.assertEqual(status, 200)
        status, _ = self.request("/data", auth=False)
        self.assertEqual(status, 401)

    def test_unknown_path_is_404_and_labels_cannot_break_script(self):
        status, _ = self.request("/favicon.ico")
        self.assertEqual(status, 404)
        status, page = self.request("/")
        self.assertEqual(status, 200)
        self.assertNotIn("</script><script>alert(1)", page)
        self.assertIn("\\u003c/script\\u003e", page)
        self.assertIn("statdash " + statdash.__version__, page)
        # Ring gauges with the percentage inside, plus a persisted
        # dark/light toggle; still one dependency-free page.
        self.assertIn('class="ring"', page)
        self.assertIn("stroke-dashoffset", page)
        self.assertIn('id="theme"', page)
        self.assertIn("statdash-theme", page)
        self.assertNotIn("http://", page.split("<script>")[0])
        self.assertIn("↑ net up", page)
        self.assertIn("↓ net down", page)
        self.assertIn("kb/s", page)
        self.assertNotIn("kbps", page)

    def raw(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read().decode()
        result = (resp.status, dict(resp.getheaders()), data)
        conn.close()
        return result

    def test_login_form_flow(self):
        # No Basic Auth challenge: in-app browsers show the form instead
        # of a bare 401.
        status, headers, page = self.raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn("WWW-Authenticate", headers)
        self.assertIn('action="/login"', page)

        status, _headers, page = self.raw(
            "POST", "/login", body="user=admin&password=wrong",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 401)
        self.assertIn("Wrong username or password", page)

        status, headers, _page = self.raw(
            "POST", "/login", body="user=admin&password=secret",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])

        status, _headers, page = self.raw("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("Server Status", page)
        status, _headers, _body = self.raw(
            "GET", "/data", headers={"Cookie": cookie})
        self.assertEqual(status, 200)

        # A browser session alone must not authorize agent reports;
        # agents keep using Basic Auth exactly as before.
        status, _headers, _body = self.raw(
            "POST", "/report?id=web1&cpu=1", body=b"",
            headers={"Cookie": cookie})
        self.assertEqual(status, 401)
        status, _body = self.request("/report?id=web1&cpu=1", data=b"")
        self.assertEqual(status, 200)

        # Tampered cookie falls back to the login form.
        status, _headers, page = self.raw(
            "GET", "/", headers={"Cookie": cookie + "x"})
        self.assertEqual(status, 200)
        self.assertIn('action="/login"', page)

        status, headers, _page = self.raw(
            "GET", "/logout", headers={"Cookie": cookie})
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])

    def test_report_services_are_validated(self):
        status, _ = self.request(
            "/report?id=web1&cpu=1&services="
            "xray:running,nginx:stopped,mybot:failed,"
            "evil:running%3Cscript%3E,badstate:hacked,:running",
            data=b"")
        self.assertEqual(status, 200)
        status, body = self.request("/data")
        data = json.loads(body)
        self.assertEqual(data["web1"]["services"], [
            {"name": "xray", "state": "running"},
            {"name": "nginx", "state": "stopped"},
            {"name": "mybot", "state": "failed"},
        ])
        status, page = self.request("/")
        self.assertIn('id="tab-services"', page)
        self.assertIn("renderServices", page)

    def test_login_rate_limit_locks_after_five_failures(self):
        for _ in range(5):
            status, _headers, _page = self.raw(
                "POST", "/login", body="user=admin&password=wrong",
                headers={"Content-Type":
                         "application/x-www-form-urlencoded"})
            self.assertEqual(status, 401)
        # Even the right password is refused during the lockout.
        status, headers, _page = self.raw(
            "POST", "/login", body="user=admin&password=secret",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)
        # Wrong Basic Auth counts toward the same lockout.
        statdash.LOGIN_FAILURES.clear()
        blob = base64.b64encode(b"admin:wrong").decode()
        for _ in range(5):
            status, _headers, _body = self.raw(
                "GET", "/data", headers={"Authorization": "Basic " + blob})
            self.assertEqual(status, 401)
        status, _body = self.request("/data")
        self.assertEqual(status, 429)

    def test_agent_token_report_without_dashboard_password(self):
        token = statdash.create_agent_token(statdash.CFG, "iran-server")
        status, _ = self.request(
            "/report?id=whatever&cpu=5&token=" + token +
            "&services=backpack-3-8903:running&hidden=docker:stopped",
            data=b"", auth=False)
        self.assertEqual(status, 200)
        status, body = self.request("/data")
        data = json.loads(body)
        self.assertIn("iran-server", data)
        self.assertEqual(data["iran-server"]["hidden"],
                         [{"name": "docker", "state": "stopped"}])
        self.assertEqual(data["iran-server"]["ip"], "127.0.0.1")
        status, _ = self.request("/report?cpu=5&token=wrong",
                                 data=b"", auth=False)
        self.assertEqual(status, 401)

    def test_signed_report_never_sends_token(self):
        token = statdash.create_agent_token(statdash.CFG, "iran-server")
        params = statdash.sign_report(
            token, {"id": "whatever", "cpu": 5,
                    "services": "backpack-3-8903:running"})
        self.assertNotIn("token", params)
        self.assertNotIn(token, urllib.parse.urlencode(params))
        path = "/report?" + urllib.parse.urlencode(params)
        status, _ = self.request(path, data=b"", auth=False)
        self.assertEqual(status, 200)
        status, body = self.request("/data")
        self.assertIn("iran-server", json.loads(body))
        # The exact same report cannot be replayed.
        status, _ = self.request(path, data=b"", auth=False)
        self.assertEqual(status, 403)

    def test_signed_report_rejects_tampering_and_stale_reports(self):
        token = statdash.create_agent_token(statdash.CFG, "iran-server")
        params = statdash.sign_report(token, {"id": "x", "cpu": 5})
        tampered = dict(params, cpu="99")
        status, _ = self.request(
            "/report?" + urllib.parse.urlencode(tampered),
            data=b"", auth=False)
        self.assertEqual(status, 403)
        wrong = statdash.sign_report("not-the-token", {"id": "x", "cpu": 5})
        status, _ = self.request(
            "/report?" + urllib.parse.urlencode(wrong),
            data=b"", auth=False)
        self.assertEqual(status, 403)
        stale = statdash.sign_report(
            token, {"id": "x", "cpu": 5},
            ts=int(time.time()) - statdash.REPORT_SIGNATURE_WINDOW - 1)
        status, _ = self.request(
            "/report?" + urllib.parse.urlencode(stale),
            data=b"", auth=False)
        self.assertEqual(status, 403)
        self.assertNotIn("iran-server", statdash.DATA)

    def test_oversized_report_body_is_rejected(self):
        status, _ = self.request(
            "/report?id=web1", data=b"x" * (statdash.MAX_REPORT_BODY + 1))
        self.assertEqual(status, 413)


class ServiceTest(unittest.TestCase):
    SAMPLE = [
        {"name": "xray", "state": "running"},
        {"name": "nginx", "state": "running"},
        {"name": "mybot", "state": "failed"},
        {"name": "docker", "state": "stopped"},
    ]

    def choose(self, answers):
        replies = iter(answers)
        printed = []
        result = statdash.choose_services(
            self.SAMPLE, input_fn=lambda prompt: next(replies),
            print_fn=printed.append)
        return result, printed

    def test_choose_by_numbers(self):
        result, printed = self.choose(["1, 3"])
        self.assertEqual(result, ["xray", "mybot"])
        self.assertTrue(any("xray" in line for line in printed))

    def test_choose_all_and_none(self):
        self.assertEqual(self.choose(["all"])[0], ["*"])
        self.assertEqual(self.choose(["none"])[0], [])
        self.assertEqual(self.choose([""])[0], [])

    def test_choose_reprompts_on_bad_input(self):
        result, _printed = self.choose(["99", "abc", "2"])
        self.assertEqual(result, ["nginx"])

    def test_discover_and_collect_parse_systemctl(self):
        outputs = {
            ("list-units",): (
                "xray.service loaded active running Xray\n"
                "mybot.service loaded failed failed Bot\n"
                "getty@tty1.service loaded active running Getty\n"
                "statdash.service loaded active running statdash\n"),
            ("list-unit-files",): (
                "xray.service enabled enabled\n"
                "docker.service disabled disabled\n"
                "masked1.service masked enabled\n"),
            ("is-active",): "active\ninactive\nfailed\n",
        }
        original = statdash._systemctl_output
        statdash._systemctl_output = (
            lambda *args: outputs.get(args[:1], ""))
        try:
            discovered = statdash.discover_services()
            self.assertEqual(
                [(item["name"], item["state"]) for item in discovered],
                [("getty@tty1", "running"), ("xray", "running"),
                 ("mybot", "failed"), ("docker", "stopped")])
            collected = statdash.collect_services(
                ["xray", "docker.service", "mybot"])
            self.assertEqual(
                [(item["name"], item["state"]) for item in collected],
                [("xray", "running"), ("mybot", "failed"),
                 ("docker", "stopped")])
            self.assertEqual(statdash.collect_services([]), [])
        finally:
            statdash._systemctl_output = original


    def test_tunnel_instances_group_by_binary_and_template(self):
        services = [
            {"name": "tunnel-iran", "state": "running"},
            {"name": "tunnel-de", "state": "running"},
            {"name": "tunnel-nl", "state": "failed"},
            {"name": "backhaul@fr", "state": "running"},
            {"name": "backhaul@uk", "state": "running"},
            {"name": "nginx", "state": "running"},
        ]
        details = {
            name: {"Description": "Backpack tunnel",
                   "ExecStart": "{ path=/opt/backpack/backpack ; "
                                "argv[]=/opt/backpack/backpack -c "
                                "/etc/backpack/%s.toml ; }" % name}
            for name in ("tunnel-iran", "tunnel-de", "tunnel-nl")
        }
        grouped = statdash.group_services(services, details)
        by_name = {item["name"]: item for item in grouped}
        self.assertEqual(by_name["backpack"]["count"], 3)
        self.assertEqual(by_name["backpack"]["running"], 2)
        self.assertEqual(by_name["backpack"]["state"], "failed")
        self.assertEqual(by_name["backhaul"]["count"], 2)
        self.assertEqual(by_name["backhaul"]["state"], "running")
        self.assertEqual(by_name["nginx"]["count"], 1)
        # Member names stay on the agent; only the group is reported.
        self.assertNotIn("tunnel-iran", by_name)

    def test_manual_groups_win(self):
        services = [{"name": "alpha", "state": "running"},
                    {"name": "beta", "state": "stopped"}]
        grouped = statdash.group_services(
            services, {}, {"mytunnels": ["alpha", "beta"]})
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["name"], "mytunnels")
        self.assertEqual(grouped[0]["running"], 1)


class TokenTest(unittest.TestCase):
    def test_create_and_match_agent_token(self):
        cfg = {"role": "hub"}
        token = statdash.create_agent_token(cfg, "iran-server")
        self.assertNotIn(token, json.dumps(cfg))
        self.assertEqual(cfg["agents"]["iran-server"]["token_hint"],
                         token[:4] + "..." + token[-4:])
        self.assertEqual(statdash.agent_for_token(cfg, token), "iran-server")
        self.assertIsNone(statdash.agent_for_token(cfg, "wrong"))
        self.assertIsNone(statdash.agent_for_token(cfg, ""))

    def test_add_token_shows_token_once(self):
        printed = []
        cfg = {"role": "hub"}
        import tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            original = statdash.CONFIG_PATH
            statdash.CONFIG_PATH = os.path.join(tmp, "config.json")
            try:
                result = statdash.add_token(
                    cfg, input_fn=lambda prompt: "de-server",
                    print_fn=printed.append)
            finally:
                statdash.CONFIG_PATH = original
        self.assertEqual(result, 0)
        self.assertTrue(any("will not be shown again" in line
                            for line in printed))


class DomainTest(unittest.TestCase):
    def test_port_in_use_parses_ss(self):
        original = statdash.subprocess.run

        class Result:
            returncode = 0
            stdout = ('State Recv-Q Send-Q Local Address:Port\n'
                      'LISTEN 0 4096 *:443 *:* '
                      'users:(("xray",pid=123,fd=3))\n')
        statdash.subprocess.run = lambda *a, **k: Result()
        try:
            self.assertEqual(statdash._port_in_use(443), "xray")
        finally:
            statdash.subprocess.run = original

    def test_setup_domain_https_writes_caddyfile(self):
        import tempfile, os
        original_run = statdash.subprocess.run
        original_which = statdash.shutil.which
        original_caddyfile = statdash.CADDYFILE

        class Result:
            returncode = 0
        statdash.subprocess.run = lambda *a, **k: Result()
        statdash.shutil.which = lambda name: "/usr/bin/" + name
        try:
            with tempfile.TemporaryDirectory() as tmp:
                statdash.CADDYFILE = os.path.join(tmp, "Caddyfile")
                ok = statdash.setup_domain_https(
                    "dash.example.com", 8899, 443)
                with open(statdash.CADDYFILE) as fh:
                    content = fh.read()
        finally:
            statdash.subprocess.run = original_run
            statdash.shutil.which = original_which
            statdash.CADDYFILE = original_caddyfile
        self.assertTrue(ok)
        self.assertIn("dash.example.com", content)
        self.assertIn("reverse_proxy 127.0.0.1:8899", content)

    def _enable_domain(self, cfg, answers, setup_ok, busy):
        import tempfile, os
        originals = (statdash.CONFIG_PATH, statdash.setup_domain_https,
                     statdash._port_in_use, statdash._systemctl)
        printed = []
        answers = iter(answers)
        with tempfile.TemporaryDirectory() as tmp:
            statdash.CONFIG_PATH = os.path.join(tmp, "config.json")
            statdash.setup_domain_https = lambda *a: setup_ok
            statdash._port_in_use = lambda port: busy.get(port)
            statdash._systemctl = lambda *a: None
            try:
                result = statdash.enable_domain(
                    cfg, input_fn=lambda prompt: next(answers),
                    print_fn=printed.append)
                saved = statdash.load_config()
            finally:
                (statdash.CONFIG_PATH, statdash.setup_domain_https,
                 statdash._port_in_use, statdash._systemctl) = originals
        return result, saved, printed

    def test_enable_domain_keeps_agents_and_binds_localhost(self):
        cfg = {"role": "hub", "port": 8899, "user": "admin",
               "agents": {"de": {"token_hash": "x"}}}
        result, saved, printed = self._enable_domain(
            cfg, ["dash.example.com"], True, {})
        self.assertEqual(result, 0)
        self.assertEqual(saved["bind"], "127.0.0.1")
        self.assertEqual(saved["domain"], "dash.example.com")
        self.assertIn("de", saved["agents"])
        self.assertTrue(any("agents must now report" in line
                            for line in printed))

    def test_enable_domain_failure_reverts_to_port_only(self):
        cfg = {"role": "hub", "port": 8899, "user": "admin"}
        result, saved, printed = self._enable_domain(
            cfg, ["dash.example.com"], False, {})
        self.assertEqual(result, 1)
        self.assertNotIn("bind", saved)
        self.assertNotIn("domain", saved)

    def test_https_port_when_caddy_holds_443(self):
        original = statdash._port_in_use
        statdash._port_in_use = lambda port: "caddy"
        try:
            self.assertEqual(
                statdash._choose_https_port(
                    "dash.example.com", print_fn=lambda line: None),
                443)
        finally:
            statdash._port_in_use = original

    def test_https_port_none_when_443_and_8443_busy(self):
        original = statdash._port_in_use
        statdash._port_in_use = lambda port: {443: "xray", 8443: "nginx"}[port]
        try:
            self.assertIsNone(
                statdash._choose_https_port(
                    "dash.example.com", print_fn=lambda line: None))
        finally:
            statdash._port_in_use = original


class UpdateTest(unittest.TestCase):
    def fake_download(self, source):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return source.encode()

        return lambda request, timeout=None: Response()

    def run_update(self, source, restart_code=0):
        import os
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        script = os.path.join(tmp.name, "statdash.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("# old version\n")
        restarts = []

        class Result:
            returncode = restart_code

        original = statdash.urllib.request.urlopen
        statdash.urllib.request.urlopen = self.fake_download(source)
        try:
            code = statdash.update_self(
                url="https://example.invalid/statdash.py",
                script_path=script,
                restart=lambda: restarts.append(1) or Result())
        finally:
            statdash.urllib.request.urlopen = original
        with open(script, encoding="utf-8") as fh:
            content = fh.read()
        return code, content, restarts, os.path.exists(script + ".bak")

    def test_update_replaces_and_restarts(self):
        source = ('__version__ = "99.0.0"\n'
                  "# statdash\ndef run_hub():\n    pass\n")
        code, content, restarts, backup = self.run_update(source)
        self.assertEqual(code, 0)
        self.assertIn("99.0.0", content)
        self.assertEqual(restarts, [1])
        self.assertTrue(backup)

    def test_update_rejects_garbage_and_old_versions(self):
        for source in ("<html>login page</html>",
                       '__version__ = "0.0.1"\n'
                       "# statdash\ndef run_hub():\n    pass\n"):
            code, content, restarts, _backup = self.run_update(source)
            self.assertEqual(content, "# old version\n")
            self.assertEqual(restarts, [])

    def test_update_rolls_back_when_restart_fails(self):
        source = ('__version__ = "99.0.0"\n'
                  "# statdash\ndef run_hub():\n    pass\n")
        code, content, restarts, backup = self.run_update(
            source, restart_code=1)
        self.assertEqual(code, 1)
        self.assertEqual(content, "# old version\n")
        self.assertEqual(len(restarts), 2)
        self.assertTrue(backup)


class HelperTest(unittest.TestCase):
    def test_systemd_quote(self):
        self.assertEqual(statdash._systemd_quote('/opt/my dir/100%.py'),
                         '"/opt/my dir/100%%.py"')

    def test_collect_stats_shape(self):
        stats = statdash.collect_node_stats({})
        for key in ("cpu", "cpu_cores", "ram", "ram_total_gb", "disk",
                    "disk_total_gb", "up", "down"):
            self.assertIn(key, stats)
        self.assertGreaterEqual(stats["cpu_cores"], 1)


if __name__ == "__main__":
    unittest.main()
