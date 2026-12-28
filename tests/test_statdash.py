import base64
import http.client
import importlib.util
import json
import pathlib
import threading
import unittest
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
            self.assertEqual(statdash.discover_services(), [
                {"name": "xray", "state": "running"},
                {"name": "mybot", "state": "failed"},
                {"name": "docker", "state": "stopped"},
            ])
            self.assertEqual(
                statdash.collect_services(
                    ["xray", "docker.service", "mybot"]),
                [{"name": "xray", "state": "running"},
                 {"name": "docker", "state": "stopped"},
                 {"name": "mybot", "state": "failed"}])
            self.assertEqual(statdash.collect_services([]), [])
        finally:
            statdash._systemctl_output = original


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
