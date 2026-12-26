import base64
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

    def test_oversized_report_body_is_rejected(self):
        status, _ = self.request(
            "/report?id=web1", data=b"x" * (statdash.MAX_REPORT_BODY + 1))
        self.assertEqual(status, 413)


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
