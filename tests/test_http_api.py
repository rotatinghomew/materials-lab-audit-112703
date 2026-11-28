"""办案 HTTP 服务的端到端测试。"""
import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

try:
    from tests._bootstrap import ROOT
except ModuleNotFoundError:  # python -I discover 时测试作为顶层模块导入
    from _bootstrap import ROOT

from casework.server import make_server


def call(method, url, actor=None, body=None):
    headers = {"Content-Type": "application/json"}
    if actor:
        headers["X-Actor"] = actor
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class HttpApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0,
                                 ROOT / "data", ROOT / "proofs")
        cls.worker = threading.Thread(target=cls.server.serve_forever,
                                      kwargs={"poll_interval": 0.02},
                                      daemon=True)
        cls.worker.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.worker.join(timeout=5)
        cls.server.server_close()

    def test_health_and_journal(self):
        status, body = call("GET", self.base + "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["clock"], 56)
        status, body = call("GET", self.base + "/journal")
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 0)
        self.assertIn("this_hash", body[0])

    def test_records_require_actor_and_enforce_tenant_scope(self):
        status, body = call("GET", self.base + "/records")
        self.assertEqual(status, 400)
        status, body = call("GET", self.base + "/records?at=30", actor="u22")
        self.assertEqual(status, 200)
        self.assertTrue(all(r["tenant"] == "tenant-a" for r in body["records"]))
        status, body = call("GET", self.base + "/records", actor="u27")
        self.assertEqual(status, 200)
        self.assertTrue(all(r["tenant"] == "tenant-b" for r in body["records"]))

    def test_case_chain_and_cross_tenant_block(self):
        status, body = call("GET", self.base + "/cases/C77", actor="u90")
        self.assertEqual(status, 200)
        self.assertEqual(body["case"], "C77")
        status, body = call("GET", self.base + "/cases/C77", actor="u27")
        self.assertEqual(status, 403)

    def test_progress_and_reconstruct_endpoints(self):
        status, body = call("GET", self.base + "/cases/C77/progress",
                            actor="u22")
        self.assertEqual(status, 200)
        self.assertTrue(body["corrections"])
        status, body = call("GET",
                            self.base + "/cases/C77/reconstruct?at=56",
                            actor="u90")
        self.assertEqual(status, 200)
        self.assertFalse(body["reconstructable"])

    def test_hold_scope_rejected_over_http(self):
        status, body = call("POST", self.base + "/cases/C77/holds",
                            actor="u90", body={"records": ["B01"]})
        self.assertEqual(status, 422)
        self.assertIn("超出", body["error"])

    def test_write_endpoint_appends_event(self):
        before = len(call("GET", self.base + "/journal")[1])
        status, body = call("POST", self.base + "/associations/expire",
                            actor="u90", body={"tenant": "tenant-b"})
        self.assertEqual(status, 200)
        after = len(call("GET", self.base + "/journal")[1])
        self.assertEqual(after, before + 1)

    def test_unknown_route_and_bad_json(self):
        status, _ = call("GET", self.base + "/nope")
        self.assertEqual(status, 404)
        request = Request(self.base + "/cases", method="POST",
                          data=b"{not-json",
                          headers={"Content-Type": "application/json",
                                   "X-Actor": "u90"})
        try:
            urlopen(request, timeout=5)
            self.fail("应返回错误")
        except HTTPError as exc:
            self.assertEqual(exc.code, 400)


if __name__ == "__main__":
    unittest.main()
