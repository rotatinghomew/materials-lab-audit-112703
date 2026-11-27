"""检查演练来源和本地回放端。"""
import json
import subprocess
import threading
import unittest
from urllib.request import urlopen

from replay import ROOT, ReplayHandler, ThreadingHTTPServer


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.data = {p.stem: json.loads(p.read_bytes()) for p in (ROOT / "data").glob("*.json")}

    def test_replay_source(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), ReplayHandler) as server:
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            worker.start()
            try:
                prefix = "http://127.0.0.1:" + str(server.server_port)
                with urlopen(prefix + "/streams", timeout=5) as response:
                    self.assertEqual(set(json.load(response)), set(self.data))
                first = self.data["timeline"][0]
                with urlopen(prefix + "/timeline?through=" + str(first["at"]), timeout=5) as response:
                    events = json.load(response)
                self.assertIn(first, events)
                self.assertLess(len(events), len(self.data["timeline"]))
            finally:
                server.shutdown()
                worker.join()

    def test_source_relationships(self):
        d = self.data
        self.assertEqual({r["tenant"] for r in d["records"] if r["local"] == "old-P22"},
                         {"tenant-a", "tenant-b"})
        approvals = [set(r["facts"]["records"]) for r in d["timeline"] if r["kind"] == "保全批准"]
        self.assertTrue(approvals[0] & approvals[1])
        received = next(set(r["facts"]["ids"]) for r in d["timeline"] if r["kind"] == "接收")
        self.assertIn("S41", approvals[1] - received)
        self.assertTrue(any(r["from_id"] == "R18" and r["to_id"] == "job-17"
                            for r in d["record_links"]))
        self.assertTrue(any(r["from_id"] == "job-18" and r["to_id"] is None
                            for r in d["record_links"]))
        self.check_signatures()


    def check_signatures(self):
        proofs = ROOT / "proofs"
        files = list(proofs.glob("*.sig"))
        self.assertTrue(files)
        for signature in files:
            payload = signature.with_suffix(".json")
            key = proofs / "public" / json.loads(payload.read_bytes())["public_key"]
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                                     "-inkey", str(key), "-in", str(payload),
                                     "-sigfile", str(signature)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())


if __name__ == "__main__":
    unittest.main()
