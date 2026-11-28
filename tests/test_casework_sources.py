"""出具方目录与签名来源核对测试。"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from tests._bootstrap import ROOT
except ModuleNotFoundError:  # python -I discover 时测试作为顶层模块导入
    from _bootstrap import ROOT

from casework.errors import IntegrityError, ValidationError
from casework.sources import SourceRegistry


class SourceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.authorities = json.loads((ROOT / "data" / "authorities.json")
                                      .read_text(encoding="utf-8"))
        self.records = json.loads((ROOT / "data" / "records.json")
                                  .read_text(encoding="utf-8"))
        self.registry = SourceRegistry(self.authorities)
        self.proofs = ROOT / "proofs"

    def test_all_records_within_authority(self):
        for record in self.records:
            self.registry.check_record(record)

    def test_unknown_source_rejected(self):
        with self.assertRaises(ValidationError):
            self.registry.check_record({**self.records[0], "source": "nobody"})

    def test_unauthorized_kind_rejected(self):
        # id-a 只能提供 authenticate/membership，不能提供 access。
        record = next(r for r in self.records if r["action"] == "authenticate")
        with self.assertRaises(ValidationError):
            self.registry.check_record({**record, "action": "authorize"})

    def test_every_signed_proof_verifies_and_matches_record(self):
        for record in self.records:
            envelope = self.registry.verify_proof(record, self.proofs)
            self.assertEqual(envelope["source"], record["source"])
            self.assertEqual(envelope["record"], record["record"])

    def test_tampered_record_fails(self):
        record = next(r for r in self.records if r["record"] == "A11")
        with self.assertRaises(IntegrityError):
            self.registry.verify_proof({**record, "local": "forged"}, self.proofs)

    def test_tampered_signature_fails(self):
        record = next(r for r in self.records if r["record"] == "A11")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "public").mkdir()
            payload = self.proofs / "id-a-A11.json"
            sig = self.proofs / "id-a-A11.sig"
            (tmp / "id-a-A11.json").write_bytes(payload.read_bytes())
            (tmp / "id-a-A11.sig").write_bytes(b"\x00" * 64)
            (tmp / "public" / "id-a.pub").write_bytes(
                (self.proofs / "public" / "id-a.pub").read_bytes())
            with self.assertRaises(IntegrityError):
                self.registry.verify_proof(record, tmp)

    def test_openssl_available(self):
        result = subprocess.run(["openssl", "version"], capture_output=True)
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
