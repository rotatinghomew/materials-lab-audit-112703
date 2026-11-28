"""合规员查证测试：审计链、审批范围、可还原性与证据版本。"""
import unittest

try:
    from tests._bootstrap import ROOT
except ModuleNotFoundError:  # python -I discover 时测试作为顶层模块导入
    from _bootstrap import ROOT

from casework import CaseworkService
from casework.errors import IntegrityError, PermissionDenied
from casework.identity import MISSING, UNCONFIRMED


class ComplianceTests(unittest.TestCase):
    def setUp(self):
        self.service = CaseworkService(ROOT / "data", ROOT / "proofs")

    def test_hash_chain_intact_after_bootstrap(self):
        report = self.service.audit.audit_chain()
        self.assertEqual(report["hash_chain"], "intact")
        self.assertEqual(report["event_count"], len(self.service.store))
        self.assertTrue(all(item["signature"] == "valid"
                            for item in report["signed_records"]))

    def test_tampering_with_event_breaks_chain(self):
        event = self.service.store.events()[3]
        object.__setattr__(event, "ref", "TAMPERED")
        with self.assertRaises(IntegrityError):
            self.service.store.verify_chain()

    def test_append_extends_chain_and_recomputes(self):
        head_before = self.service.store.events()[-1].this_hash
        self.service.expire_associations("tenant-b")
        new_event = self.service.store.events()[-1]
        self.assertEqual(new_event.prev_hash, head_before)
        self.service.store.verify_chain()  # 不抛异常即衔接正确

    def test_hold_approval_scope_and_role_audited(self):
        for hold in self.service.audit.audit_holds():
            self.assertTrue(hold["within_scope"])
            self.assertEqual(hold["approver_role"], "合规")
            self.assertIn(hold["case"], ("C77", "C78"))

    def test_historical_decision_reconstructable_before_expiry(self):
        result = self.service.audit.reconstruct_decision(
            "C78", 36, self.service.replay_as_of(36))
        # job-17 各环节齐备；job-18 缺会话依据，整体仍不可完全还原。
        self.assertIn(result["verdict"], (UNCONFIRMED, MISSING))
        job17 = next(a for a in result["report"]["anchors"]
                     if a["anchor"] == "job-17")
        self.assertTrue(all(e["state"] != "missing" for e in job17["edges"]))

    def test_decision_not_reconstructable_after_associations_cleared(self):
        result = self.service.audit.reconstruct_decision("C77", 56)
        self.assertFalse(result["reconstructable"])
        self.assertTrue(result["blocking_edges"])

    def test_conclusion_freezes_evidence_version(self):
        issued = self.service.issue_conclusion("C78", "u90")
        version = self.service.audit.evidence_version("C78", issued["version"])
        self.assertEqual(version["event_hash"], issued["event_hash"])
        snapshot = version["frozen_snapshot"]
        # 快照记录的是冻结时刻的关联状态与内容哈希，后续变更不回写。
        hashes = {r["record"]: r["proof_hash"] for r in snapshot["records"]}
        for record_id, view in self.service.projection.records.items():
            if view.tenant == "tenant-a":
                self.assertEqual(hashes[record_id], view.proof_hash)
        self.assertGreater(snapshot["at"], 0)

    def test_withdrawn_correction_does_not_change_attribution(self):
        self.service.submit_correction("C77", "id-b", "old-P22", "P77")
        self.service.review_correction("C77", "u91", decision="withdrawn")
        progress = self.service.case_progress("C77", "u22")
        newest = progress["corrections"][-1]
        self.assertFalse(newest["adopted"])
        self.assertEqual(newest["status"], "withdrawn")

    def test_reviewer_scope_enforced(self):
        # 用未出现过的旧编号，避免与引导数据中已确认的更正键冲突。
        self.service.submit_correction("C77", "id-a", "old-P55", "P88",
                                       at=60)
        with self.assertRaises(PermissionDenied):
            self.service.review_correction("C77", "u22", at=61)  # 申请人不是复核

    def test_journal_is_canonical_and_complete(self):
        journal = self.service.export_journal()
        self.assertEqual([e["seq"] for e in journal],
                         list(range(1, len(journal) + 1)))
        # 规范字节可重复生成，且每行是一条规范 JSON。
        first = self.service.replay_canonical_bytes()
        second = self.service.replay_canonical_bytes()
        self.assertEqual(first, second)
        self.assertEqual(len(first.splitlines()), len(journal))


if __name__ == "__main__":
    unittest.main()
