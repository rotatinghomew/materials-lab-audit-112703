"""认证事件—访问权限身份链的三态时点测试。"""
import unittest

try:
    from tests._bootstrap import ROOT
except ModuleNotFoundError:  # python -I discover 时测试作为顶层模块导入
    from _bootstrap import ROOT

from casework import CaseworkService
from casework.identity import CONFIRMED, MISSING, UNCONFIRMED


def edges_by_hop(report):
    return {edge["hop"]: edge
            for anchor in report["anchors"]
            for edge in anchor["edges"]}


class IdentityChainTests(unittest.TestCase):
    def setUp(self):
        self.service = CaseworkService(ROOT / "data", ROOT / "proofs")

    def test_early_state_is_unconfirmed_due_to_pending_qualification(self):
        report = self.service.view_case_chain("C77", "u90", at=20)
        self.assertEqual(report["verdict"], UNCONFIRMED)
        edges = edges_by_hop(report)
        self.assertEqual(edges["认证事件"]["state"], CONFIRMED)
        self.assertEqual(edges["认证事件"]["local"], "old-P22")
        self.assertEqual(edges["设备资格"]["state"], UNCONFIRMED)
        self.assertIsNone(edges["设备资格"]["record"])

    def test_late_qualification_confirms_identity_inside_hold(self):
        # S41 在 t34 到达，且处于 C78 保全内；C78 合规视角此时应可确认。
        report = self.service.view_case_chain("C78", "u90", at=36)
        job17 = next(a for a in report["anchors"] if a["anchor"] == "job-17")
        edges = {e["hop"]: e for e in job17["edges"]}
        self.assertEqual(edges["设备资格"]["state"], CONFIRMED)
        self.assertEqual(edges["设备资格"]["record"], "S41")

    def test_hold_does_not_leak_across_independent_cases(self):
        # A11 只在 C77 的保全内，C78 视角看不到其人员关联。
        report = self.service.view_case_chain("C78", "u90", at=36)
        edges = edges_by_hop(report)
        self.assertEqual(edges["认证事件"]["state"], UNCONFIRMED)
        self.assertIsNone(edges["认证事件"]["local"])
        self.assertIn("保全", edges["认证事件"]["reasons"][0])

    def test_missing_session_basis_is_missing_state(self):
        # job-18 的 claimed_session 链接 to_id 为空：授权依据缺失。
        report = self.service.view_case_chain("C78", "u90", at=30)
        job18 = next(a for a in report["anchors"] if a["anchor"] == "job-18")
        self.assertEqual(job18["state"], MISSING)
        gap = next(e for e in job18["edges"] if e["hop"] == "会话依据")
        self.assertEqual(gap["state"], MISSING)
        self.assertIn("为空", gap["reasons"][0])

    def test_expiry_removes_personnel_association_after_last_hold_released(self):
        report = self.service.view_case_chain("C77", "u90", at=50)
        self.assertEqual(report["verdict"], MISSING)
        edges = edges_by_hop(report)
        self.assertEqual(edges["访问授权"]["state"], MISSING)
        self.assertIsNone(edges["访问授权"]["local"])

    def test_requester_regular_view_never_shows_held_or_expunged_local(self):
        # 普通申请人在保全期间也看不到被保全遮蔽的 local。
        report = self.service.view_case_chain("C77", "u22", at=36)
        for anchor in report["anchors"]:
            for edge in anchor["edges"]:
                if edge["association"] in ("held", "expunged"):
                    self.assertIsNone(edge["local"])

    def test_correction_applies_only_after_review_and_keeps_history(self):
        before = self.service.view_case_chain("C77", "u90", at=30)
        after = self.service.view_case_chain("C77", "u90", at=42)
        self.assertEqual(edges_by_hop(before)["认证事件"]["local"], "old-P22")
        self.assertIsNone(edges_by_hop(before)["认证事件"]["correction"])
        auth_after = edges_by_hop(after)["认证事件"]
        self.assertEqual(auth_after["local"], "P24")
        self.assertEqual(auth_after["correction"]["old"], "old-P22")
        self.assertEqual(auth_after["correction"]["new"], "P24")

    def test_tenant_b_chain_is_independent_from_tenant_a_correction(self):
        # old-P22 在两个租户都出现；tenant-a 的更正不能改写 tenant-b 的归属。
        from casework.identity import IdentityChain
        report = IdentityChain(self.service.projection).anchor_report(
            "job-21", 56, "casework")
        edges = {e.hop: e for e in report.edges}
        self.assertEqual(edges["认证事件"].local, "old-P22")
        self.assertIsNone(edges["认证事件"].correction)

    def test_no_future_records_visible_before_arrival(self):
        report = self.service.view_case_chain("C78", "u90", at=20)
        edges = edges_by_hop(report)
        # S41 observed=15 但 t34 才到达，t20 不能作为已确认证据。
        self.assertNotEqual(edges["设备资格"]["state"], CONFIRMED)


if __name__ == "__main__":
    unittest.main()
