"""保全授权、到期清除与租户隔离测试。"""
import unittest

try:
    from tests._bootstrap import ROOT
except ModuleNotFoundError:  # python -I discover 时测试作为顶层模块导入
    from _bootstrap import ROOT

from casework import CaseworkService
from casework.errors import HoldScopeError, PermissionDenied, ValidationError


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.service = CaseworkService(ROOT / "data", ROOT / "proofs")

    def test_necessary_scope_follows_links_and_anchors(self):
        c77 = set(self.service.necessary_scope("C77")["necessary_records"])
        self.assertEqual(c77, {"A11", "R18", "S28", "S41"})
        c78 = set(self.service.necessary_scope("C78")["necessary_records"])
        self.assertEqual(c78, {"A11", "R18", "S28", "S31", "S41"})

    def test_hold_cannot_exceed_case_scope(self):
        with self.assertRaises(HoldScopeError):
            self.service.grant_hold("C77", ["B01"], "u90")
        with self.assertRaises(HoldScopeError):
            self.service.grant_hold("C78", ["R20"], "u90")

    def test_only_compliance_of_same_tenant_can_hold(self):
        with self.assertRaises(PermissionDenied):
            self.service.grant_hold("C77", ["S28"], "u22")  # 申请人
        with self.assertRaises(PermissionDenied):
            self.service.grant_hold("C77", ["S28"], "u27")  # 其他租户

    def test_expiry_hides_locals_but_hold_keeps_them_for_casework(self):
        regular = self.service.view_records("u22", at=33)
        for row in regular["records"]:
            self.assertIsNone(row["local"])
        held = self.service.view_case_chain("C77", "u90", at=33)
        visible = [e for a in held["anchors"] for e in a["edges"]
                   if e["local"] is not None]
        self.assertTrue(visible)  # 保全范围内关联证据仍可用于办案

    def test_late_record_under_hold_does_not_return_to_regular_query(self):
        regular = self.service.view_records("u22", at=36)
        s41 = next(r for r in regular["records"] if r["record"] == "S41")
        self.assertIsNone(s41["local"])
        self.assertEqual(s41["association"], "held")

    def test_late_record_without_hold_is_born_expunged_after_expiry(self):
        # 直接驱动投影状态机：到期之后、无保全覆盖到达的记录，
        # 人员关联必须出生即清除，不能因新事件复活普通查询。
        from casework.projection import ASSOCIATION_EXPIRE, LATE_DELIVERY, Projection
        from casework.store import EventStore

        store = EventStore()
        projection = Projection(
            self.service._raw["requesters"], self.service._raw["record_links"])
        store.append(60, ASSOCIATION_EXPIRE, "tenant-a", {})
        projection.apply(store.events()[-1])
        item = {"source": "station", "record": "S55", "tenant": "tenant-a",
                "observed": 21, "local": "front-9", "anchor": "job-18",
                "action": "authorize"}
        store.append(61, LATE_DELIVERY, "S55", {"record": item})
        projection.apply(store.events()[-1])
        view = projection.records["S55"]
        self.assertEqual(view.association, "expunged")
        self.assertEqual(view.expunged_at, 61)

    def test_release_keeps_records_while_another_case_holds_them(self):
        # t45 解除 C77：R18/S28 仍被 C78 保全，必须保留。
        snap = self.service.replay_as_of(46)
        for record_id in ("R18", "S28"):
            self.assertEqual(snap.records[record_id].association, "held")
            self.assertIn("C78", snap.records[record_id].held_by)
        # A11 仅属 C77，解除后无继续保留理由，立即清除。
        self.assertEqual(snap.records["A11"].association, "expunged")

    def test_final_release_expunges_remaining_associations(self):
        snap = self.service.replay_as_of(56)
        for record_id in ("R18", "S28", "S31", "S41"):
            self.assertEqual(snap.records[record_id].association, "expunged")
            self.assertIsNotNone(snap.records[record_id].expunged_at)

    def test_tenant_isolation_for_regular_queries(self):
        a_rows = {r["record"] for r in
                  self.service.view_records("u22")["records"]}
        b_rows = {r["record"] for r in
                  self.service.view_records("u27")["records"]}
        self.assertTrue(a_rows)
        self.assertTrue(b_rows)
        self.assertFalse(a_rows & b_rows)
        with self.assertRaises(PermissionDenied):
            self.service.view_case_chain("C77", "u27")

    def test_requester_can_only_read_own_case_progress(self):
        with self.assertRaises(PermissionDenied):
            self.service.case_progress("C78", "u27")
        progress = self.service.case_progress("C77", "u22")
        stages = [item["stage"] for item in progress["progress"]]
        self.assertIn("保全批准", stages)
        self.assertIn("解除保全", stages)

    def test_cannot_expire_with_clock_rewind(self):
        with self.assertRaises(ValidationError):
            self.service.expire_associations("tenant-a", at=1)


if __name__ == "__main__":
    unittest.main()
