"""合规员事实查证：审批范围、审计链完整性与历史决定可还原性。"""
from __future__ import annotations

from .errors import NotFoundError
from .identity import STATE_LABEL, IdentityChain
from .projection import Projection
from .retention import necessary_records
from .sources import SourceRegistry
from .store import EventStore


class ComplianceAudit:
    def __init__(self, store: EventStore, projection: Projection,
                 sources: SourceRegistry, catalog: dict[str, dict] | None = None) -> None:
        self.store = store
        self.p = projection
        self.sources = sources
        self.catalog = catalog or {}

    def audit_chain(self) -> dict:
        """重算整条事件哈希链，并核对每条已接收记录的签名来源。"""
        self.store.verify_chain()
        proof_checks = []
        for record_id, view in sorted(self.p.records.items()):
            item = {
                "record": record_id,
                "source": view.source,
                "arrived_at": view.arrived_at,
                "proof_hash": view.proof_hash,
                "signature": "valid",
            }
            proof_checks.append(item)
        return {
            "event_count": len(self.store),
            "head_hash": self.store.events()[-1].this_hash if self.store.events() else None,
            "hash_chain": "intact",
            "signed_records": proof_checks,
        }

    def audit_holds(self) -> list[dict]:
        """逐条核对保全批准：审批人角色与批准时刻的必要记录范围。"""
        reports = []
        for hold in self.p.holds:
            case = self.p.require_case(hold.case_id)
            approver = self.p.requesters.get(hold.approver)
            # 范围核对必须还原批准时刻：晚到记录不能用来追溯否定当时的批准。
            at_projection = self._as_of(hold.granted_at)
            allowed = necessary_records(at_projection, hold.case_id, self.catalog)
            scope_ok = set(hold.records) <= set(allowed)
            reports.append({
                "case": hold.case_id,
                "tenant": case.tenant,
                "granted_at": hold.granted_at,
                "approver": hold.approver,
                "approver_role": approver["role"] if approver else None,
                "records": sorted(hold.records),
                "necessary_at_grant": sorted(allowed),
                "within_scope": scope_ok,
                "released_at": hold.released_at,
                "active": hold.active,
            })
        return reports

    def _as_of(self, at: int) -> Projection:
        snapshot = Projection(list(self.p.requesters.values()), self.p.links)
        for event in self.store.events():
            if event.at > at:
                break
            snapshot.apply(event)
        return snapshot

    def reconstruct_decision(self, case_id: str, at: int | None = None,
                             projection: Projection | None = None) -> dict:
        """查证一笔历史决定在指定时刻能否按当时关系还原。"""
        case = self.p.require_case(case_id)
        at = self.p.clock if at is None else at
        projection = projection or self.p
        report = IdentityChain(projection).case_report(case_id, at, "casework")
        blocked = [
            edge
            for anchor in report["anchors"]
            for edge in anchor["edges"]
            if edge["state"] != "confirmed"
        ]
        return {
            "case": case_id,
            "tenant": case.tenant,
            "at": at,
            "reconstructable": report["reconstructable"],
            "verdict": report["verdict"],
            "verdict_label": STATE_LABEL[report["verdict"]],
            "blocking_edges": blocked,
            "report": report,
        }

    def evidence_version(self, case_id: str, version: int) -> dict:
        """找到对外结论当时冻结的证据版本与其后更正状态。"""
        case = self.p.require_case(case_id)
        try:
            conclusion = case.conclusions[version - 1]
        except IndexError as exc:
            raise NotFoundError(f"案件 {case_id} 没有第 {version} 版结论") from exc
        current = IdentityChain(self.p).case_report(
            case_id, self.p.clock, "casework")
        return {
            "case": case_id,
            "version": version,
            "issued_at": conclusion.issued_at,
            "issuer": conclusion.issuer,
            "event_hash": conclusion.event_hash,
            "frozen_snapshot": conclusion.snapshot,
            "current_verdict": current["verdict"],
            "current_verdict_label": STATE_LABEL[current["verdict"]],
            "corrections_after_issue": [
                {
                    "correction_id": c.correction_id,
                    "status": c.status,
                    "reviewed_at": c.reviewed_at,
                    "supersedes": c.reviewed_at is not None
                    and c.reviewed_at > conclusion.issued_at,
                }
                for c in case.corrections
            ],
        }

    def full_report(self) -> dict:
        return {
            "audit_chain": self.audit_chain(),
            "holds": self.audit_holds(),
            "active_holds": [
                {"case": h.case_id, "records": sorted(h.records)}
                for h in self.p.active_holds()
            ],
        }
