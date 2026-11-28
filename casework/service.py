"""本地办案服务门面：接入回放事实、执行权限规则并编排各领域模块。"""
from __future__ import annotations

import json
from pathlib import Path

from .compliance import ComplianceAudit
from .errors import PermissionDenied, ValidationError
from .identity import IdentityChain
from .projection import (
    ASSOCIATION_EXPIRE,
    CASE_OPEN,
    CONCLUSION,
    CORRECTION,
    HOLD_GRANT,
    HOLD_RELEASE,
    LATE_DELIVERY,
    RECEIVE,
    REVIEW,
    Projection,
)
from .retention import Visibility, necessary_records, validate_hold_scope
from .sources import SourceRegistry
from .store import canonical, EventStore

# timeline.json 中文事件 -> 服务内部事件种类。
_TIMELINE_KIND = {
    "接收": RECEIVE,
    "保全批准": HOLD_GRANT,
    "解除保全": HOLD_RELEASE,
    "普通关联到期": ASSOCIATION_EXPIRE,
    "迟到补交": LATE_DELIVERY,
    "人员更正": CORRECTION,
    "更正复核": REVIEW,
}


class CaseworkService:
    """持续接收合成记录、受理申诉并按授权查阅证据的本地服务。"""

    def __init__(self, data_dir: str | Path, proofs_dir: str | Path) -> None:
        self.data_dir = Path(data_dir)
        self.proofs_dir = Path(proofs_dir)
        self._load()
        self.sources = SourceRegistry(self._raw["authorities"])
        for record in self._raw["records"]:
            self.sources.check_record(record)
        self.store = EventStore()
        self.projection = Projection(self._raw["requesters"], self._raw["record_links"])
        self.audit = ComplianceAudit(self.store, self.projection, self.sources,
                                     catalog=self._record_index)
        self._bootstrap()

    # ------------------------------------------------------------------ 装载
    def _load(self) -> None:
        self._raw = {
            path.stem: json.loads(path.read_text(encoding="utf-8"))
            for path in self.data_dir.glob("*.json")
        }
        for name in ("authorities", "records", "record_links",
                     "requesters", "cases", "timeline"):
            if name not in self._raw:
                raise ValidationError(f"缺少资料流: {name}")
        self._record_index = {r["record"]: r for r in self._raw["records"]}

    def _bootstrap(self) -> None:
        """先受理案件，再按本地到达时间重放 timeline。"""
        for case in sorted(self._raw["cases"], key=lambda c: c["case"]):
            self.open_case(case["case"], case["tenant"], case["requested_by"],
                           case["anchors"], at=0)
        for event in sorted(self._raw["timeline"], key=lambda e: e["at"]):
            kind = _TIMELINE_KIND[event["kind"]]
            facts = self._bootstrap_facts(kind, event)
            self.store.append(event["at"], kind, event["ref"], facts)
            self.projection.apply(self.store.events()[-1])

    def _bootstrap_facts(self, kind: str, event: dict) -> dict:
        if kind == RECEIVE:
            return {"ids": event["facts"]["ids"],
                    "records": [self._require_registered(rid)
                                for rid in event["facts"]["ids"]]}
        if kind == LATE_DELIVERY:
            return {"record": self._require_registered(event["ref"])}
        return dict(event["facts"])

    def _require_registered(self, record_id: str) -> dict:
        try:
            return self._record_index[record_id]
        except KeyError as exc:
            raise ValidationError(f"记录 {record_id} 未在记录底账登记") from exc

    def _actor(self, actor_id: str) -> dict:
        try:
            return self.projection.requesters[actor_id]
        except KeyError as exc:
            raise ValidationError(f"行为人 {actor_id} 不在办案入口目录") from exc

    def _require_role(self, actor_id: str, role: str) -> dict:
        actor = self._actor(actor_id)
        if actor["role"] != role:
            raise PermissionDenied(f"该操作需要 {role} 角色")
        return actor

    def _require_tenant(self, actor_id: str, tenant: str) -> dict:
        actor = self._actor(actor_id)
        if actor["tenant"] != tenant:
            raise PermissionDenied("租户查询不能看到其他租户的人员关联")
        return actor

    def _next_at(self, at: int | None) -> int:
        clock = self.store.clock
        if at is None:
            return clock + 1
        if at < clock:
            raise ValidationError(f"事件时钟不能倒退: {at} < {clock}")
        return at

    def replay_as_of(self, at: int) -> Projection:
        """从事件日志重放到演练时刻 at，得到严格时点状态。

        终态投影不能回答“当时是谁”：到期清除、保全与更正都必须按查询
        时刻重放，避免用今天的身份关系替代旧记录里的关系。
        """
        snapshot = Projection(self._raw["requesters"], self._raw["record_links"])
        for event in self.store.events():
            if event.at > at:
                break
            snapshot.apply(event)
        return snapshot

    def _record_event(self, at: int, kind: str, ref: str, facts: dict) -> None:
        # 先做投影业务预检查，全部通过才写日志，保证失败不留孤儿事件。
        self.projection.preflight(kind, ref, facts)
        event = self.store.append(at, kind, ref, facts)
        self.projection.apply(event)

    # ------------------------------------------------------------------ 受理
    def open_case(self, case_id: str, tenant: str, requested_by: str,
                  anchors: list[str], at: int | None = None) -> dict:
        at = self._next_at(at)
        actor = self._actor(requested_by)
        if actor["role"] != "申请人":
            raise PermissionDenied("只有申请人可以提交申诉")
        if actor["tenant"] != tenant:
            raise PermissionDenied("申请人不能跨租户提交申诉")
        if not anchors:
            raise ValidationError("申诉至少包含一个业务引用")
        self._record_event(at, CASE_OPEN, case_id, {
            "tenant": tenant,
            "requested_by": requested_by,
            "anchors": list(anchors),
        })
        return {"case": case_id, "opened_at": at}

    # ------------------------------------------------------------------ 接收
    def receive_records(self, record_ids: list[str], at: int | None = None) -> dict:
        at = self._next_at(at)
        if not record_ids:
            raise ValidationError("接收清单为空")
        items = []
        for record_id in dict.fromkeys(record_ids):
            item = self._require_registered(record_id)
            self.sources.check_record(item)
            self.sources.verify_proof(item, self.proofs_dir)
            items.append(item)
        self._record_event(at, RECEIVE, "records", {
            "ids": [item["record"] for item in items],
            "records": items,
        })
        return {"at": at, "received": [item["record"] for item in items]}

    def ingest_signed(self, record: dict, at: int | None = None) -> dict:
        """持续接收一份带签名的新合成记录（晚到事件走同一入口）。"""
        at = self._next_at(at)
        required = ("source", "record", "tenant", "observed", "local",
                    "anchor", "action")
        missing = [f for f in required if f not in record]
        if missing:
            raise ValidationError(f"记录缺少字段: {missing}")
        if record["record"] in self._record_index:
            raise ValidationError(f"记录 {record['record']} 已登记")
        self.sources.check_record(record)
        item = dict(record)
        self.sources.verify_proof(item, self.proofs_dir)
        self._record_event(at, LATE_DELIVERY, item["record"], {"record": item})
        self._record_index[item["record"]] = item
        return {"at": at, "record": item["record"]}

    def expire_associations(self, tenant: str, at: int | None = None) -> dict:
        at = self._next_at(at)
        self._record_event(at, ASSOCIATION_EXPIRE, tenant, {})
        return {"at": at, "tenant": tenant}

    # ------------------------------------------------------------------ 保全
    def grant_hold(self, case_id: str, record_ids: list[str],
                   approver: str, at: int | None = None) -> dict:
        at = self._next_at(at)
        case = self.projection.require_case(case_id)
        actor = self._require_role(approver, "合规")
        self._require_tenant(approver, case.tenant)
        if not record_ids:
            raise ValidationError("保全范围为空")
        validate_hold_scope(self.projection, case_id, list(record_ids),
                            catalog=self._record_index)
        self._record_event(at, HOLD_GRANT, case_id, {
            "approver": actor["id"],
            "records": list(dict.fromkeys(record_ids)),
        })
        return {"at": at, "case": case_id, "records": list(record_ids)}

    def release_hold(self, case_id: str, actor_id: str,
                     at: int | None = None) -> dict:
        at = self._next_at(at)
        case = self.projection.require_case(case_id)
        actor = self._require_role(actor_id, "合规")
        self._require_tenant(actor_id, case.tenant)
        self._record_event(at, HOLD_RELEASE, case_id, {"actor": actor["id"]})
        return {"at": at, "case": case_id}

    # ------------------------------------------------------------------ 更正
    def submit_correction(self, case_id: str, source: str, old_local: str,
                          new_local: str, at: int | None = None) -> dict:
        at = self._next_at(at)
        case = self.projection.require_case(case_id)
        self.sources.get(source)  # 来源必须可校验
        if old_local == new_local:
            raise ValidationError("更正前后编号相同")
        correction_id = f"CR-{len(self.projection.corrections) + 1:03d}"
        self._record_event(at, CORRECTION, case_id, {
            "source": source, "old": old_local, "new": new_local,
            "correction_id": correction_id,
        })
        return {"at": at, "case": case_id, "correction_id": correction_id}

    def review_correction(self, case_id: str, reviewer: str,
                          decision: str = "confirmed",
                          correction_id: str | None = None,
                          at: int | None = None) -> dict:
        at = self._next_at(at)
        if decision not in ("confirmed", "withdrawn"):
            raise ValidationError("复核决定只能是 confirmed 或 withdrawn")
        self._record_event(at, REVIEW, case_id, {
            "actor": reviewer, "decision": decision,
            "correction_id": correction_id,
        })
        return {"at": at, "case": case_id, "decision": decision}

    # ------------------------------------------------------------------ 结论
    def issue_conclusion(self, case_id: str, issuer: str,
                         at: int | None = None) -> dict:
        """冻结当时证据版本：记录内容哈希、关联状态与更正状态一并入快照。"""
        at = self._next_at(at)
        case = self.projection.require_case(case_id)
        actor = self._require_role(issuer, "合规")
        self._require_tenant(issuer, case.tenant)
        report = IdentityChain(self.projection).case_report(case_id, at, "casework")
        snapshot = {
            "at": at,
            "verdict": report["verdict"],
            "anchors": report["anchors"],
            "records": [
                {
                    "record": view.record_id,
                    "proof_hash": view.proof_hash,
                    "association": view.association,
                    "arrived_at": view.arrived_at,
                }
                for view in self.projection.records.values()
                if view.tenant == case.tenant
            ],
            "corrections": [
                {
                    "correction_id": c.correction_id,
                    "source": c.source,
                    "status": c.status,
                    "reviewed_at": c.reviewed_at,
                }
                for c in case.corrections
            ],
        }
        event = self.store.append(at, CONCLUSION, case_id, {
            "issuer": actor["id"], "snapshot": snapshot,
        })
        self.projection.apply(event)
        return {"case": case_id, "version": len(case.conclusions),
                "event_hash": event.this_hash}

    # ------------------------------------------------------------------ 查询
    def view_case_chain(self, case_id: str, actor_id: str,
                        at: int | None = None) -> dict:
        case = self.projection.require_case(case_id)
        actor = self._actor(actor_id)
        current_at = self.projection.clock
        at = current_at if at is None else at
        if actor["role"] == "申请人":
            if case.requested_by != actor_id:
                raise PermissionDenied("只能查看自己提交的申诉")
            mode = Visibility.REGULAR
        else:
            if actor["tenant"] != "joint" and actor["tenant"] != case.tenant:
                raise PermissionDenied("不能查看其他租户的案件")
            mode = Visibility.CASEWORK
        projection = self.projection if at == current_at else self.replay_as_of(at)
        return IdentityChain(projection).case_report(case_id, at, mode)

    def view_records(self, actor_id: str, at: int | None = None) -> dict:
        """普通查询：到期/保全遮蔽的人员关联一律脱敏，且限定本租户。"""
        actor = self._actor(actor_id)
        current_at = self.projection.clock
        at = current_at if at is None else at
        projection = self.projection if at == current_at else self.replay_as_of(at)
        rows = []
        for record_id, view in sorted(projection.records.items()):
            if actor["tenant"] != "joint" and view.tenant != actor["tenant"]:
                continue
            if view.arrived_at > at:
                continue
            # 日常查询只在关联有效且属于本租户时返回 local；联合角色的
            # 人员关联查阅必须走带保全授权的案件端点，而不是日常列表。
            local = view.local if (
                view.association == "active"
                and actor["tenant"] == view.tenant
            ) else None
            rows.append({
                "record": view.record_id,
                "source": view.source,
                "tenant": view.tenant,
                "observed": view.observed,
                "arrived_at": view.arrived_at,
                "anchor": view.anchor,
                "action": view.action,
                "local": local,
                "association": view.association,
            })
        return {"actor": actor_id, "tenant_scope": actor["tenant"],
                "at": at, "records": rows}

    def case_progress(self, case_id: str, actor_id: str) -> dict:
        """普通人员只能查自己的请求对应的办案进度与更正采纳情况。"""
        case = self.projection.require_case(case_id)
        actor = self._actor(actor_id)
        if actor["role"] == "申请人" and case.requested_by != actor_id:
            raise PermissionDenied("只能查询自己的申诉进度")
        if actor["role"] != "申请人" and actor["tenant"] != "joint" \
                and actor["tenant"] != case.tenant:
            raise PermissionDenied("不能查询其他租户的案件")
        return {
            "case": case_id,
            "status": case.status,
            "anchors": list(case.anchors),
            "progress": list(case.progress),
            "corrections": [
                {
                    "correction_id": c.correction_id,
                    "source": c.source,
                    "status": c.status,
                    "adopted": c.status == "confirmed",
                    "submitted_at": c.submitted_at,
                    "reviewed_at": c.reviewed_at,
                }
                for c in case.corrections
            ],
            "conclusion_versions": [c.version for c in case.conclusions],
        }

    def necessary_scope(self, case_id: str) -> dict:
        return {"case": case_id,
                "necessary_records": sorted(necessary_records(
                    self.projection, case_id, catalog=self._record_index))}

    def export_journal(self) -> list[dict]:
        """导出带哈希链的完整审计日志。"""
        return [event.to_dict() for event in self.store.events()]

    def replay_canonical_bytes(self) -> bytes:
        """供外部核对的规范事件载荷。"""
        return b"\n".join(canonical({
            "seq": e.seq, "at": e.at, "kind": e.kind,
            "ref": e.ref, "facts": e.facts,
        }) for e in self.store.events())
