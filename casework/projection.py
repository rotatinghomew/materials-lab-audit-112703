"""事件投影：把只追加事件重放为办案状态。

投影不做访问控制，只表达事实与规则后果；查询服务在投影之上叠加
行为人范围检查。人员关联（record.local）是被保全与到期机制管理的对象，
业务记录骨架始终保留。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .errors import ConflictError, NotFoundError, PermissionDenied, ValidationError
from .store import StoredEvent, canonical

# 事件种类（与 timeline.json 的中文 kind 对应，另含服务内部动作）。
RECEIVE = "接收"
HOLD_GRANT = "保全批准"
HOLD_RELEASE = "解除保全"
ASSOCIATION_EXPIRE = "普通关联到期"
LATE_DELIVERY = "迟到补交"
CORRECTION = "人员更正"
REVIEW = "更正复核"
CASE_OPEN = "受理申诉"
CONCLUSION = "对外结论"


@dataclass
class RecordView:
    record_id: str
    source: str
    tenant: str
    observed: int
    local: str
    anchor: str
    action: str
    arrived_at: int
    proof_hash: str
    # 人员关联当前可见性：active 普通查询可见；held 仅保全范围可见；
    # expunged 已清除，普通与保全查询均不再返回 local。
    association: str = "active"
    expunged_at: int | None = None
    held_by: set[str] = field(default_factory=set)


@dataclass
class Hold:
    case_id: str
    records: frozenset[str]
    granted_at: int
    approver: str
    released_at: int | None = None

    @property
    def active(self) -> bool:
        return self.released_at is None


@dataclass
class Correction:
    correction_id: str
    case_id: str
    source: str
    old_local: str
    new_local: str
    submitted_at: int
    status: str = "submitted"          # submitted | confirmed | withdrawn
    reviewer: str | None = None
    reviewed_at: int | None = None

    @property
    def effective(self) -> bool:
        return self.status == "confirmed"


@dataclass
class Conclusion:
    case_id: str
    version: int
    issued_at: int
    issuer: str
    snapshot: dict
    event_hash: str


@dataclass
class Case:
    case_id: str
    tenant: str
    requested_by: str
    anchors: tuple[str, ...]
    opened_at: int
    status: str = "open"               # open | closed
    corrections: list[Correction] = field(default_factory=list)
    conclusions: list[Conclusion] = field(default_factory=list)
    progress: list[dict] = field(default_factory=list)


class Projection:
    def __init__(self, requesters: list[dict], links: list[dict]) -> None:
        self.requesters = {r["id"]: dict(r) for r in requesters}
        self.links = [dict(link) for link in links]
        self.records: dict[str, RecordView] = {}
        self.cases: dict[str, Case] = {}
        self.holds: list[Hold] = []
        self.corrections: list[Correction] = []
        self.expired_tenants: set[str] = set()
        self.clock = 0

    # ------------------------------------------------------------------ 重放
    def apply(self, event: StoredEvent) -> None:
        self.clock = event.at
        handler = {
            CASE_OPEN: self._on_case_open,
            RECEIVE: self._on_receive,
            LATE_DELIVERY: self._on_late,
            HOLD_GRANT: self._on_hold_grant,
            HOLD_RELEASE: self._on_hold_release,
            ASSOCIATION_EXPIRE: self._on_expire,
            CORRECTION: self._on_correction,
            REVIEW: self._on_review,
            CONCLUSION: self._on_conclusion,
        }.get(event.kind)
        if handler is None:
            raise ValidationError(f"未知事件种类: {event.kind}")
        handler(event)

    # ------------------------------------------------- 追加前预检查（不改变状态）
    def preflight(self, kind: str, ref: str, facts: dict) -> None:
        """在事件写入日志前完成全部业务校验，失败时不产生孤儿事件。"""
        if kind == CASE_OPEN:
            if ref in self.cases:
                raise ConflictError(f"案件 {ref} 已受理")
            requester = self._requester(facts["requested_by"])
            if requester["tenant"] != facts["tenant"]:
                raise PermissionDenied("申请人不属于案件租户，不能代为申诉")
        elif kind in (RECEIVE, LATE_DELIVERY):
            items = facts["records"] if kind == RECEIVE else [facts["record"]]
            for item in items:
                if item["record"] in self.records:
                    raise ConflictError(f"记录 {item['record']} 已接收")
        elif kind == HOLD_GRANT:
            case = self.require_case(ref)
            for record_id in facts["records"]:
                if any(h.case_id == case.case_id and record_id in h.records
                       and h.active for h in self.holds):
                    raise ConflictError(
                        f"案件 {case.case_id} 已保全记录 {record_id}")
        elif kind == HOLD_RELEASE:
            case = self.require_case(ref)
            if not any(h.case_id == case.case_id and h.active for h in self.holds):
                raise ConflictError(f"案件 {case.case_id} 没有生效中的保全")
        elif kind == CORRECTION:
            case = self.require_case(ref)
            if any(c.source == facts["source"] and c.old_local == facts["old"]
                   and c.status != "withdrawn" for c in case.corrections):
                raise ConflictError("同一来源与旧编号的更正已存在")
        elif kind == REVIEW:
            case = self.require_case(ref)
            pending = [c for c in case.corrections if c.status == "submitted"]
            correction_id = facts.get("correction_id")
            if correction_id is not None:
                pending = [c for c in pending if c.correction_id == correction_id]
            if not pending:
                raise ConflictError("没有待复核的更正")
            reviewer = self._requester(facts["actor"])
            if reviewer["role"] != "复核":
                raise PermissionDenied("只有复核角色可以确认或撤回归属")
            if reviewer["tenant"] != "joint" and reviewer["tenant"] != case.tenant:
                raise PermissionDenied("复核者不在该案件的访问范围内")
            if facts.get("decision", "confirmed") not in ("confirmed", "withdrawn"):
                raise ValidationError("复核决定只能是 confirmed 或 withdrawn")
        # CONCLUSION 与 ASSOCIATION_EXPIRE 无额外投影内约束。

    # --------------------------------------------------------------- 受理申诉
    def _on_case_open(self, event: StoredEvent) -> None:
        case_id = event.ref
        if case_id in self.cases:
            raise ConflictError(f"案件 {case_id} 已受理")
        requester = self._requester(event.facts["requested_by"])
        if requester["tenant"] != event.facts["tenant"]:
            raise PermissionDenied("申请人不属于案件租户，不能代为申诉")
        self.cases[case_id] = Case(
            case_id=case_id,
            tenant=event.facts["tenant"],
            requested_by=requester["id"],
            anchors=tuple(event.facts["anchors"]),
            opened_at=event.at,
            progress=[{"at": event.at, "stage": CASE_OPEN}],
        )

    # --------------------------------------------------------------- 记录接收
    def _on_receive(self, event: StoredEvent) -> None:
        for item in event.facts["records"]:
            self._ingest_record(item, event.at, late=False)

    def _on_late(self, event: StoredEvent) -> None:
        item = event.facts["record"]
        self._ingest_record(item, event.at, late=True)

    def _ingest_record(self, item: dict, at: int, late: bool) -> None:
        record_id = item["record"]
        if record_id in self.records:
            raise ConflictError(f"记录 {record_id} 已接收")
        view = RecordView(
            record_id=record_id,
            source=item["source"],
            tenant=item["tenant"],
            observed=item["observed"],
            local=item["local"],
            anchor=item["anchor"],
            action=item["action"],
            arrived_at=at,
            proof_hash=hashlib.sha256(canonical(item)).hexdigest(),
        )
        # 该租户的普通关联已到期：迟到资料只能进入保全范围，
        # 绝不能把已清掉的人员关联带回普通查询。
        if view.tenant in self.expired_tenants:
            if self._active_holds_for(record_id):
                view.association = "held"
                view.held_by = set(self._active_holds_for(record_id))
            else:
                view.association = "expunged"
                view.expunged_at = at
        self.records[record_id] = view

    # --------------------------------------------------------------- 保全生命周期
    def _on_hold_grant(self, event: StoredEvent) -> None:
        case = self.require_case(event.ref)
        ids = tuple(event.facts["records"])
        for record_id in ids:
            for hold in self.holds:
                if hold.case_id == case.case_id and record_id in hold.records and hold.active:
                    raise ConflictError(
                        f"案件 {case.case_id} 已保全记录 {record_id}"
                    )
        hold = Hold(
            case_id=case.case_id,
            records=frozenset(ids),
            granted_at=event.at,
            approver=event.facts["approver"],
        )
        self.holds.append(hold)
        for record_id in ids:
            view = self.records.get(record_id)
            if view is None:
                continue  # 范围可预先覆盖晚到记录，到达时再落入 held
            if view.association == "expunged":
                # 已按期清除的关联不因后到的保全复活。
                continue
            view.held_by.add(case.case_id)
            if view.tenant in self.expired_tenants or view.association == "held":
                view.association = "held"
        case.progress.append({"at": event.at, "stage": HOLD_GRANT,
                              "records": list(ids)})

    def _on_hold_release(self, event: StoredEvent) -> None:
        case = self.require_case(event.ref)
        released = [h for h in self.holds
                    if h.case_id == case.case_id and h.active]
        if not released:
            raise ConflictError(f"案件 {case.case_id} 没有生效中的保全")
        for hold in released:
            hold.released_at = event.at
            for record_id in hold.records:
                view = self.records.get(record_id)
                if view is None:
                    continue
                view.held_by.discard(case.case_id)
                if view.association == "expunged":
                    continue
                if view.held_by:
                    view.association = "held"  # 另一案件仍有独立保全依据
                elif view.tenant in self.expired_tenants:
                    view.association = "expunged"
                    view.expunged_at = event.at
                else:
                    view.association = "active"
        case.progress.append({"at": event.at, "stage": HOLD_RELEASE})

    def _on_expire(self, event: StoredEvent) -> None:
        tenant = event.ref
        self.expired_tenants.add(tenant)
        for view in self.records.values():
            if view.tenant != tenant or view.association == "expunged":
                continue
            if view.held_by:
                view.association = "held"       # 保全保留关联证据
            else:
                view.association = "expunged"
                view.expunged_at = event.at

    # --------------------------------------------------------------- 更正与复核
    def _on_correction(self, event: StoredEvent) -> None:
        case = self.require_case(event.ref)
        source = event.facts["source"]
        old_local = event.facts["old"]
        for correction in case.corrections:
            if correction.source == source and correction.old_local == old_local \
                    and correction.status != "withdrawn":
                raise ConflictError("同一来源与旧编号的更正已存在")
        correction = Correction(
            correction_id=event.facts.get("correction_id")
            or f"CR-{len(self.corrections) + 1:03d}",
            case_id=case.case_id,
            source=source,
            old_local=old_local,
            new_local=event.facts["new"],
            submitted_at=event.at,
        )
        self.corrections.append(correction)
        case.corrections.append(correction)
        case.progress.append({
            "at": event.at, "stage": CORRECTION,
            "correction_id": correction.correction_id, "status": correction.status,
        })

    def _on_review(self, event: StoredEvent) -> None:
        case = self.require_case(event.ref)
        correction_id = event.facts.get("correction_id")
        pending = [c for c in case.corrections if c.status == "submitted"]
        if correction_id is not None:
            pending = [c for c in pending if c.correction_id == correction_id]
        if not pending:
            raise ConflictError("没有待复核的更正")
        reviewer = self._requester(event.facts["actor"])
        if reviewer["role"] != "复核":
            raise PermissionDenied("只有复核角色可以确认或撤回归属")
        # 复核者只能在其访问范围内确认：联合复核者覆盖各租户，
        # 租户复核者只能确认本租户案件。
        if reviewer["tenant"] != "joint" and reviewer["tenant"] != case.tenant:
            raise PermissionDenied("复核者不在该案件的访问范围内")
        new_status = event.facts.get("decision", "confirmed")
        if new_status not in ("confirmed", "withdrawn"):
            raise ValidationError("复核决定只能是 confirmed 或 withdrawn")
        for correction in pending:
            correction.status = new_status
            correction.reviewer = reviewer["id"]
            correction.reviewed_at = event.at
            case.progress.append({
                "at": event.at, "stage": REVIEW,
                "correction_id": correction.correction_id, "status": new_status,
            })

    def _on_conclusion(self, event: StoredEvent) -> None:
        case = self.require_case(event.ref)
        version = len(case.conclusions) + 1
        conclusion = Conclusion(
            case_id=case.case_id,
            version=version,
            issued_at=event.at,
            issuer=event.facts["issuer"],
            snapshot=event.facts["snapshot"],
            event_hash=event.this_hash,
        )
        case.conclusions.append(conclusion)
        case.progress.append({
            "at": event.at, "stage": CONCLUSION,
            "version": version, "event_hash": event.this_hash,
        })

    # ------------------------------------------------------------------ 查询
    def require_case(self, case_id: str) -> Case:
        try:
            return self.cases[case_id]
        except KeyError as exc:
            raise NotFoundError(f"案件 {case_id} 不存在") from exc

    def require_record(self, record_id: str) -> RecordView:
        try:
            return self.records[record_id]
        except KeyError as exc:
            raise NotFoundError(f"记录 {record_id} 尚未到达或不存在") from exc

    def _requester(self, actor_id: str) -> dict:
        try:
            return self.requesters[actor_id]
        except KeyError as exc:
            raise NotFoundError(f"行为人 {actor_id} 不在办案入口目录") from exc

    def active_holds(self) -> list[Hold]:
        return [h for h in self.holds if h.active]

    def _active_holds_for(self, record_id: str) -> list[str]:
        return [h.case_id for h in self.holds
                if h.active and record_id in h.records]

    def links_for(self, tenant: str) -> list[dict]:
        return [link for link in self.links if link["tenant"] == tenant]

    def effective_corrections(self, at: int) -> list[Correction]:
        return [c for c in self.corrections
                if c.effective and c.reviewed_at is not None
                and c.reviewed_at <= at]
