"""认证事件与访问权限的时点身份链。

三态语义（严格按查询时刻 ``at`` 的已到达证据计算，不用当下关系覆盖旧关系）：

* ``confirmed``   身份已确认：认证、会话、授权与资格各环节证据齐备，
  且人员关联对该查询者可见；
* ``unconfirmed`` 关联尚未确认：记录已到达，但跨端身份关联尚不能确认
  （资格证据晚到、关联被保全遮蔽或已清除、更正待复核等）；
* ``missing``     授权依据缺失：承担授权依据的记录或链接在该时刻不存在
  或尚未到达（例如 station 自报会话的链接 to_id 为空）。
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .projection import Correction, Projection, RecordView
from .retention import Visibility, redact_local

CONFIRMED = "confirmed"
UNCONFIRMED = "unconfirmed"
MISSING = "missing"

STATE_LABEL = {
    CONFIRMED: "身份已确认",
    UNCONFIRMED: "关联尚未确认",
    MISSING: "授权依据缺失",
}


@dataclass
class ChainEdge:
    hop: str
    record_id: str | None
    source: str | None
    action: str | None
    anchor: str | None
    observed: int | None
    arrived_at: int | None
    local: str | None
    association: str | None
    state: str
    reasons: list[str] = field(default_factory=list)
    correction: dict | None = None

    def to_dict(self) -> dict:
        return {
            "hop": self.hop,
            "record": self.record_id,
            "source": self.source,
            "action": self.action,
            "anchor": self.anchor,
            "observed": self.observed,
            "arrived_at": self.arrived_at,
            "local": self.local,
            "association": self.association,
            "state": self.state,
            "state_label": STATE_LABEL[self.state],
            "reasons": self.reasons,
            "correction": self.correction,
        }


@dataclass
class AnchorReport:
    anchor: str
    state: str
    identity_at_time: dict | None
    edges: list[ChainEdge]

    def to_dict(self) -> dict:
        return {
            "anchor": self.anchor,
            "state": self.state,
            "state_label": STATE_LABEL[self.state],
            "identity_at_time": self.identity_at_time,
            "edges": [edge.to_dict() for edge in self.edges],
        }


class IdentityChain:
    def __init__(self, projection: Projection) -> None:
        self.p = projection
    # ------------------------------------------------------------ 更正时点投影
    def _applied_correction(self, view: RecordView, at: int) -> Correction | None:
        """返回在 ``at`` 时刻已对该记录生效的更正；历史 local 不被改写。"""
        for correction in self.p.effective_corrections(at):
            if correction.source == view.source and correction.old_local == view.local:
                return correction
        return None

    def _edge(self, hop: str, record_id: str | None, at: int,
              mode: str, case_id: str | None, *, missing_reason: str,
              unconfirmed_when_hidden: bool = True) -> ChainEdge:
        view = self.p.records.get(record_id) if record_id else None
        if view is None or view.arrived_at > at:
            return ChainEdge(
                hop=hop, record_id=record_id, source=None, action=None,
                anchor=None, observed=None,
                arrived_at=view.arrived_at if view else None,
                local=None, association=None, state=MISSING,
                reasons=[missing_reason],
            )
        reasons: list[str] = []
        visible = Visibility.can_see_local(view, mode, case_id)
        correction = self._applied_correction(view, at)
        correction_info = None
        shown_local = redact_local(view, mode, case_id)
        if correction is not None:
            correction_info = {
                "correction_id": correction.correction_id,
                "source": correction.source,
                "old": correction.old_local,
                "new": correction.new_local,
                "reviewed_at": correction.reviewed_at,
                "case": correction.case_id,
            }
            if visible:
                # 历史编号保留在证据里，办案使用采用更正后编号。
                shown_local = correction.new_local
        state = CONFIRMED
        if not visible:
            state = UNCONFIRMED if unconfirmed_when_hidden else MISSING
            if view.association == "held":
                reasons.append("人员关联处于保全范围，当前查询无权查看")
            elif view.association == "expunged":
                reasons.append("人员关联已按期清除，无法据此确认身份")
        if correction is not None and visible:
            reasons.append(
                f"归属经更正 {correction.correction_id} 于演练时刻 "
                f"{correction.reviewed_at} 确认"
            )
        return ChainEdge(
            hop=hop, record_id=view.record_id, source=view.source,
            action=view.action, anchor=view.anchor, observed=view.observed,
            arrived_at=view.arrived_at, local=shown_local,
            association=view.association, state=state, reasons=reasons,
            correction=correction_info,
        )

    # ------------------------------------------------------------ 单业务引用重建
    def anchor_report(self, anchor: str, at: int, mode: str,
                      case_id: str | None = None) -> AnchorReport:
        tenant = self._anchor_tenant(anchor)
        links = self.p.links_for(tenant)
        edges: list[ChainEdge] = []

        authorize = self._find_record(anchor, "authorize", at)
        edges.append(self._edge(
            "访问授权", authorize, at, mode, case_id,
            missing_reason=f"业务引用 {anchor} 的授权记录在该时刻尚未到达",
            unconfirmed_when_hidden=False,
        ))

        # 资格记录承担“设备使用资格”身份关联，晚到只导致关联尚未确认。
        qualification = self._find_record(anchor, "qualification", at)
        qual_edge = self._edge(
            "设备资格", qualification, at, mode, case_id,
            missing_reason=f"业务引用 {anchor} 的资格证据尚未提交，身份关联暂不能确认",
        )
        if qual_edge.state == MISSING:
            qual_edge.state = UNCONFIRMED
        edges.append(qual_edge)

        session_id, auth_anchor, link_gap = self._session_basis(anchor, links)
        if link_gap:
            edges.append(ChainEdge(
                hop="会话依据", record_id=None, source=None, action=None,
                anchor=anchor, observed=None, arrived_at=None,
                local=None, association=None, state=MISSING,
                reasons=[link_gap],
            ))
            return self._summarize(anchor, edges)
        edges.append(self._edge(
            "预约台会话", session_id, at, mode, case_id,
            missing_reason=f"会话记录 {session_id} 在该时刻尚未到达",
        ))

        authenticate = self._auth_record(auth_anchor, at)
        edges.append(self._edge(
            "认证事件", authenticate, at, mode, case_id,
            missing_reason=f"认证锚点 {auth_anchor} 的认证事件在该时刻尚未到达",
        ))
        return self._summarize(anchor, edges)

    def case_report(self, case_id: str, at: int, mode: str) -> dict:
        case = self.p.require_case(case_id)
        anchors = [self.anchor_report(anchor, at, mode, case_id)
                   for anchor in case.anchors]
        verdict = CONFIRMED
        for report in anchors:
            if report.state == MISSING:
                verdict = MISSING
                break
            if report.state == UNCONFIRMED:
                verdict = UNCONFIRMED
        return {
            "case": case_id,
            "tenant": case.tenant,
            "at": at,
            "verdict": verdict,
            "verdict_label": STATE_LABEL[verdict],
            "reconstructable": verdict == CONFIRMED,
            "anchors": [report.to_dict() for report in anchors],
        }

    # ------------------------------------------------------------------ 内部
    def _anchor_tenant(self, anchor: str) -> str:
        for view in self.p.records.values():
            if view.anchor == anchor:
                return view.tenant
        # 链接中出现但记录尚未到达的引用，退回全量链接查找。
        for link in self.p.links:
            if anchor in (link["from_id"], link["to_id"]):
                return link["tenant"]
        raise KeyError(anchor)

    def _find_record(self, anchor: str, action: str, at: int) -> str | None:
        for view in self.p.records.values():
            if view.anchor == anchor and view.action == action and view.arrived_at <= at:
                return view.record_id
        # 已登记但晚到的记录也返回，由 _edge 判定为缺失/未确认。
        for view in self.p.records.values():
            if view.anchor == anchor and view.action == action:
                return view.record_id
        return None

    def _session_basis(self, anchor: str,
                       links: list[dict]) -> tuple[str | None, str | None, str | None]:
        connect = [link for link in links
                   if link.get("to_id") == anchor and link["from_kind"] == "session"]
        if not connect:
            gap = next((link for link in links
                        if link.get("from_id") and link["to_id"] is None
                        and link["from_kind"] == "station_job"
                        and link["from_id"] == anchor), None)
            if gap is not None:
                return None, None, f"链接 {gap['link']} 的 claimed_session 为空，缺少跨端会话依据"
            return None, None, f"业务引用 {anchor} 没有指向预约台会话的链接"
        link = connect[0]
        session = self.p.records.get(link["from_id"])
        auth_anchor = session.anchor if session else None
        return link["from_id"], auth_anchor, None

    def _auth_record(self, auth_anchor: str | None, at: int) -> str | None:
        if auth_anchor is None:
            return None
        for view in self.p.records.values():
            if view.anchor == auth_anchor and view.action == "authenticate" \
                    and view.arrived_at <= at:
                return view.record_id
        for view in self.p.records.values():
            if view.anchor == auth_anchor and view.action == "authenticate":
                return view.record_id
        return None

    def _summarize(self, anchor: str, edges: list[ChainEdge]) -> AnchorReport:
        states = {edge.state for edge in edges}
        if MISSING in states:
            verdict = MISSING
        elif UNCONFIRMED in states:
            verdict = UNCONFIRMED
        else:
            verdict = CONFIRMED
        identity = None
        auth_edge = next((e for e in edges if e.hop == "认证事件" and e.local), None)
        if auth_edge is not None:
            identity = {"local": auth_edge.local,
                        "source": auth_edge.source,
                        "correction": auth_edge.correction}
        return AnchorReport(anchor=anchor, state=verdict,
                            identity_at_time=identity, edges=edges)
