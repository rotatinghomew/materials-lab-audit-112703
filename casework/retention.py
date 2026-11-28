"""保全授权范围与人员关联可见性。

保全只能覆盖已受理争议及其必要记录范围。必要性在“记录—业务引用”图上
计算：从案件 anchors 出发，沿 record_links 与记录自身 anchor 可达的记录
都在范围内，其余记录即使写进批准也必须拒绝。
"""
from __future__ import annotations

from .errors import HoldScopeError
from .projection import Projection, RecordView


def necessary_records(projection: Projection, case_id: str,
                      catalog: dict[str, dict] | None = None) -> frozenset[str]:
    """返回案件必要记录集合。

    ``catalog`` 为记录底账（含已登记但尚未到达的晚到记录）；投影中已接收
    的记录始终纳入，保证保全范围可以预先覆盖晚到资料。
    """
    case = projection.require_case(case_id)
    links = projection.links_for(case.tenant)

    # 业务/认证引用节点（anchor、station_job、auth 等）与记录节点双向建图。
    # 认证记录挂在 auth-* 锚点上，会话记录自身的 anchor 同样是 auth-*，
    # 因此会话与认证事件通过共同认证锚点连通，不能只收录 job-* 记录。
    graph: dict[str, set[str]] = {}

    def add_edge(left: str, right: str) -> None:
        graph.setdefault(left, set()).add(right)
        graph.setdefault(right, set()).add(left)

    catalog = catalog or {}
    record_facts: dict[str, dict] = {
        record_id: {
            "tenant": view.tenant,
            "anchor": view.anchor,
        }
        for record_id, view in projection.records.items()
    }
    for record_id, item in catalog.items():
        if item.get("tenant") == case.tenant:
            record_facts.setdefault(record_id, {"anchor": item["anchor"],
                                                "tenant": item["tenant"]})
    # 记录节点同时与“记录编号引用”和自身业务/认证锚点相连；链接行的
    # from_id/to_id 是这些引用编号，由此把认证事件—会话—授权—资格接成一条图。
    for record_id, facts in record_facts.items():
        if facts["tenant"] != case.tenant:
            continue
        add_edge(f"rec:{record_id}", f"id:{record_id}")
        add_edge(f"rec:{record_id}", f"ref:{facts['anchor']}")
    for link in links:
        if link["from_id"] is None or link["to_id"] is None:
            continue  # 空 to_id 表示没有可用跨端依据，不产生连通性
        add_edge(f"id:{link['from_id']}", f"id:{link['to_id']}")
        add_edge(f"id:{link['from_id']}", f"ref:{link['from_id']}")
        add_edge(f"id:{link['to_id']}", f"ref:{link['to_id']}")

    seen: set[str] = set()
    frontier = [f"ref:{anchor}" for anchor in case.anchors]
    while frontier:
        node = frontier.pop()
        if node in seen:
            continue
        seen.add(node)
        frontier.extend(graph.get(node, ()) - seen)

    return frozenset(node.removeprefix("rec:") for node in seen
                     if node.startswith("rec:") and node.removeprefix("rec:")
                     in record_facts)


def validate_hold_scope(projection: Projection, case_id: str,
                        requested: list[str],
                        catalog: dict[str, dict] | None = None) -> None:
    """批准的每条记录都必须落在案件必要范围内。"""
    allowed = necessary_records(projection, case_id, catalog)
    outside = sorted(set(requested) - allowed)
    if outside:
        raise HoldScopeError(
            f"保全记录 {outside} 超出案件 {case_id} 的必要范围 {sorted(allowed)}"
        )


class Visibility:
    """人员关联在不同查询身份下的可见性。"""

    REGULAR = "regular"     # 普通查询：到期即不可见
    CASEWORK = "casework"   # 办案查询：仅在该案件的生效保全内可见

    @staticmethod
    def can_see_local(view: RecordView, mode: str, case_id: str | None = None) -> bool:
        if view.association == "active":
            return True
        if view.association != "held":
            return False  # expunged：任何查询都不再返回人员关联
        if mode != Visibility.CASEWORK:
            return False
        return case_id is not None and case_id in view.held_by


def redact_local(view: RecordView, mode: str, case_id: str | None = None) -> str | None:
    """按可见性返回 local，不可见时返回 None（记录骨架仍保留）。"""
    return view.local if Visibility.can_see_local(view, mode, case_id) else None
