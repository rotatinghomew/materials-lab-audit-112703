"""只追加事件存储与审计哈希链。

所有状态变化先成为事件，再由投影重放。事件按到达顺序编号，载荷使用
固定分隔的规范序列化，prev_hash/this_hash 构成可校验的审计链。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .errors import IntegrityError

GENESIS = "0" * 64


def canonical(payload: dict) -> bytes:
    """事件载荷的规范字节表示：键排序、无多余空白、UTF-8。"""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(seq: int, at: int, kind: str, ref: str, facts: dict,
           prev_hash: str) -> str:
    material = b"\x1f".join([
        str(seq).encode("ascii"),
        str(at).encode("ascii"),
        kind.encode("utf-8"),
        ref.encode("utf-8"),
        canonical(facts),
        prev_hash.encode("ascii"),
    ])
    return hashlib.sha256(material).hexdigest()


@dataclass(frozen=True)
class StoredEvent:
    seq: int
    at: int
    kind: str
    ref: str
    facts: dict
    prev_hash: str
    this_hash: str

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "at": self.at,
            "kind": self.kind,
            "ref": self.ref,
            "facts": self.facts,
            "prev_hash": self.prev_hash,
            "this_hash": self.this_hash,
        }


class EventStore:
    """内存中的只追加事件日志，启动时可重放历史 timeline。"""

    def __init__(self) -> None:
        self._events: list[StoredEvent] = []

    @property
    def clock(self) -> int:
        return self._events[-1].at if self._events else 0

    def __len__(self) -> int:
        return len(self._events)

    def append(self, at: int, kind: str, ref: str, facts: dict | None = None) -> StoredEvent:
        facts = dict(facts or {})
        if at < self.clock:
            raise IntegrityError(
                f"事件时钟不能倒退: {at} < {self.clock}"
            )
        seq = len(self._events) + 1
        prev_hash = self._events[-1].this_hash if self._events else GENESIS
        event = StoredEvent(
            seq=seq,
            at=at,
            kind=kind,
            ref=ref,
            facts=facts,
            prev_hash=prev_hash,
            this_hash=digest(seq, at, kind, ref, facts, prev_hash),
        )
        self._events.append(event)
        return event

    def events(self, through_seq: int | None = None) -> list[StoredEvent]:
        if through_seq is None:
            return list(self._events)
        return list(self._events[:through_seq])

    def verify_chain(self) -> None:
        """逐条重算哈希，任何一环不符即报告审计链断裂位置。"""
        prev_hash = GENESIS
        for event in self._events:
            if event.prev_hash != prev_hash:
                raise IntegrityError(f"事件 {event.seq} 的 prev_hash 不衔接")
            expected = digest(event.seq, event.at, event.kind, event.ref,
                              event.facts, prev_hash)
            if event.this_hash != expected:
                raise IntegrityError(f"事件 {event.seq} 的哈希重算不符")
            prev_hash = event.this_hash
