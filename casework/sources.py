"""出具方目录与签名来源核对。

authorities 描述每个出具方能提供的记录种类（动作）。proofs 目录保存
源端提交的原始 JSON 字节与分离式 Ed25519 签名，公钥按出具方分别提供。
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import IntegrityError, ValidationError

# 记录动作 -> 记录种类。authorities.kinds 按种类授权。
ACTION_KINDS = {
    "authenticate": "authenticate",
    "membership": "membership",
    "session": "session",
    "access": "access",
    "authorize": "access",
    "qualification": "qualification",
}

# 记录中必须与 proofs 载荷逐字段一致的事实字段；public_key 只属于信封。
FACT_FIELDS = ("source", "record", "tenant", "observed", "local", "anchor", "action")


@dataclass(frozen=True)
class Source:
    source_id: str
    tenant: str
    kinds: frozenset[str]


class SourceRegistry:
    """根据 authorities.json 建立的出具方目录。"""

    def __init__(self, authorities: list[dict]):
        self._sources: dict[str, Source] = {}
        for item in authorities:
            self._sources[item["id"]] = Source(
                source_id=item["id"],
                tenant=item["tenant"],
                kinds=frozenset(item["kinds"]),
            )

    def get(self, source_id: str) -> Source:
        try:
            return self._sources[source_id]
        except KeyError as exc:
            raise ValidationError(f"未知出具方: {source_id}") from exc

    def check_record(self, record: dict) -> None:
        """记录的出具方存在，且其动作种类在授权目录内。"""
        source = self.get(record["source"])
        kind = ACTION_KINDS.get(record["action"])
        if kind is None:
            raise ValidationError(f"未知记录动作: {record['action']}")
        if kind not in source.kinds:
            raise ValidationError(
                f"出具方 {source.source_id} 无权提供 {kind} 记录"
            )

    def verify_proof(self, record: dict, proofs_dir: Path) -> dict:
        """核对一条记录对应的签名证据。

        证据文件名固定为 ``<source>-<record>.json/.sig``，返回校验通过的
        证据载荷。载荷事实字段必须与记录逐字段一致，否则视为来源不可校验。
        """
        source = self.get(record["source"])
        payload_path = proofs_dir / f"{source.source_id}-{record['record']}.json"
        sig_path = payload_path.with_suffix(".sig")
        if not payload_path.is_file() or not sig_path.is_file():
            raise IntegrityError(f"记录 {record['record']} 缺少签名证据")
        try:
            envelope = json.loads(payload_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise IntegrityError(f"证据 {payload_path.name} 不是合法 JSON") from exc
        key_name = envelope.get("public_key")
        if not key_name:
            raise IntegrityError(f"证据 {payload_path.name} 未声明公钥")
        key_path = proofs_dir / "public" / key_name
        if not key_path.is_file():
            raise IntegrityError(f"找不到出具方 {source.source_id} 的公钥 {key_name}")
        result = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                "-inkey", str(key_path),
                "-in", str(payload_path),
                "-sigfile", str(sig_path),
            ],
            capture_output=True,
        )
        if result.returncode != 0:
            detail = result.stderr.decode(errors="replace").strip()
            raise IntegrityError(f"记录 {record['record']} 签名核对失败: {detail}")
        for field in FACT_FIELDS:
            if envelope.get(field) != record.get(field):
                raise IntegrityError(
                    f"证据 {payload_path.name} 的 {field} 与记录不一致"
                )
        return envelope
