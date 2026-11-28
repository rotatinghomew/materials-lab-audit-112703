"""办案服务的本地 HTTP 接口。

默认监听 127.0.0.1:8766。所有写接口与案件查询通过 ``X-Actor`` 头携带
办案入口的稳定行为人编号；跨租户访问返回 403。
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .errors import CaseworkError
from .service import CaseworkService

ROOT = Path(__file__).resolve().parent.parent


class CaseworkHandler(BaseHTTPRequestHandler):
    service: CaseworkService  # 由 make_server 注入

    def _send(self, status: int, payload) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length == 0:
            return {}
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise CaseworkError(f"请求体不是合法 JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise CaseworkError("请求体必须是 JSON 对象")
        return payload

    def _actor(self, payload: dict) -> str:
        actor = self.headers.get("X-Actor") or payload.pop("actor", None)
        if not actor:
            raise CaseworkError("缺少 X-Actor 行为人标识")
        return actor

    def _at(self, payload: dict, query: dict) -> int | None:
        raw = query.get("at", [None])[0] or payload.pop("at", None)
        return int(raw) if raw is not None else None

    def log_message(self, fmt, *args):  # 静默常规访问日志
        return

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        try:
            if url.path == "/health":
                self._send(200, {"status": "ok",
                                 "clock": self.service.projection.clock})
            elif url.path == "/records":
                actor = self.headers.get("X-Actor")
                if not actor:
                    raise CaseworkError("缺少 X-Actor 行为人标识")
                self._send(200, self.service.view_records(
                    actor, at=self._at({}, query)))
            elif url.path == "/journal":
                self._send(200, self.service.export_journal())
            elif url.path == "/audit":
                self._send(200, self.service.audit.full_report())
            elif url.path.startswith("/cases/"):
                rest = url.path.removeprefix("/cases/").split("/")
                case_id, sub = rest[0], (rest[1] if len(rest) > 1 else None)
                actor = self.headers.get("X-Actor")
                if not actor:
                    raise CaseworkError("缺少 X-Actor 行为人标识")
                if sub is None:
                    self._send(200, self.service.view_case_chain(
                        case_id, actor, at=self._at({}, query)))
                elif sub == "progress":
                    self._send(200, self.service.case_progress(case_id, actor))
                elif sub == "scope":
                    self._send(200, self.service.necessary_scope(case_id))
                elif sub == "reconstruct":
                    at = self._at({}, query)
                    target_at = self.service.projection.clock if at is None else at
                    projection = (self.service.projection if at is None
                                  else self.service.replay_as_of(target_at))
                    self._send(200, self.service.audit.reconstruct_decision(
                        case_id, target_at, projection))
                elif sub == "evidence":
                    version = int(query.get("version", ["1"])[0])
                    self._send(200,
                               self.service.audit.evidence_version(case_id, version))
                else:
                    self._send(404, {"error": "未知接口"})
            else:
                self._send(404, {"error": "未知接口"})
        except CaseworkError as exc:
            self._send(exc.http_status, {"error": str(exc)})
        except (KeyError, ValueError) as exc:
            self._send(400, {"error": f"请求参数无效: {exc}"})
        except Exception as exc:  # 兜底：任何异常都返回 JSON 而不是断连
            self._send(500, {"error": f"服务内部错误: {exc}"})

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        try:
            payload = self._read_json()
            actor = self._actor(payload)
            at = self._at(payload, parse_qs(url.query))
            service = self.service
            if url.path == "/cases":
                result = service.open_case(
                    payload["case"], payload["tenant"], actor,
                    payload["anchors"], at=at)
            elif url.path == "/records/receive":
                result = service.receive_records(payload["ids"], at=at)
            elif url.path == "/records/ingest":
                result = service.ingest_signed(payload["record"], at=at)
            elif url.path == "/associations/expire":
                result = service.expire_associations(payload["tenant"], at=at)
            elif url.path.startswith("/cases/") and url.path.endswith("/holds"):
                case_id = url.path.split("/")[2]
                result = service.grant_hold(
                    case_id, payload["records"], actor, at=at)
            elif url.path.startswith("/cases/") and url.path.endswith("/holds/release"):
                case_id = url.path.split("/")[2]
                result = service.release_hold(case_id, actor, at=at)
            elif url.path.startswith("/cases/") and url.path.endswith("/corrections"):
                case_id = url.path.split("/")[2]
                result = service.submit_correction(
                    case_id, payload["source"], payload["old"],
                    payload["new"], at=at)
            elif url.path.startswith("/cases/") and url.path.endswith("/corrections/review"):
                case_id = url.path.split("/")[2]
                result = service.review_correction(
                    case_id, actor, payload.get("decision", "confirmed"),
                    correction_id=payload.get("correction_id"), at=at)
            elif url.path.startswith("/cases/") and url.path.endswith("/conclusions"):
                case_id = url.path.split("/")[2]
                result = service.issue_conclusion(case_id, actor, at=at)
            else:
                self._send(404, {"error": "未知接口"})
                return
            self._send(200, result)
        except CaseworkError as exc:
            self._send(exc.http_status, {"error": str(exc)})
        except KeyError as exc:
            self._send(400, {"error": f"缺少字段: {exc}"})
        except Exception as exc:  # 兜底：任何异常都返回 JSON 而不是断连
            self._send(500, {"error": f"服务内部错误: {exc}"})


def make_server(host: str, port: int, data_dir: Path = ROOT / "data",
                proofs_dir: Path = ROOT / "proofs") -> ThreadingHTTPServer:
    service = CaseworkService(data_dir, proofs_dir)
    handler = type("BoundHandler", (CaseworkHandler,), {"service": service})
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="联合设施身份争议本地办案服务")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    with make_server(args.host, args.port) as server:
        print(f"办案服务监听 {server.server_address[0]}:{server.server_address[1]}",
              flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
