"""测试夹具：进程内应用（手动时钟）、独立角色令牌、可编程回放目标 HTTP 服务。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any, Callable

import pytest
from fastapi.testclient import TestClient

from refract.api import create_app
from refract.clock import ManualClock
from refract.config import Settings

T0 = 1_800_000_000.0


class DropConnection(Exception):
    """由 responder 抛出，模拟传输层断开（用于重试测试）。"""


class TargetHTTPServer:
    """线程化的本地回放目标：记录所有收到的请求，响应由 `responder` 决定。"""

    def __init__(self) -> None:
        outer = self
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.responder: Callable[..., tuple[int, dict[str, str], Any]] = self.default_responder

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # 静默
                pass

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                path, _, query = self.path.partition("?")
                headers = {k.lower(): v for k, v in self.headers.items()}
                with outer.lock:
                    outer.requests.append({"method": self.command, "path": path, "query": query,
                                           "headers": headers, "body": body})
                    responder = outer.responder
                try:
                    status, resp_headers, payload = responder(self.command, path, query, headers, body)
                except DropConnection:
                    self.close_connection = True
                    try:
                        self.connection.close()
                    except OSError:
                        pass
                    return
                if isinstance(payload, (dict, list)):
                    payload = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                elif isinstance(payload, str):
                    payload = payload.encode("utf-8")
                elif payload is None:
                    payload = b""
                out_headers = dict(resp_headers or {})
                if not any(k.lower() == "content-type" for k in out_headers):
                    out_headers["Content-Type"] = "application/json"
                try:
                    self.send_response(status)
                    for key, value in out_headers.items():
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    self.close_connection = True

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def default_responder(method: str, path: str, query: str, headers: dict[str, str],
                          body: bytes) -> tuple[int, dict[str, str], Any]:
        payload: dict[str, Any] = {"ok": True, "method": method, "path": path, "query": query}
        if headers.get("x-version"):
            payload["version"] = headers["x-version"]
        return 200, {"Content-Type": "application/json"}, payload

    def calls(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.requests)

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2.0)


@pytest.fixture
def target_server():
    server = TargetHTTPServer()
    try:
        yield server
    finally:
        server.close()


def build_env(tmp_path, **overrides: Any) -> SimpleNamespace:
    db_path = tmp_path / "refract.db"
    token_file = tmp_path / "admin.token"
    clock = overrides.pop("clock", ManualClock(T0))
    settings = Settings(db_path=str(db_path), token_file=str(token_file),
                        start_workers=False, **overrides)
    app = create_app(settings, clock)
    client = TestClient(app)
    client.__enter__()
    engine = app.state.engine
    admin_token = token_file.read_text(encoding="utf-8").strip()
    keys: dict[str, str] = {"admin": admin_token}

    def key(name: str, scopes: list[str]) -> str:
        created = engine.create_key(name, scopes)
        keys[name] = created["token"]
        return created["token"]

    return SimpleNamespace(
        client=client, app=app, engine=engine, clock=clock, settings=settings,
        tmp_path=tmp_path, admin=admin_token, key=key, keys=keys,
        db_path=db_path,
        close=lambda: client.__exit__(None, None, None),
    )


@pytest.fixture
def env(tmp_path):
    e = build_env(tmp_path)
    try:
        yield e
    finally:
        e.close()


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def roles(env):
    return SimpleNamespace(
        admin=env.admin,
        recorder=env.key("recorder", ["cases:write", "cases:read", "runs:read"]),
        reader=env.key("reader", ["cases:read", "policies:read", "targets:read", "runs:read"]),
        releaser=env.key("releaser", ["cases:read", "policies:read", "policies:write",
                                      "targets:read", "targets:write", "runs:read", "runs:write"]),
        auditor=env.key("auditor", ["audit:read", "runs:read"]),
        metrics=env.key("metrics", ["metrics:read"]),
        policies_reader=env.key("policies-reader", ["policies:read"]),
    )
