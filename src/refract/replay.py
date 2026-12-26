"""回放出站执行器：目标 URL 安全校验（SSRF 防护）+ 受限 HTTP 调用。

安全边界：
- 只允许 http/https；禁止 URL 内嵌凭据（userinfo）、片段与查询串；
- 目标主机必须在 `REFRACT_ALLOWED_TARGET_HOSTS` 白名单内（默认仅回环）；
- 录制路径必须是 `/` 开头的绝对路径，禁止 `..`、空段、控制字符与反斜杠，避免逃出 base_url 前缀；
- 不跟随 3xx 重定向（避免被重定向到白名单外主机），3xx 作为普通响应参与对比；
- 请求只携带录制头白名单（accept/content-type）+ 目标配置头；目标头覆盖录制头；
- 响应体以流式读取，超过 `max_response_bytes` 立刻中止并归类为 `response_too_large`（截断比较不可靠）。
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from .errors import ReplayError
from .redact import (
    CAPTURED_RESPONSE_HEADERS,
    REPLAYABLE_REQUEST_HEADERS,
    redact_text,
)

_PATH_BAD_RE = re.compile(r"[\s\x00-\x1f\x7f\\]")
_FORBIDDEN_TARGET_HEADERS = frozenset({
    "host", "content-length", "connection", "transfer-encoding", "upgrade", "expect",
})
_TLS = threading.local()


def _client() -> httpx.Client:
    """每线程复用一个 httpx.Client：连接池复用避免每次回放重新建连/握手。

    Windows 上每次新建 Client 的构造与首次建连开销约百毫秒级，会让回放吞吐被
    客户端开销淹没（实测单闭环 500ms+ → 复用后大幅下降）。Client 不跟随重定向、
    不读取环境代理（trust_env=False），超时按请求覆盖。
    """
    client = getattr(_TLS, "client", None)
    if client is None:
        client = httpx.Client(
            trust_env=False, follow_redirects=False,
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16,
                                keepalive_expiry=30.0),
        )
        _TLS.client = client
    return client


@dataclass
class ReplayResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: float = 0.0

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    def as_diff_input(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "headers": dict(self.headers),
            "content_type": self.content_type,
            "body": self.body,
        }


def validate_base_url(url: Any, allowed_hosts: tuple[str, ...] | set[str] | list[str]) -> str:
    """校验并规范化目标 base_url（去掉末尾 `/`）。不合法抛 ReplayError。"""
    if not isinstance(url, str) or not url or len(url) > 512:
        raise ReplayError("invalid_target_url", "base_url 必须是非空字符串且不超过 512 字符")
    if url != url.strip() or " " in url:
        raise ReplayError("invalid_target_url", "base_url 不能包含空白")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ReplayError("invalid_target_url", "只允许 http/https 目标")
    if parts.username is not None or parts.password is not None:
        raise ReplayError("invalid_target_url", "base_url 不允许内嵌凭据（userinfo）")
    if parts.query or parts.fragment:
        raise ReplayError("invalid_target_url", "base_url 不允许包含查询串或片段")
    if not parts.hostname:
        raise ReplayError("invalid_target_url", "base_url 缺少主机")
    hosts = {str(h).strip().lower() for h in allowed_hosts}
    if parts.hostname.lower() not in hosts:
        raise ReplayError(
            "target_host_not_allowed",
            f"目标主机 {parts.hostname} 不在允许列表内（REFRACT_ALLOWED_TARGET_HOSTS）",
        )
    path = parts.path or ""
    if ".." in path.split("/"):
        raise ReplayError("invalid_target_url", "base_url 路径不允许包含 ..")
    if _PATH_BAD_RE.search(path):
        raise ReplayError("invalid_target_url", "base_url 路径包含非法字符")
    return url.rstrip("/")


def validate_case_path(path: Any) -> str:
    """校验录制请求路径：绝对路径、无 `..`、无控制字符/空白/反斜杠。不合法抛 ReplayError。"""
    if not isinstance(path, str) or not path or not path.startswith("/"):
        raise ReplayError("invalid_case_path", "请求路径必须以 / 开头")
    if len(path) > 2048:
        raise ReplayError("invalid_case_path", "请求路径不能超过 2048 字符")
    if "?" in path or "#" in path:
        raise ReplayError("invalid_case_path", "path 不应包含查询串或片段（请拆到 query 字段）")
    if _PATH_BAD_RE.search(path):
        raise ReplayError("invalid_case_path", "请求路径包含空白或非法字符")
    segments = path.split("/")
    if any(seg in (".", "..") for seg in segments):
        raise ReplayError("invalid_case_path", "请求路径不允许包含 . 或 .. 段")
    if "//" in path:
        raise ReplayError("invalid_case_path", "请求路径不允许包含空段 //")
    return path


def validate_query(query: Any) -> str:
    if not isinstance(query, str):
        raise ReplayError("invalid_case_path", "query 必须是字符串")
    query = query[1:] if query.startswith("?") else query
    if len(query) > 2048:
        raise ReplayError("invalid_case_path", "query 不能超过 2048 字符")
    if any(ch in query for ch in ("#", "\r", "\n", "\x00")):
        raise ReplayError("invalid_case_path", "query 包含非法字符")
    return query


def validate_target_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if headers is None:
        return out
    if not isinstance(headers, dict):
        raise ReplayError("invalid_target_headers", "headers 必须是对象")
    if len(headers) > 20:
        raise ReplayError("invalid_target_headers", "目标头最多 20 个")
    for name, value in headers.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9\-_]{1,64}", name):
            raise ReplayError("invalid_target_headers", f"非法头名: {name!r}")
        lname = name.lower()
        if lname in _FORBIDDEN_TARGET_HEADERS:
            raise ReplayError("invalid_target_headers", f"目标头不允许设置 {lname}")
        if not isinstance(value, str) or len(value) > 1024 or "\r" in value or "\n" in value:
            raise ReplayError("invalid_target_headers", f"头 {lname} 的值非法")
        out[lname] = value
    return out


def build_url(base_url: str, path: str, query: str = "") -> str:
    url = base_url.rstrip("/") + path
    if query:
        url += "?" + query
    return url


def execute_request(target: dict[str, Any], request: dict[str, Any], *,
                    timeout_ms: int, max_response_bytes: int) -> ReplayResponse:
    """对目标执行一次回放请求。target 为快照：{base_url, headers}；request 为录制请求。"""
    method = str(request["method"]).upper()
    url = build_url(str(target["base_url"]), str(request["path"]), str(request.get("query") or ""))
    headers: dict[str, str] = {}
    for name, value in (request.get("headers") or {}).items():
        lname = str(name).lower()
        if lname in REPLAYABLE_REQUEST_HEADERS:
            headers[lname] = str(value)
    for name, value in (target.get("headers") or {}).items():
        headers[str(name).lower()] = str(value)
    headers.setdefault("accept", "application/json")

    body = request.get("body") if method not in ("GET", "HEAD") else None
    if isinstance(body, str):
        body = body.encode("utf-8")

    timeout_s = max(0.05, float(timeout_ms) / 1000.0)
    start = time.perf_counter()
    try:
        client = _client()
        with client.stream(method, url, headers=headers, content=body,
                           timeout=httpx.Timeout(timeout_s)) as resp:
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_response_bytes:
                    raise ReplayError("response_too_large",
                                      f"响应体超过上限 {max_response_bytes} 字节")
                chunks.append(chunk)
            status = int(resp.status_code)
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = b"".join(chunks)
    except ReplayError:
        raise
    except httpx.TimeoutException as exc:
        raise ReplayError("timeout", f"请求超过 {timeout_ms}ms 未完成") from exc
    except httpx.HTTPError as exc:
        raise ReplayError("connect_error", f"{type(exc).__name__}: {str(exc)[:160]}") from exc
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

    captured = {
        name: redact_text(str(raw_headers[name]))
        for name in CAPTURED_RESPONSE_HEADERS
        if name in raw_headers
    }
    return ReplayResponse(status=status, headers=captured, body=data, elapsed_ms=elapsed_ms)
