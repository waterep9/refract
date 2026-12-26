"""统一异常类型。

- `ApiError`：带 HTTP 状态码与稳定错误码的领域异常，API 层映射为结构化 JSON；
- `PolicyError`：对比策略 spec 非法（建模/校验期拒绝，fail-closed）；
- `ReplayError`：回放出站请求的传输层错误（超时、连接失败、响应超限等）。
"""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str = "",
                 extra: dict[str, Any] | None = None) -> None:
        self.status_code = int(status_code)
        self.code = code
        self.message = message or code
        self.extra = extra or {}
        super().__init__(self.message)

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"error": self.code, "message": self.message}
        body.update(self.extra)
        return body


class PolicyError(ValueError):
    """对比策略 spec 不符合受限结构（未知字段、非法路径、越界参数等）。"""


class ReplayError(Exception):
    """回放执行时的传输层错误。`kind` 是稳定的错误分类，`message` 不含凭据。"""

    def __init__(self, kind: str, message: str = "") -> None:
        self.kind = kind
        self.message = message or kind
        super().__init__(f"{kind}: {self.message}")
