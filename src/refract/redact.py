"""录制期脱敏（不可逆）与响应头/请求头过滤。

设计要点：
- 敏感键名整值替换为 `[REDACTED:field]`；字符串值按正则掩码（邮箱 / 手机号 / 身份证 / 卡号 / Bearer）；
- 仅对声明为 JSON 的正文做结构脱敏，其余可解码 UTF-8 的正文做文本脱敏，二进制正文原样保留（README 已标注边界）；
- 录制时只持久化可回放的请求头（accept / content-type），响应头只保留固定白名单；
- 回放阶段拿到的**实时响应**会先过同一个脱敏器，再与已脱敏的录制基线对比，
  因此库里与对比结果里都不会出现原始 PII（代价是 PII 字段的值差异会被掩码吞掉，需用非敏感字段覆盖）。
"""

from __future__ import annotations

import json
import re

REDACTION_VERSION = 1

SENSITIVE_FIELD_NAMES = frozenset({
    "password", "passwd", "pwd", "secret", "token", "access_token", "refresh_token",
    "id_token", "authorization", "cookie", "set-cookie", "api_key", "apikey",
    "card_number", "cvv", "cvc", "id_card", "id_number", "ssn",
})
FIELD_MASK = "[REDACTED:field]"

REPLAYABLE_REQUEST_HEADERS = frozenset({"accept", "content-type"})
CAPTURED_RESPONSE_HEADERS = (
    "allow", "cache-control", "content-type", "etag", "location", "x-api-version", "x-version",
)

_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_IDCARD_RE = re.compile(
    r"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx](?![0-9A-Za-z])"
)
_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){14,18}\d(?!\d)")

_PATTERNS = (
    (_BEARER_RE, "[REDACTED:bearer]"),
    (_EMAIL_RE, "[REDACTED:email]"),
    (_IDCARD_RE, "[REDACTED:id]"),
    (_PHONE_RE, "[REDACTED:phone]"),
    (_CARD_RE, "[REDACTED:card]"),
)


def redact_text(text: str) -> str:
    out = text
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_json_value(value):
    if isinstance(value, dict):
        out = {}
        for key, val in value.items():
            if isinstance(key, str) and key.strip().lower() in SENSITIVE_FIELD_NAMES:
                out[key] = FIELD_MASK
            else:
                out[key] = redact_json_value(val)
        return out
    if isinstance(value, list):
        return [redact_json_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def is_json_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    base = content_type.split(";")[0].strip().lower()
    return base == "application/json" or base == "text/json" or base.endswith("+json")


def redact_body(body: bytes | None, content_type: str | None) -> bytes:
    if not body:
        return b""
    if is_json_content_type(content_type):
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            pass
        else:
            masked = redact_json_value(obj)
            return json.dumps(masked, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    return redact_text(text).encode("utf-8")


def header_value(headers: dict[str, str], name: str) -> str:
    """大小写不敏感读取响应头值（headers 约定为小写键）。"""
    lname = name.lower()
    for key, value in (headers or {}).items():
        if key.lower() == lname:
            return str(value)
    return ""


def filter_request_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lk = str(key).strip().lower()
        if lk in REPLAYABLE_REQUEST_HEADERS:
            out[lk] = redact_text(str(value))
    return out


def filter_response_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lk = str(key).strip().lower()
        if lk in CAPTURED_RESPONSE_HEADERS:
            out[lk] = redact_text(str(value))
    return out
