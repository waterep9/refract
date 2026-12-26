"""对比策略 spec 校验 + 路径解析/格式化 + 脱敏器单元测试。"""

from __future__ import annotations

import json

import pytest

from refract.errors import PolicyError
from refract.policy import format_path, normalize_spec, parse_path
from refract.redact import (
    filter_request_headers,
    filter_response_headers,
    header_value,
    is_json_content_type,
    redact_body,
    redact_json_value,
    redact_text,
)


# ---------------------------------------------------------------------------
# 路径解析与格式化
# ---------------------------------------------------------------------------


def test_parse_path_root():
    assert parse_path("$") == ()


def test_parse_path_nested_and_indices():
    assert parse_path("$.a.b[0].c") == ("a", "b", "*", "c")
    assert parse_path("$.items[*].id") == ("items", "*", "id")
    assert parse_path("$.items.*.id") == ("items", "*", "id")


def test_parse_path_quoted_key():
    assert parse_path('$["a.b"]["x y"]') == ("a.b", "x y")


@pytest.mark.parametrize("bad", ["", "a.b", "$.", "$[abc]", "$[12", "$.a b", "$.a]", "$['x']", 123])
def test_parse_path_rejects_invalid(bad):
    with pytest.raises(PolicyError):
        parse_path(bad)


def test_parse_path_too_long_rejected():
    with pytest.raises(PolicyError):
        parse_path("$." + "a" * 300)


def test_format_path():
    assert format_path(("a", "0", "b")) == "$.a[0].b"
    assert format_path(("a", "0", "b"), normalize_indices=True) == "$.a[*].b"
    assert format_path(("items", "*", "id")) == "$.items[*].id"
    assert format_path(("a.b",), normalize_indices=True) == '$["a.b"]'
    assert format_path(()) == "$"


# ---------------------------------------------------------------------------
# spec 规范化与校验
# ---------------------------------------------------------------------------


def test_normalize_defaults():
    spec = normalize_spec({})
    assert spec == {
        "status_match": "exact",
        "header_allowlist": ["content-type"],
        "body": {
            "mode": "auto",
            "ignore_paths": [],
            "unordered_paths": [],
            "keyed_paths": {},
            "numeric_tolerance": {"abs": 0.0, "rel": 0.0},
            "string": {"ignore_whitespace": False, "ignore_case": False},
            "treat_missing_as_null": False,
            "max_diffs": 20,
        },
    }


def test_normalize_is_idempotent():
    raw = {
        "status_match": "class",
        "header_allowlist": ["X-Version", "content-type"],
        "body": {
            "mode": "json",
            "ignore_paths": ["$.items[0].id", "$.meta.updated_at"],
            "unordered_paths": ["$.tags"],
            "keyed_paths": {"$.lines[0]": "sku"},
            "numeric_tolerance": {"abs": 0.01, "rel": 0.001},
            "string": {"ignore_whitespace": True, "ignore_case": True},
            "treat_missing_as_null": True,
            "max_diffs": 30,
        },
    }
    once = normalize_spec(raw)
    assert once["header_allowlist"] == ["content-type", "x-version"]
    assert once["body"]["ignore_paths"] == ["$.items[*].id", "$.meta.updated_at"]
    assert once["body"]["keyed_paths"] == {"$.lines[*]": "sku"}
    assert normalize_spec(once) == once
    assert normalize_spec(json.loads(json.dumps(once))) == once


def test_ignore_paths_dedupe_and_sort():
    spec = normalize_spec({"body": {"ignore_paths": ["$.b", "$.a", "$.a", "$.b[0]"]}})
    assert spec["body"]["ignore_paths"] == ["$.a", "$.b", "$.b[*]"]


@pytest.mark.parametrize("raw", [
    "not-a-dict",
    {"unknown": 1},
    {"body": {"unknown": 1}},
    {"body": {"numeric_tolerance": {"unknown": 1}}},
    {"body": {"string": {"unknown": True}}},
    {"status_match": "fuzzy"},
    {"header_allowlist": []},
    {"header_allowlist": "content-type"},
    {"header_allowlist": ["set-cookie"]},
    {"header_allowlist": [1]},
    {"body": {"mode": "yaml"}},
    {"body": {"ignore_paths": "not-a-list"}},
    {"body": {"ignore_paths": ["no-dollar"]}},
    {"body": {"ignore_paths": ["$.a"] * 101}},
    {"body": {"unordered_paths": ["$.a"] * 51}},
    {"body": {"keyed_paths": []}},
    {"body": {"keyed_paths": {"$.a": ""}}},
    {"body": {"keyed_paths": {"$.a": "bad key!"}}},
    {"body": {"keyed_paths": {"$.a": 1}}},
    {"body": {"numeric_tolerance": {"abs": -1}}},
    {"body": {"numeric_tolerance": {"rel": 1.5}}},
    {"body": {"numeric_tolerance": {"abs": True}}},
    {"body": {"numeric_tolerance": {"abs": 1e13}}},
    {"body": {"string": {"ignore_case": "yes"}}},
    {"body": {"treat_missing_as_null": 1}},
    {"body": {"max_diffs": 0}},
    {"body": {"max_diffs": 101}},
    {"body": {"max_diffs": True}},
    {"body": {"max_diffs": 1.5}},
])
def test_invalid_specs_rejected(raw):
    with pytest.raises(PolicyError):
        normalize_spec(raw)


def test_keyed_and_unordered_conflict_rejected():
    with pytest.raises(PolicyError):
        normalize_spec({"body": {"unordered_paths": ["$.items"], "keyed_paths": {"$.items": "id"}}})


def test_keyed_paths_duplicate_canonical_conflict():
    with pytest.raises(PolicyError):
        normalize_spec({"body": {"keyed_paths": {"$.items[0]": "id", "$.items[*]": "sku"}}})


def test_header_allowlist_dedupe():
    spec = normalize_spec({"header_allowlist": ["Content-Type", "content-type", "etag"]})
    assert spec["header_allowlist"] == ["content-type", "etag"]


# ---------------------------------------------------------------------------
# 脱敏器
# ---------------------------------------------------------------------------


def test_redact_text_masks_pii_and_tokens():
    raw = "联系 zhangsan@example.com 或 13812345678，身份证 110101199003071234，卡号 6222020200112233445，Bearer abcdef123456"
    masked = redact_text(raw)
    assert "zhangsan@example.com" not in masked
    assert "13812345678" not in masked
    assert "110101199003071234" not in masked
    assert "6222020200112233445" not in masked
    assert "abcdef123456" not in masked
    assert masked.count("[REDACTED:") >= 4


def test_redact_text_keeps_normal_numbers():
    assert redact_text("订单号 20261226 金额 199.00") == "订单号 20261226 金额 199.00"


def test_redact_json_masks_sensitive_keys_and_strings():
    obj = {
        "user": {"name": "张三", "email": "a@b.com", "password": "s3cret"},
        "token": {"nested": "anything"},
        "items": [{"note": "call 13900001111", "card_number": "4111111111111111"}],
        "password_hint": "keep",
    }
    out = redact_json_value(obj)
    assert out["user"]["password"] == "[REDACTED:field]"
    assert out["user"]["email"] == "[REDACTED:email]"
    assert out["token"] == "[REDACTED:field]"
    assert out["items"][0]["card_number"] == "[REDACTED:field]"
    assert out["items"][0]["note"] == "call [REDACTED:phone]"
    assert out["password_hint"] == "keep"
    assert out["user"]["name"] == "张三"


def test_redact_body_json_content_type():
    body = json.dumps({"email": "x@y.com", "secret": "abc", "n": 1}, ensure_ascii=False).encode()
    out = redact_body(body, "application/json; charset=utf-8")
    parsed = json.loads(out.decode())
    assert parsed == {"email": "[REDACTED:email]", "secret": "[REDACTED:field]", "n": 1}
    assert b" " not in out  # 紧凑序列化


def test_redact_body_problem_json():
    out = redact_body(b'{"phone":"13800138000"}', "application/problem+json")
    assert json.loads(out)["phone"] == "[REDACTED:phone]"


def test_redact_body_text():
    out = redact_body(b"user a@b.com token=ok", "text/plain")
    assert out == b"user [REDACTED:email] token=ok"


def test_redact_body_invalid_json_falls_back_to_text():
    out = redact_body(b'{"email":"a@b.com", broken', "application/json")
    assert b"a@b.com" not in out
    assert b"[REDACTED:email]" in out


def test_redact_body_binary_untouched():
    raw = bytes([0xFF, 0xFE, 0x00, 0x01])
    assert redact_body(raw, "application/octet-stream") == raw
    assert redact_body(b"", "application/json") == b""


def test_is_json_content_type():
    assert is_json_content_type("application/json")
    assert is_json_content_type("Application/JSON; charset=utf-8")
    assert is_json_content_type("application/vnd.api+json")
    assert not is_json_content_type("text/plain")
    assert not is_json_content_type("")
    assert not is_json_content_type(None)


def test_filter_request_headers_keeps_only_replayable():
    out = filter_request_headers({
        "Authorization": "Bearer secret", "Cookie": "sid=1", "X-Custom": "drop",
        "Accept": "application/json", "Content-Type": "application/json",
    })
    assert out == {"accept": "application/json", "content-type": "application/json"}


def test_filter_response_headers_allowlist_and_redaction():
    out = filter_response_headers({
        "Content-Type": "application/json", "X-Version": "v2", "Set-Cookie": "sid=abc",
        "X-Internal": "secret", "Location": "https://x.test/reset?email=a@b.com",
        "ETag": '"v1"',
    })
    assert set(out) == {"content-type", "x-version", "location", "etag"}
    assert "a@b.com" not in out["location"]
    assert "set-cookie" not in out


def test_header_value_case_insensitive():
    assert header_value({"Content-Type": "application/json"}, "content-type") == "application/json"
    assert header_value({"content-type": "x"}, "Content-Type") == "x"
    assert header_value({}, "content-type") == ""
