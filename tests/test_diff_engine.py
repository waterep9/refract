"""响应对比引擎（policy.diff_responses）单元测试：结构化 Diff、容差、忽略路径与指纹聚类。"""

from __future__ import annotations

import json
from typing import Any

from refract.policy import diff_responses


def jresp(obj: Any, status: int = 200, headers: dict[str, str] | None = None) -> dict[str, Any]:
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update(headers)
    return {"status": status, "headers": hdrs, "content_type": hdrs.get("content-type", ""), "body": body}


def tresp(text: str, content_type: str = "text/plain", status: int = 200,
          headers: dict[str, str] | None = None) -> dict[str, Any]:
    hdrs = {"content-type": content_type}
    if headers:
        hdrs.update(headers)
    return {"status": status, "headers": hdrs, "content_type": content_type,
            "body": text.encode("utf-8")}


def bresp(data: bytes, content_type: str = "application/octet-stream", status: int = 200) -> dict[str, Any]:
    return {"status": status, "headers": {"content-type": content_type},
            "content_type": content_type, "body": data}


def kinds(out: dict[str, Any]) -> list[str]:
    return [d["kind"] for d in out["diffs"]]


def paths(out: dict[str, Any]) -> list[str]:
    return [d["path"] for d in out["diffs"]]


# ---------------------------------------------------------------------------
# 基础与快速路径
# ---------------------------------------------------------------------------


def test_equal_json_is_equal():
    out = diff_responses({}, jresp({"a": 1, "b": [1, 2]}), jresp({"a": 1, "b": [1, 2]}))
    assert out["equal"] is True
    assert out["diffs"] == [] and out["diff_count"] == 0
    assert out["fingerprint"] is None
    assert out["promotable_paths"] == []


def test_key_order_and_whitespace_are_semantically_equal():
    b = {"status": 200, "headers": {"content-type": "application/json"}, "content_type": "application/json",
         "body": b'{\n  "b": 2, "a": 1\n}'}
    c = {"status": 200, "headers": {"content-type": "application/json"}, "content_type": "application/json",
         "body": b'{"a":1,"b":2}'}
    out = diff_responses({}, b, c)
    assert out["equal"] is True


# ---------------------------------------------------------------------------
# 状态码与响应头
# ---------------------------------------------------------------------------


def test_status_exact_mismatch():
    out = diff_responses({}, jresp({}, status=200), jresp({}, status=201))
    assert out["equal"] is False
    assert out["diffs"] == [{"path": "$status", "kind": "status_changed", "expected": 200, "actual": 201}]
    assert out["patterns"] == ["$status"]
    assert out["promotable_paths"] == []


def test_status_class_mode():
    spec = {"status_match": "class"}
    assert diff_responses(spec, jresp({"a": 1}, status=200), jresp({"a": 1}, status=204))["equal"] is True
    out = diff_responses(spec, jresp({}, status=200), jresp({}, status=500))
    assert kinds(out) == ["status_changed"]


def test_header_changed_only_when_allowlisted():
    b = jresp({}, headers={"x-version": "v1", "etag": '"a"'})
    c = jresp({}, headers={"x-version": "v2", "etag": '"b"'})
    assert diff_responses({}, b, c)["equal"] is True
    out = diff_responses({"header_allowlist": ["x-version"]}, b, c)
    assert out["diffs"] == [{"path": "$header.x-version", "kind": "header_changed", "expected": "v1", "actual": "v2"}]
    assert out["promotable_paths"] == []
    assert out["fingerprint"] is not None


def test_header_missing_and_unexpected():
    spec = {"header_allowlist": ["content-type", "x-version"]}
    out = diff_responses(spec, jresp({}, headers={"x-version": "v1"}), jresp({}))
    assert out["diffs"] == [{"path": "$header.x-version", "kind": "header_missing", "expected": "v1", "actual": None}]
    out = diff_responses(spec, jresp({}), jresp({}, headers={"x-version": "v2"}))
    assert out["diffs"] == [{"path": "$header.x-version", "kind": "header_unexpected", "expected": None, "actual": "v2"}]


def test_content_type_charset_is_normalized():
    b = {"status": 200, "headers": {"content-type": "application/json; charset=utf-8"},
         "content_type": "application/json; charset=utf-8", "body": b'{"a":1}'}
    c = {"status": 200, "headers": {"content-type": "application/json"},
         "content_type": "application/json", "body": b'{"a":1}'}
    assert diff_responses({}, b, c)["equal"] is True


def test_content_type_mismatch_detected():
    b = tresp("same", "text/plain")
    c = tresp("same", "text/html")
    out = diff_responses({}, b, c)
    assert kinds(out) == ["header_changed"]
    assert out["diffs"][0]["path"] == "$header.content-type"


# ---------------------------------------------------------------------------
# JSON 递归 Diff
# ---------------------------------------------------------------------------


def test_scalar_value_changes_and_types():
    b = jresp({"n": 1, "s": "a", "flag": True, "nil": None, "obj": {}, "arr": []})
    c = jresp({"n": 2, "s": "b", "flag": False, "nil": 0, "obj": [], "arr": {}})
    out = diff_responses({"body": {"max_diffs": 50}}, b, c)
    by_path = {d["path"]: d for d in out["diffs"]}
    assert by_path["$.n"]["kind"] == "value_changed"
    assert by_path["$.s"]["kind"] == "value_changed"
    assert by_path["$.flag"]["kind"] == "value_changed"
    assert by_path["$.nil"]["kind"] == "type_changed"
    assert by_path["$.obj"]["kind"] == "type_changed"
    assert by_path["$.arr"]["kind"] == "type_changed"


def test_key_added_removed_and_sorted():
    b = jresp({"b": 2, "a": 1, "gone": 9})
    c = jresp({"a": 1, "b": 3, "new": 4})
    out = diff_responses({}, b, c)
    assert paths(out) == ["$.b", "$.gone", "$.new"]
    assert kinds(out) == ["value_changed", "key_removed", "key_added"]
    assert out["diffs"][1]["expected"] == 9 and out["diffs"][1]["actual"] is None
    assert out["diffs"][2]["expected"] is None and out["diffs"][2]["actual"] == 4


def test_nested_and_escaped_paths():
    b = jresp({"a": {"b.c": [{"id": 1}]}})
    c = jresp({"a": {"b.c": [{"id": 2}]}})
    out = diff_responses({}, b, c)
    assert paths(out) == ['$.a["b.c"][0].id']
    assert out["patterns"] == ['$.a["b.c"][*].id']


def test_numbers_int_float_and_bool_semantics():
    assert diff_responses({}, jresp({"a": 1}), jresp({"a": 1.0}))["equal"] is True
    out = diff_responses({}, jresp({"a": True}), jresp({"a": 1}))
    assert kinds(out) == ["type_changed"]


def test_numeric_tolerance_abs_and_rel():
    b = jresp({"x": 0.1 + 0.2, "y": 100.0})
    c = jresp({"x": 0.3, "y": 100.5})
    assert kinds(diff_responses({"body": {"numeric_tolerance": {"abs": 1e-9}}}, b, c)) == ["value_changed"]
    out = diff_responses({"body": {"numeric_tolerance": {"abs": 1e-9, "rel": 0.01}}}, b, c)
    assert out["equal"] is True
    out = diff_responses({"body": {"numeric_tolerance": {"rel": 0.001}}}, b, c)
    assert paths(out) == ["$.y"]


def test_string_normalization_options():
    b = jresp({"s": "Hello   World "})
    c = jresp({"s": "hello world"})
    assert kinds(diff_responses({}, b, c)) == ["value_changed"]
    spec = {"body": {"string": {"ignore_whitespace": True}}}
    assert kinds(diff_responses(spec, b, c)) == ["value_changed"]
    spec = {"body": {"string": {"ignore_whitespace": True, "ignore_case": True}}}
    assert diff_responses(spec, b, c)["equal"] is True


def test_treat_missing_as_null():
    b = jresp({"a": None})
    c = jresp({})
    assert kinds(diff_responses({}, b, c)) == ["key_removed"]
    spec = {"body": {"treat_missing_as_null": True}}
    assert diff_responses(spec, b, c)["equal"] is True
    assert kinds(diff_responses(spec, jresp({"a": 1}), jresp({}))) == ["key_removed"]


# ---------------------------------------------------------------------------
# 数组：按位置 / 无序 / 按键
# ---------------------------------------------------------------------------


def test_indexed_array_length_and_elements():
    b = jresp({"items": [1, 2, 3]})
    c = jresp({"items": [1, 9]})
    out = diff_responses({}, b, c)
    assert paths(out) == ["$.items", "$.items[1]"]
    assert kinds(out) == ["array_length_changed", "value_changed"]
    assert out["patterns"] == ["$.items", "$.items[*]"]


def test_unordered_array_ignores_order():
    spec = {"body": {"unordered_paths": ["$.tags"]}}
    b = jresp({"tags": ["a", "b", "c"]})
    c = jresp({"tags": ["c", "a", "b"]})
    assert diff_responses(spec, b, c)["equal"] is True
    assert diff_responses({}, b, c)["equal"] is False


def test_unordered_array_added_removed():
    spec = {"body": {"unordered_paths": ["$.tags"]}}
    out = diff_responses(spec, jresp({"tags": ["a", "b"]}), jresp({"tags": ["b", "c", "d"]}))
    assert sorted(kinds(out)) == ["array_item_added", "array_item_added", "array_item_removed"]
    assert all(p == "$.tags[*]" for p in paths(out))
    assert out["patterns"] == ["$.tags[*]"]


def test_unordered_array_value_change_pair():
    spec = {"body": {"unordered_paths": ["$.tags"]}}
    out = diff_responses(spec, jresp({"tags": ["a", "b"]}), jresp({"tags": ["b", "x"]}))
    assert kinds(out) == ["value_changed"]
    assert paths(out) == ["$.tags[*]"]


def test_unordered_with_nested_ignore_paths():
    spec = {"body": {"unordered_paths": ["$.items"], "ignore_paths": ["$.items[*].ts"]}}
    b = jresp({"items": [{"id": 1, "ts": 10}, {"id": 2, "ts": 20}]})
    c = jresp({"items": [{"id": 2, "ts": 99}, {"id": 1, "ts": 98}]})
    assert diff_responses(spec, b, c)["equal"] is True
    c2 = jresp({"items": [{"id": 2, "ts": 99}, {"id": 3, "ts": 98}]})
    out = diff_responses(spec, b, c2)
    assert kinds(out) == ["value_changed"] and paths(out) == ["$.items[*].id"]
    c3 = jresp({"items": [{"id": 2, "ts": 99}, {"id": 4, "ts": 98}, {"id": 5, "ts": 1}]})
    out = diff_responses(spec, b, c3)
    assert sorted(kinds(out)) == ["array_item_added", "array_item_added", "array_item_removed"]


def test_keyed_array_matches_by_key_and_ignores_order():
    spec = {"body": {"keyed_paths": {"$.items": "sku"}}}
    b = jresp({"items": [{"sku": "a", "qty": 1}, {"sku": "b", "qty": 2}]})
    c = jresp({"items": [{"sku": "b", "qty": 2}, {"sku": "a", "qty": 1}]})
    assert diff_responses(spec, b, c)["equal"] is True

    c2 = jresp({"items": [{"sku": "b", "qty": 5}, {"sku": "a", "qty": 1}]})
    out = diff_responses(spec, b, c2)
    assert out["diffs"] == [{"path": "$.items[*].qty", "kind": "value_changed", "expected": 2, "actual": 5}]
    assert out["patterns"] == ["$.items[*].qty"]

    c3 = jresp({"items": [{"sku": "a", "qty": 1}, {"sku": "c", "qty": 3}]})
    out = diff_responses(spec, b, c3)
    assert sorted(kinds(out)) == ["array_item_added", "array_item_removed"]
    assert all(p == "$.items[*]" for p in paths(out))


def test_keyed_array_falls_back_to_index_when_key_missing_or_duplicated():
    spec = {"body": {"keyed_paths": {"$.items": "sku"}}}
    b = jresp({"items": [{"sku": "a", "qty": 1}, {"qty": 2}]})
    c = jresp({"items": [{"sku": "a", "qty": 1}, {"qty": 2}]})
    assert diff_responses(spec, b, c)["equal"] is True
    c2 = jresp({"items": [{"sku": "a", "qty": 1}, {"qty": 3}]})
    out = diff_responses(spec, b, c2)
    assert paths(out) == ["$.items[1].qty"]
    # 重复键同样回退到位置比较
    b3 = jresp({"items": [{"sku": "a", "qty": 1}, {"sku": "a", "qty": 2}]})
    c3 = jresp({"items": [{"sku": "a", "qty": 1}, {"sku": "a", "qty": 9}]})
    assert paths(diff_responses(spec, b3, c3)) == ["$.items[1].qty"]


def test_keyed_with_nested_ignore_and_tolerance():
    spec = {"body": {"keyed_paths": {"$.lines": "id"}, "ignore_paths": ["$.lines[*].ts"],
                     "numeric_tolerance": {"abs": 0.01}}}
    b = jresp({"lines": [{"id": 1, "amt": 10.0, "ts": 1}, {"id": 2, "amt": 20.0, "ts": 2}]})
    c = jresp({"lines": [{"id": 2, "amt": 20.004, "ts": 9}, {"id": 1, "amt": 10.009, "ts": 8}]})
    assert diff_responses(spec, b, c)["equal"] is True


# ---------------------------------------------------------------------------
# 忽略路径
# ---------------------------------------------------------------------------


def test_ignore_wildcard_segments():
    spec = {"body": {"ignore_paths": ["$.items[*].id"]}}
    b = jresp({"items": [{"id": "a", "name": "n1"}, {"id": "b", "name": "n2"}]})
    c = jresp({"items": [{"id": "x", "name": "n1"}, {"id": "y", "name": "n2"}]})
    assert diff_responses(spec, b, c)["equal"] is True
    c2 = jresp({"items": [{"id": "x", "name": "n1"}, {"id": "y", "name": "CHANGED"}]})
    out = diff_responses(spec, b, c2)
    assert out["diffs"] == [{"path": "$.items[1].name", "kind": "value_changed", "expected": "n2", "actual": "CHANGED"}]


def test_ignore_object_wildcard_and_whole_subtree():
    b = jresp({"meta": {"request_id": "1", "ts": 100, "trace": "x"}, "data": {"v": 1}})
    c = jresp({"meta": {"request_id": "2", "ts": 200, "trace": "y"}, "data": {"v": 1}})
    out = diff_responses({"body": {"ignore_paths": ["$.meta.*"]}}, b, c)
    assert out["equal"] is True
    c2 = jresp({"meta": {"request_id": "2", "ts": 200, "trace": "y", "extra": 1}, "data": {"v": 2}})
    out = diff_responses({"body": {"ignore_paths": ["$.meta"]}}, b, c2)
    assert paths(out) == ["$.data.v"]


def test_ignore_does_not_hide_siblings():
    spec = {"body": {"ignore_paths": ["$.a.b"]}}
    out = diff_responses(spec, jresp({"a": {"b": 1, "c": 1}}), jresp({"a": {"b": 2, "c": 2}}))
    assert paths(out) == ["$.a.c"]


# ---------------------------------------------------------------------------
# 截断与指纹
# ---------------------------------------------------------------------------


def test_max_diffs_truncation():
    b = jresp({f"k{i}": 0 for i in range(5)})
    c = jresp({f"k{i}": 1 for i in range(5)})
    out = diff_responses({"body": {"max_diffs": 2}}, b, c)
    assert out["diff_count"] == 2 and len(out["diffs"]) == 2
    assert out["truncated"] is True
    assert paths(out) == ["$.k0", "$.k1"]


def test_fingerprint_clusters_same_structure_different_values_and_indices():
    base = {"items": [{"id": "a", "price": 10}, {"id": "b", "price": 20}]}
    c1 = {"items": [{"id": "a", "price": 11}, {"id": "b", "price": 20}]}
    c2 = {"items": [{"id": "a", "price": 10}, {"id": "b", "price": 21}]}
    out1 = diff_responses({}, jresp(base), jresp(c1))
    out2 = diff_responses({}, jresp(base), jresp(c2))
    assert out1["fingerprint"] == out2["fingerprint"]
    assert out1["patterns"] == ["$.items[*].price"]
    out3 = diff_responses({}, jresp(base), jresp({"items": [{"id": "a", "price": 10}, {"id": "b", "price": 20, "new": 1}]}))
    assert out3["patterns"] == ["$.items[*].new"] and out3["fingerprint"] != out1["fingerprint"]


def test_promotable_paths_only_body_json():
    b = jresp({"a": 1}, status=200, headers={"x-version": "v1"})
    c = jresp({"a": 2, "b": 3}, status=201, headers={"x-version": "v2"})
    out = diff_responses({"header_allowlist": ["x-version"]}, b, c)
    assert out["promotable_paths"] == ["$.a", "$.b"]
    assert out["patterns"] == ["$.a", "$.b", "$header.x-version", "$status"]


# ---------------------------------------------------------------------------
# 文本 / 二进制 / 自动模式
# ---------------------------------------------------------------------------


def test_text_mode_and_string_normalization():
    b = tresp("hello   world")
    c = tresp("HELLO WORLD")
    out = diff_responses({"body": {"mode": "text"}}, b, c)
    assert kinds(out) == ["text_changed"] and out["promotable_paths"] == []
    spec = {"body": {"mode": "text", "string": {"ignore_whitespace": True, "ignore_case": True}}}
    assert diff_responses(spec, b, c)["equal"] is True


def test_binary_bodies_compared_by_hash():
    out = diff_responses({}, bresp(b"\xff\xfe\x00\x01"), bresp(b"\xff\xfe\x00\x02"))
    assert kinds(out) == ["binary_changed"]
    assert out["diffs"][0]["path"] == "$"
    assert diff_responses({}, bresp(b"\x00\xff"), bresp(b"\x00\xff"))["equal"] is True


def test_json_mode_forces_json_parse_on_text_content_type():
    b = tresp('{"a":1}', "text/plain")
    c = tresp('{"a":2}', "text/plain")
    out = diff_responses({"body": {"mode": "json"}}, b, c)
    assert paths(out) == ["$.a"]


def test_json_mode_unparsable_falls_back_to_text():
    b = tresp("{not json", "application/json")
    c = tresp("{not json!", "application/json")
    out = diff_responses({"body": {"mode": "json"}}, b, c)
    assert kinds(out) == ["text_changed"]


def test_auto_mode_json_parse_failure_falls_back_to_text():
    b = tresp('{"a":1}', "application/json")
    c = tresp("oops", "application/json")
    out = diff_responses({}, b, c)
    assert kinds(out) == ["text_changed"]


def test_body_mode_ignore_still_checks_status():
    out = diff_responses({"body": {"mode": "ignore"}}, jresp({"a": 1}), jresp({"a": 2}))
    assert out["equal"] is True
    out = diff_responses({"body": {"mode": "ignore"}}, jresp({}, status=200), jresp({}, status=500))
    assert kinds(out) == ["status_changed"]


def test_empty_bodies_equal():
    b = {"status": 204, "headers": {}, "content_type": "", "body": b""}
    c = {"status": 204, "headers": {}, "content_type": "", "body": b""}
    assert diff_responses({}, b, c)["equal"] is True


def test_depth_limit_is_reported():
    deep_b: Any = 1
    deep_c: Any = 2
    for _ in range(70):
        deep_b = {"a": deep_b}
        deep_c = {"a": deep_c}
    out = diff_responses({}, jresp(deep_b), jresp(deep_c))
    assert "depth_limit_exceeded" in kinds(out)
