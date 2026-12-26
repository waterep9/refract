"""响应对比引擎（纯函数，无 IO）：策略校验 + 规范化 + 结构化 Diff + 指纹聚类。

对比策略（spec）是受限 JSON 结构，未知字段一律拒绝（fail-closed），版本不可变：
- `status_match`: `exact` 精确比较状态码；`class` 只要求同一百位类（2xx == 2xx）；
- `header_allowlist`: 参与比较的响应头子集（只能来自录制白名单，避免「基线没录到」的假差异）；
- `body.mode`: `auto` / `json` / `text` / `ignore`；
- `body.ignore_paths`: JSONPath-lite 忽略路径，`*` 匹配任意对象键或数组元素，数字下标归一为 `*`；
- `body.unordered_paths`: 数组按多重集比较（元素顺序无关）；
- `body.keyed_paths`: 数组按指定键字段对齐后比较（{路径: 键名}）；
- `body.numeric_tolerance`: `{abs, rel}` 数值容差；
- `body.string`: 字符串比较前的 `ignore_whitespace` / `ignore_case` 规范化；
- `body.treat_missing_as_null`: 缺失键与显式 null 等价；
- `body.max_diffs`: 单案例最多保留的差异条数（超出置 `truncated`）。

差异路径统一格式：状态 `$status`、响应头 `$header.<name>`、正文 `$.a.b[0]`；
数组按 keyed/unordered 比较时元素路径写作 `[*]`。聚类指纹 = sha256(排序后的 `kind|归一化路径` 集合) 前 16 位。
"""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import PolicyError
from .redact import CAPTURED_RESPONSE_HEADERS, is_json_content_type
from .util import canonical, sha256_bytes, sha256_hex

MAX_JSON_DEPTH = 64
MAX_PREVIEW = 200
_IDENT_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
_KEY_FIELD_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")

BODY_KEYS = ("mode", "ignore_paths", "unordered_paths", "keyed_paths",
             "numeric_tolerance", "string", "treat_missing_as_null", "max_diffs")
TOP_KEYS = ("status_match", "header_allowlist", "body")


# ---------------------------------------------------------------------------
# 路径解析与格式化
# ---------------------------------------------------------------------------


def parse_path(pattern: Any) -> tuple[str, ...]:
    """把 `$.items[*].id` 解析为段元组（不含根 `$`）；数字下标归一为 `*`。"""
    if not isinstance(pattern, str) or not pattern.startswith("$"):
        raise PolicyError(f"路径必须以 $ 开头: {pattern!r}")
    if len(pattern) > 256:
        raise PolicyError("路径长度不能超过 256")
    rest = pattern[1:]
    tokens: list[str] = []
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch == ".":
            j = i + 1
            if j < n and rest[j] == "*":
                tokens.append("*")
                i = j + 1
                continue
            m = re.match(r"[A-Za-z0-9_\-]+", rest[j:])
            if not m:
                raise PolicyError(f"非法路径段: {pattern!r}")
            tokens.append(m.group(0))
            i = j + len(m.group(0))
        elif ch == "[":
            end = rest.find("]", i)
            if end < 0:
                raise PolicyError(f"路径缺少 ]: {pattern!r}")
            inner = rest[i + 1:end]
            if inner == "*":
                tokens.append("*")
            elif inner.isdigit():
                tokens.append("*")
            elif len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"':
                try:
                    key = json.loads(inner)
                except ValueError as exc:
                    raise PolicyError(f"路径引号段非法: {pattern!r}") from exc
                if not isinstance(key, str) or not key:
                    raise PolicyError(f"路径引号段必须是非空字符串: {pattern!r}")
                tokens.append(key)
            else:
                raise PolicyError(f"非法下标段 [{inner}] 于 {pattern!r}")
            i = end + 1
        else:
            raise PolicyError(f"路径第 {i + 1} 个字符非法: {pattern!r}")
    return tuple(tokens)


def format_path(tokens: tuple[str, ...] | list[str], normalize_indices: bool = False) -> str:
    out = "$"
    for tok in tokens:
        if tok == "*" or (normalize_indices and tok.isdigit()):
            out += "[*]"
        elif tok.isdigit():
            out += f"[{tok}]"
        elif _IDENT_RE.match(tok):
            out += "." + tok
        else:
            out += "[" + json.dumps(tok, ensure_ascii=False) + "]"
    return out


def _match(pattern: tuple[str, ...], path: tuple[str, ...]) -> bool:
    if len(pattern) != len(path):
        return False
    return all(p == "*" or p == t for p, t in zip(pattern, path))


# ---------------------------------------------------------------------------
# Spec 校验与规范化
# ---------------------------------------------------------------------------


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{label} 必须是布尔值")
    return value


def _normalize_path_list(raw: Any, label: str, limit: int) -> list[str]:
    if not isinstance(raw, list):
        raise PolicyError(f"{label} 必须是数组")
    if len(raw) > limit:
        raise PolicyError(f"{label} 最多 {limit} 条")
    out: list[str] = []
    for item in raw:
        canon = format_path(parse_path(item), normalize_indices=True)
        if canon not in out:
            out.append(canon)
    return sorted(out)


def normalize_spec(raw: Any) -> dict[str, Any]:
    """校验并规范化策略 spec；任何未知字段或越界参数直接抛 PolicyError。"""
    if not isinstance(raw, dict):
        raise PolicyError("spec 必须是对象")
    unknown = sorted(set(raw) - set(TOP_KEYS))
    if unknown:
        raise PolicyError(f"spec 含未知字段: {', '.join(map(str, unknown))}")

    status_match = raw.get("status_match", "exact")
    if status_match not in ("exact", "class"):
        raise PolicyError("status_match 只能是 exact 或 class")

    header_raw = raw.get("header_allowlist", ["content-type"])
    if not isinstance(header_raw, list) or not header_raw:
        raise PolicyError("header_allowlist 必须是非空字符串数组")
    if len(header_raw) > len(CAPTURED_RESPONSE_HEADERS):
        raise PolicyError("header_allowlist 项数过多")
    header_allowlist: list[str] = []
    for name in header_raw:
        if not isinstance(name, str) or name.lower() not in CAPTURED_RESPONSE_HEADERS:
            raise PolicyError(
                f"header_allowlist 含不支持的头: {name!r}（可录制头: {', '.join(CAPTURED_RESPONSE_HEADERS)}）"
            )
        if name.lower() not in header_allowlist:
            header_allowlist.append(name.lower())
    header_allowlist.sort()

    body_raw = raw.get("body", {})
    if not isinstance(body_raw, dict):
        raise PolicyError("body 必须是对象")
    unknown_body = sorted(set(body_raw) - set(BODY_KEYS))
    if unknown_body:
        raise PolicyError(f"body 含未知字段: {', '.join(map(str, unknown_body))}")

    mode = body_raw.get("mode", "auto")
    if mode not in ("auto", "json", "text", "ignore"):
        raise PolicyError("body.mode 只能是 auto / json / text / ignore")

    ignore_paths = _normalize_path_list(body_raw.get("ignore_paths", []), "body.ignore_paths", 100)
    unordered_paths = _normalize_path_list(body_raw.get("unordered_paths", []), "body.unordered_paths", 50)

    keyed_raw = body_raw.get("keyed_paths", {})
    if not isinstance(keyed_raw, dict):
        raise PolicyError("body.keyed_paths 必须是对象")
    if len(keyed_raw) > 50:
        raise PolicyError("body.keyed_paths 最多 50 条")
    keyed_paths: dict[str, str] = {}
    for path_text, key_field in keyed_raw.items():
        canon = format_path(parse_path(path_text), normalize_indices=True)
        if not isinstance(key_field, str) or not _KEY_FIELD_RE.match(key_field):
            raise PolicyError(f"body.keyed_paths[{path_text!r}] 的键名非法")
        if canon in keyed_paths and keyed_paths[canon] != key_field:
            raise PolicyError(f"body.keyed_paths 路径冲突: {canon}")
        keyed_paths[canon] = key_field
    conflict = set(keyed_paths) & set(unordered_paths)
    if conflict:
        raise PolicyError(f"同一路径不能同时声明 keyed 与 unordered: {sorted(conflict)[0]}")

    tol_raw = body_raw.get("numeric_tolerance", {})
    if not isinstance(tol_raw, dict):
        raise PolicyError("body.numeric_tolerance 必须是对象")
    unknown_tol = sorted(set(tol_raw) - {"abs", "rel"})
    if unknown_tol:
        raise PolicyError(f"body.numeric_tolerance 含未知字段: {', '.join(unknown_tol)}")
    abs_tol = tol_raw.get("abs", 0.0)
    rel_tol = tol_raw.get("rel", 0.0)
    if not _is_number(abs_tol) or not _is_number(rel_tol):
        raise PolicyError("numeric_tolerance.abs/rel 必须是数字")
    if abs_tol < 0 or rel_tol < 0 or abs_tol > 1e12 or rel_tol > 1.0:
        raise PolicyError("numeric_tolerance 越界（abs<=1e12, 0<=rel<=1）")

    str_raw = body_raw.get("string", {})
    if not isinstance(str_raw, dict):
        raise PolicyError("body.string 必须是对象")
    unknown_str = sorted(set(str_raw) - {"ignore_whitespace", "ignore_case"})
    if unknown_str:
        raise PolicyError(f"body.string 含未知字段: {', '.join(unknown_str)}")
    ignore_whitespace = _check_bool(str_raw.get("ignore_whitespace", False), "body.string.ignore_whitespace")
    ignore_case = _check_bool(str_raw.get("ignore_case", False), "body.string.ignore_case")

    treat_missing_as_null = _check_bool(body_raw.get("treat_missing_as_null", False), "body.treat_missing_as_null")
    max_diffs = body_raw.get("max_diffs", 20)
    if isinstance(max_diffs, bool) or not isinstance(max_diffs, int) or not (1 <= max_diffs <= 100):
        raise PolicyError("body.max_diffs 必须是 1..100 的整数")

    return {
        "status_match": status_match,
        "header_allowlist": header_allowlist,
        "body": {
            "mode": mode,
            "ignore_paths": ignore_paths,
            "unordered_paths": unordered_paths,
            "keyed_paths": {k: keyed_paths[k] for k in sorted(keyed_paths)},
            "numeric_tolerance": {"abs": float(abs_tol), "rel": float(rel_tol)},
            "string": {"ignore_whitespace": ignore_whitespace, "ignore_case": ignore_case},
            "treat_missing_as_null": treat_missing_as_null,
            "max_diffs": max_diffs,
        },
    }


# ---------------------------------------------------------------------------
# 编译后的策略与 Diff 执行器
# ---------------------------------------------------------------------------


def _preview(value: Any) -> Any:
    if isinstance(value, str):
        text = value
    elif value is None or isinstance(value, (bool, int, float)):
        return value
    else:
        text = canonical(value)
    if len(text) > MAX_PREVIEW:
        return text[:MAX_PREVIEW] + "…(truncated)"
    return text


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _as_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    return str(value).encode("utf-8")


def _try_json(body: bytes) -> tuple[Any, bool]:
    if not body:
        return None, False
    try:
        return json.loads(body.decode("utf-8")), True
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, False


class CompiledPolicy:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = normalize_spec(spec)
        body = self.spec["body"]
        self.ignore = [parse_path(p) for p in body["ignore_paths"]]
        self.unordered = [parse_path(p) for p in body["unordered_paths"]]
        self.keyed = {parse_path(p): k for p, k in body["keyed_paths"].items()}
        self.abs_tol = body["numeric_tolerance"]["abs"]
        self.rel_tol = body["numeric_tolerance"]["rel"]
        self.ignore_whitespace = body["string"]["ignore_whitespace"]
        self.ignore_case = body["string"]["ignore_case"]
        self.treat_missing_as_null = body["treat_missing_as_null"]
        self.max_diffs = body["max_diffs"]

    def is_ignored(self, path: tuple[str, ...]) -> bool:
        return any(_match(p, path) for p in self.ignore)

    def keyed_field(self, path: tuple[str, ...]) -> str | None:
        for pattern, field in self.keyed.items():
            if _match(pattern, path):
                return field
        return None

    def is_unordered(self, path: tuple[str, ...]) -> bool:
        return any(_match(p, path) for p in self.unordered)

    def norm_str(self, text: str) -> str:
        if self.ignore_whitespace:
            text = " ".join(text.split())
        if self.ignore_case:
            text = text.lower()
        return text


class Differ:
    """单次比较的状态机：收集差异、截断与指纹。不可复用。"""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.pol = CompiledPolicy(spec)
        self.spec = self.pol.spec
        self.raw_diffs: list[dict[str, Any]] = []
        self.truncated = False

    # -- 记录 ---------------------------------------------------------------

    def _record(self, entry: dict[str, Any]) -> bool:
        if self.truncated:
            return False
        if len(self.raw_diffs) >= self.pol.max_diffs:
            self.truncated = True
            return False
        self.raw_diffs.append(entry)
        return True

    def add_raw(self, path: str, pattern: str, kind: str, expected: Any, actual: Any,
                promotable: bool = False) -> bool:
        return self._record({
            "path": path, "pattern": pattern, "kind": kind,
            "expected": _preview(expected), "actual": _preview(actual),
            "promotable": promotable,
        })

    def add(self, path: tuple[str, ...], kind: str, expected: Any, actual: Any,
            promotable: bool = True) -> bool:
        return self._record({
            "path": format_path(path), "pattern": format_path(path, normalize_indices=True),
            "kind": kind, "expected": _preview(expected), "actual": _preview(actual),
            "promotable": promotable,
        })

    # -- 顶层入口 -----------------------------------------------------------

    def run(self, baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
        spec = self.spec
        b_status = int(baseline.get("status"))
        c_status = int(candidate.get("status"))
        if spec["status_match"] == "exact":
            status_ok = b_status == c_status
        else:
            status_ok = (b_status // 100) == (c_status // 100)
        if not status_ok:
            self.add_raw("$status", "$status", "status_changed", b_status, c_status)

        self._diff_headers(baseline.get("headers") or {}, candidate.get("headers") or {})
        if not self.truncated:
            self._diff_body(baseline, candidate)
        return self.outcome()

    def outcome(self) -> dict[str, Any]:
        patterns = sorted({d["pattern"] for d in self.raw_diffs})
        kinds = sorted({d["kind"] for d in self.raw_diffs})
        promotable = sorted({d["pattern"] for d in self.raw_diffs if d["promotable"]})
        diffs = [{k: d[k] for k in ("path", "kind", "expected", "actual")} for d in self.raw_diffs]
        fingerprint = None
        if self.raw_diffs:
            sig = sorted({f"{d['kind']}|{d['pattern']}" for d in self.raw_diffs})
            fingerprint = sha256_hex(canonical(sig))[:16]
        return {
            "equal": not self.raw_diffs,
            "diffs": diffs,
            "diff_count": len(diffs),
            "truncated": self.truncated,
            "fingerprint": fingerprint,
            "kinds": kinds,
            "patterns": patterns,
            "promotable_paths": promotable,
        }

    # -- 响应头 -------------------------------------------------------------

    @staticmethod
    def _norm_header(name: str, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        if name == "content-type":
            # `application/json` 与 `application/json; charset=utf-8` 视为同一媒体类型
            text = text.split(";")[0].strip().lower()
        return text

    def _diff_headers(self, baseline: dict[str, Any], candidate: dict[str, Any]) -> None:
        b_lower = {str(k).lower(): v for k, v in baseline.items()}
        c_lower = {str(k).lower(): v for k, v in candidate.items()}
        for name in self.spec["header_allowlist"]:
            if self.truncated:
                return
            bv = self._norm_header(name, b_lower.get(name))
            cv = self._norm_header(name, c_lower.get(name))
            if bv is None and cv is None:
                continue
            path = f"$header.{name}"
            if bv is not None and cv is None:
                self.add_raw(path, path, "header_missing", bv, None)
            elif bv is None and cv is not None:
                self.add_raw(path, path, "header_unexpected", None, cv)
            elif bv != cv:
                self.add_raw(path, path, "header_changed", bv, cv)

    # -- 正文 ---------------------------------------------------------------

    def _diff_body(self, baseline: dict[str, Any], candidate: dict[str, Any]) -> None:
        body_mode = self.spec["body"]["mode"]
        if body_mode == "ignore":
            return
        b_body = _as_bytes(baseline.get("body"))
        c_body = _as_bytes(candidate.get("body"))
        if b_body == c_body:
            return
        b_ct = baseline.get("content_type") or _header(baseline.get("headers"), "content-type")
        c_ct = candidate.get("content_type") or _header(candidate.get("headers"), "content-type")
        if body_mode == "json" or (body_mode == "auto" and (is_json_content_type(b_ct) or is_json_content_type(c_ct))):
            b_obj, ok_b = _try_json(b_body)
            c_obj, ok_c = _try_json(c_body)
            if ok_b and ok_c:
                self._walk(b_obj, c_obj, ())
                return
            # 声明/疑似 JSON 却无法解析：回退到文本/二进制比较（保守，绝不静默判等）
        self._diff_text(b_body, c_body)

    def _diff_text(self, b_body: bytes, c_body: bytes) -> None:
        try:
            b_text = b_body.decode("utf-8")
            c_text = c_body.decode("utf-8")
        except UnicodeDecodeError:
            hb = "sha256:" + sha256_bytes(b_body)[:16]
            hc = "sha256:" + sha256_bytes(c_body)[:16]
            self.add_raw("$", "$", "binary_changed", hb, hc, promotable=False)
            return
        if self.pol.norm_str(b_text) != self.pol.norm_str(c_text):
            self.add_raw("$", "$", "text_changed", b_text, c_text, promotable=False)

    def _walk(self, b: Any, c: Any, path: tuple[str, ...]) -> None:
        if self.truncated:
            return
        if len(path) > MAX_JSON_DEPTH:
            self.add_raw(format_path(path, normalize_indices=True), format_path(path, normalize_indices=True),
                         "depth_limit_exceeded", f"depth>{MAX_JSON_DEPTH}", "depth>64", promotable=False)
            return
        if self.pol.is_ignored(path):
            return

        if isinstance(b, dict) and isinstance(c, dict):
            for key in sorted(set(b) | set(c), key=str):
                if self.truncated:
                    return
                child = path + (key,)
                if self.pol.is_ignored(child):
                    continue
                in_b, in_c = key in b, key in c
                if in_b and not in_c:
                    if self.pol.treat_missing_as_null and b[key] is None:
                        continue
                    if not self.add(child, "key_removed", b[key], None):
                        return
                elif in_c and not in_b:
                    if self.pol.treat_missing_as_null and c[key] is None:
                        continue
                    if not self.add(child, "key_added", None, c[key]):
                        return
                else:
                    self._walk(b[key], c[key], child)
            return

        if isinstance(b, list) and isinstance(c, list):
            key_field = self.pol.keyed_field(path)
            if key_field is not None:
                self._walk_keyed(b, c, path, key_field)
                return
            if self.pol.is_unordered(path):
                self._walk_unordered(b, c, path)
                return
            self._walk_indexed(b, c, path)
            return

        # 标量与类型
        if _is_number(b) and _is_number(c):
            if self._numbers_equal(b, c):
                return
            self.add(path, "value_changed", b, c)
            return
        if _type_name(b) != _type_name(c):
            self.add(path, "type_changed", _type_name(b), _type_name(c))
            return
        if isinstance(b, bool):
            if b != c:
                self.add(path, "value_changed", b, c)
            return
        if isinstance(b, str):
            if self.pol.norm_str(b) != self.pol.norm_str(c):
                self.add(path, "value_changed", b, c)
            return
        if b is None and c is None:
            return
        if b != c:
            self.add(path, "value_changed", b, c)

    def _numbers_equal(self, b: int | float, c: int | float) -> bool:
        if b == c:
            return True
        diff = abs(float(b) - float(c))
        if diff <= self.pol.abs_tol:
            return True
        scale = max(abs(float(b)), abs(float(c)))
        return self.pol.rel_tol > 0 and diff <= self.pol.rel_tol * scale

    def _walk_indexed(self, b: list[Any], c: list[Any], path: tuple[str, ...]) -> None:
        if len(b) != len(c):
            if not self.add(path, "array_length_changed", len(b), len(c)):
                return
        for i in range(min(len(b), len(c))):
            if self.truncated:
                return
            child = path + (str(i),)
            if self.pol.is_ignored(child):
                continue
            self._walk(b[i], c[i], child)

    def _walk_keyed(self, b: list[Any], c: list[Any], path: tuple[str, ...], key_field: str) -> None:
        def index(items: list[Any]) -> dict[str, Any] | None:
            out: dict[str, Any] = {}
            for item in items:
                if not isinstance(item, dict) or key_field not in item:
                    return None
                kv = item[key_field]
                if isinstance(kv, (dict, list)):
                    return None
                k = canonical(kv)
                if k in out:
                    return None
                out[k] = item
            return out

        mb = index(b)
        mc = index(c)
        if mb is None or mc is None:
            # 缺少键字段或键重复：退化为按位置比较（结果仍确定，但差异会被逐项列出）
            self._walk_indexed(b, c, path)
            return
        child = path + ("*",)
        if self.pol.is_ignored(child):
            return
        for k in sorted(set(mb) | set(mc)):
            if self.truncated:
                return
            if k in mb and k not in mc:
                if not self.add(child, "array_item_removed", mb[k], None):
                    return
            elif k in mc and k not in mb:
                if not self.add(child, "array_item_added", None, mc[k]):
                    return
            else:
                self._walk(mb[k], mc[k], child)

    def _walk_unordered(self, b: list[Any], c: list[Any], path: tuple[str, ...]) -> None:
        child = path + ("*",)
        if self.pol.is_ignored(child):
            return
        matched = [False] * len(c)
        leftover_b: list[Any] = []
        for item_b in b:
            found = False
            for j, item_c in enumerate(c):
                if matched[j]:
                    continue
                if self._items_equal(item_b, item_c, child):
                    matched[j] = True
                    found = True
                    break
            if not found:
                leftover_b.append(item_b)
        leftover_c = [c[j] for j in range(len(c)) if not matched[j]]
        if not leftover_b and not leftover_c:
            return
        if len(leftover_b) == len(leftover_c):
            for item_b, item_c in zip(leftover_b, leftover_c):
                if self.truncated:
                    return
                self._walk(item_b, item_c, child)
        else:
            for item in leftover_b:
                if not self.add(child, "array_item_removed", item, None):
                    return
            for item in leftover_c:
                if not self.add(child, "array_item_added", None, item):
                    return

    def _items_equal(self, a: Any, b: Any, path: tuple[str, ...]) -> bool:
        sub = Differ(self.spec)
        sub._walk(a, b, path)
        return not sub.raw_diffs


def _header(headers: Any, name: str) -> str:
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            return str(value)
    return ""


def compile_policy(spec: dict[str, Any]) -> CompiledPolicy:
    return CompiledPolicy(spec)


def diff_responses(spec: dict[str, Any], baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """纯函数入口：比较基线响应与候选响应，返回差异结果。"""
    return Differ(spec).run(baseline, candidate)
