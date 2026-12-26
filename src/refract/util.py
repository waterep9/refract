"""通用工具：规范化 JSON、摘要、随机 ID。"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_id(prefix: str, nbytes: int = 5) -> str:
    return f"{prefix}_{secrets.token_hex(nbytes)}"
