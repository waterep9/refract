"""首次启动引导：库内没有任何 API Key 时创建管理员 Key，并把明文写入受限文件。"""

from __future__ import annotations

import os
from pathlib import Path

from .security import generate_key, hash_secret, parse_token
from .util import canonical


def _write_token_file(token_file: str, token: str) -> None:
    path = Path(token_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def ensure_admin_key(engine, token_file: str, env_token: str = "") -> str | None:
    """返回写入文件的管理员令牌；库内已有 Key 时不重复创建。"""
    ts = engine.clock.now()
    created_token: str | None = None
    with engine.db.write() as c:
        count = int(c.execute("SELECT COUNT(*) AS c FROM api_keys").fetchone()["c"])
        if count == 0:
            if env_token:
                parsed = parse_token(env_token)
                if parsed is None:
                    raise ValueError("REFRACT_ADMIN_TOKEN 必须符合 rf_<8hex>.<secret> 格式")
                prefix, secret = parsed
                digest = hash_secret(secret)
                token = env_token
                key_id = "k_bootstrap"
            else:
                key_id, prefix, digest, token, _secret = generate_key()
            c.execute(
                "INSERT INTO api_keys(id, prefix, key_hash, name, scopes, created_at, disabled) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)",
                (key_id, prefix, digest, "bootstrap-admin", canonical(["*"]), ts),
            )
            engine.audit.append(c, ts, "bootstrap", "key.created", key_id, {
                "name": "bootstrap-admin", "scopes": ["*"], "prefix": prefix,
            })
            created_token = token
    if created_token is not None:
        _write_token_file(token_file, created_token)
        return created_token
    if env_token and parse_token(env_token) is not None and not Path(token_file).exists():
        if engine.authenticate(env_token) is not None:
            _write_token_file(token_file, env_token)
            return env_token
    return None
