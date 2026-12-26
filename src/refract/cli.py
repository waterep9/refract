"""Refract 命令行：serve / seed / verify / info / key。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .clock import Clock
from .config import Settings
from .db import Database
from .engine import Engine
from .seed import seed_demo


def _build_engine(db_path: str) -> tuple[Engine, Settings]:
    settings = Settings.from_env()
    settings.db_path = db_path
    settings.start_workers = False
    settings.validate()
    db = Database(db_path)
    engine = Engine(db, settings, Clock())
    return engine, settings


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    os.environ["REFRACT_DB"] = args.db
    if getattr(args, "workers", None) is not None:
        os.environ["REFRACT_WORKERS"] = "1" if args.workers else "0"
    uvicorn.run("refract.api:create_app", factory=True, host=args.host, port=args.port,
                log_level=args.log_level)
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    engine, _settings = _build_engine(args.db)
    result = seed_demo(engine, args.tokens_file, args.base_url)
    summary = {k: v for k, v in result.items() if k != "keys"}
    summary["keys"] = {name: {"id": v["id"], "scopes": v["scopes"]} for name, v in result["keys"].items()}
    _print_json({"ok": True, "db": args.db, **summary})
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    engine, _ = _build_engine(args.db)
    report = engine.verify_all()
    _print_json(report)
    return 0 if report["ok"] else 1


def cmd_info(args: argparse.Namespace) -> int:
    engine, _ = _build_engine(args.db)
    ov = engine.overview()
    _print_json({
        "version": __version__, "db": args.db, "cases": ov["cases"],
        "sources": ov["sources"], "targets": ov["targets"], "policies": ov["policies"],
        "policy_versions": ov["policy_versions"], "runs": ov["runs"], "results": ov["results"],
        "clusters": ov["clusters"], "jobs": ov["jobs"], "blobs": ov["blobs"],
        "audit": ov["audit"], "config": ov["config"],
    })
    return 0


def cmd_key(args: argparse.Namespace) -> int:
    engine, _ = _build_engine(args.db)
    if args.key_command == "create":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        created = engine.create_key(args.name, scopes, actor="cli")
        _print_json({"ok": True, **created})
        return 0
    if args.key_command == "list":
        _print_json({"items": engine.list_keys()})
        return 0
    return 2


def build_parser() -> argparse.ArgumentParser:
    default_db = os.environ.get("REFRACT_DB", "data/refract.db")
    parser = argparse.ArgumentParser(prog="refract", description="Refract — 流量录制回放与响应对比验证平台")
    parser.add_argument("--version", action="version", version=f"refract {__version__}")
    parser.add_argument("--db", default=default_db, help="SQLite 数据库路径（默认 data/refract.db 或 REFRACT_DB）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="启动 HTTP 服务与控制台（含后台回放工人）")
    p_serve.add_argument("--host", default=os.environ.get("REFRACT_HOST", "127.0.0.1"))
    p_serve.add_argument("--port", type=int, default=int(os.environ.get("REFRACT_PORT", "8080")))
    p_serve.add_argument("--log-level", default="info")
    p_serve.add_argument("--workers", dest="workers", action="store_true", default=None,
                         help="启用后台回放工人线程")
    p_serve.add_argument("--no-workers", dest="workers", action="store_false",
                         help="不启动后台回放工人（仅控制面）")
    p_serve.set_defaults(func=cmd_serve)

    p_seed = sub.add_parser("seed", help="写入演示数据：案例、目标、策略与一条待回放运行")
    p_seed.add_argument("--tokens-file", default="data/demo_tokens.json")
    p_seed.add_argument("--base-url", default="http://127.0.0.1:8080",
                        help="演示上游可达地址（默认 http://127.0.0.1:8080）")
    p_seed.set_defaults(func=cmd_seed)

    p_verify = sub.add_parser("verify", help="全量完整性巡检（审计链、清单、计数、聚类、内容块）")
    p_verify.set_defaults(func=cmd_verify)

    p_info = sub.add_parser("info", help="输出控制面概览")
    p_info.set_defaults(func=cmd_info)

    p_key = sub.add_parser("key", help="API Key 管理")
    key_sub = p_key.add_subparsers(dest="key_command", required=True)
    p_key_create = key_sub.add_parser("create", help="创建 API Key")
    p_key_create.add_argument("--name", required=True)
    p_key_create.add_argument("--scopes", required=True, help="逗号分隔作用域，如 runs:read,runs:write")
    p_key_create.set_defaults(func=cmd_key)
    p_key_list = key_sub.add_parser("list", help="列出 API Key（不含密钥）")
    p_key_list.set_defaults(func=cmd_key)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # 统一以 JSON 形式输出错误，便于脚本消费
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
