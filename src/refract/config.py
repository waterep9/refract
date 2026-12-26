"""运行配置（全部可用 REFRACT_* 环境变量覆盖），启动时做一致性校验。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        return float(raw) if raw is not None else default
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        return int(raw) if raw is not None else default
    except ValueError:
        return default


def _env_hosts(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None:
        return default
    hosts = tuple(h.strip().lower() for h in raw.split(",") if h.strip())
    if "*" in hosts:
        raise ValueError(f"{name} 不允许通配 *，必须显式列出允许回放的目标主机")
    return hosts or default


DEFAULT_ALLOWED_TARGET_HOSTS = ("127.0.0.1", "localhost", "::1")


@dataclass
class Settings:
    db_path: str = "data/refract.db"
    token_file: str = ""
    start_workers: bool = True
    worker_threads: int = 2
    worker_interval: float = 0.2

    # 回放作业租约
    lease_seconds: float = 45.0
    job_max_attempts: int = 3

    # 摄入与存储上限
    max_body_bytes: int = 1024 * 1024
    max_cases_per_batch: int = 500
    max_case_body_bytes: int = 256 * 1024
    max_response_bytes: int = 512 * 1024
    max_cases_per_run: int = 1000

    # 回放默认/上限
    default_timeout_ms: int = 2000
    max_timeout_ms: int = 20000
    max_retries: int = 2

    # SSRF 防护：允许回放的宿主名白名单
    allowed_target_hosts: tuple[str, ...] = DEFAULT_ALLOWED_TARGET_HOSTS

    # 接入安全
    rate_capacity: float = 2400.0
    rate_refill: float = 1200.0
    admin_token: str = ""
    static_dir: str = field(
        default_factory=lambda: str(Path(__file__).resolve().parent / "static")
    )

    @property
    def resolved_token_file(self) -> str:
        if self.token_file:
            return self.token_file
        return str(Path(self.db_path).with_suffix(".token"))

    def validate(self) -> None:
        if self.worker_threads < 0:
            raise ValueError("REFRACT_WORKERS 不能为负")
        if self.worker_interval <= 0:
            raise ValueError("REFRACT_WORKER_INTERVAL 必须为正")
        if self.lease_seconds < 1:
            raise ValueError("REFRACT_LEASE_SECONDS 必须 >= 1")
        if self.job_max_attempts < 1:
            raise ValueError("REFRACT_JOB_MAX_ATTEMPTS 必须 >= 1")
        if self.max_body_bytes <= 0 or self.max_cases_per_batch <= 0:
            raise ValueError("REFRACT_MAX_BODY_BYTES 与 REFRACT_MAX_CASES_PER_BATCH 必须为正")
        if self.max_case_body_bytes <= 0 or self.max_response_bytes <= 0:
            raise ValueError("REFRACT_MAX_CASE_BODY_BYTES 与 REFRACT_MAX_RESPONSE_BYTES 必须为正")
        if self.max_cases_per_run <= 0:
            raise ValueError("REFRACT_MAX_CASES_PER_RUN 必须为正")
        if not (50 <= self.default_timeout_ms <= self.max_timeout_ms):
            raise ValueError("REFRACT_DEFAULT_TIMEOUT_MS 必须在 50..REFRACT_MAX_TIMEOUT_MS 之间")
        if self.max_retries < 0:
            raise ValueError("REFRACT_MAX_RETRIES 不能为负")
        if not self.allowed_target_hosts:
            raise ValueError("REFRACT_ALLOWED_TARGET_HOSTS 不能为空")

    @classmethod
    def from_env(cls) -> "Settings":
        static = str(Path(__file__).resolve().parent / "static")
        return cls(
            db_path=os.environ.get("REFRACT_DB", "data/refract.db"),
            token_file=os.environ.get("REFRACT_TOKEN_FILE", ""),
            start_workers=_env_bool("REFRACT_WORKERS", True),
            worker_threads=max(0, _env_int("REFRACT_WORKER_THREADS", 2)),
            worker_interval=max(0.02, _env_float("REFRACT_WORKER_INTERVAL", 0.2)),
            lease_seconds=max(1.0, _env_float("REFRACT_LEASE_SECONDS", 45.0)),
            job_max_attempts=max(1, _env_int("REFRACT_JOB_MAX_ATTEMPTS", 3)),
            max_body_bytes=max(1, _env_int("REFRACT_MAX_BODY_BYTES", 1024 * 1024)),
            max_cases_per_batch=max(1, _env_int("REFRACT_MAX_CASES_PER_BATCH", 500)),
            max_case_body_bytes=max(1, _env_int("REFRACT_MAX_CASE_BODY_BYTES", 256 * 1024)),
            max_response_bytes=max(1, _env_int("REFRACT_MAX_RESPONSE_BYTES", 512 * 1024)),
            max_cases_per_run=max(1, _env_int("REFRACT_MAX_CASES_PER_RUN", 1000)),
            default_timeout_ms=max(50, _env_int("REFRACT_DEFAULT_TIMEOUT_MS", 2000)),
            max_timeout_ms=max(50, _env_int("REFRACT_MAX_TIMEOUT_MS", 20000)),
            max_retries=max(0, _env_int("REFRACT_MAX_RETRIES", 2)),
            allowed_target_hosts=_env_hosts("REFRACT_ALLOWED_TARGET_HOSTS", DEFAULT_ALLOWED_TARGET_HOSTS),
            rate_capacity=_env_float("REFRACT_RATE_CAPACITY", 2400.0),
            rate_refill=_env_float("REFRACT_RATE_REFILL", 1200.0),
            admin_token=os.environ.get("REFRACT_ADMIN_TOKEN", ""),
            static_dir=os.environ.get("REFRACT_STATIC_DIR", static),
        )
