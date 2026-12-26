#!/usr/bin/env python3
"""Refract 基准压测：真实 uvicorn 子进程 + 种子数据 + 本地回环多并发 HTTP。

覆盖：
- read_overview     GET  /api/v1/overview
- cases_list        GET  /api/v1/cases?limit=50
- run_detail        GET  /api/v1/runs/{id}（含门禁历史与聚类计数）
- clusters          GET  /api/v1/runs/{id}/clusters
- ingest            POST /api/v1/cases/ingest（每请求一个唯一批次的 5 条案例，脱敏 + 内容寻址 + 幂等表）
- replay_cycle      一次完整闭环：创建运行（3 条 GET，recorded 基线，容忍策略）→ 等待后台工人回放并收尾

每档并发先预热、线程就绪后同时开始，吞吐按「所有线程都在发请求的负载窗口」计算；
延迟只统计成功请求。错误请求计入 err 但不会中断压测。

运行：
    python scripts/bench.py                # 默认每档 2 秒
    python scripts/bench.py --duration 1 --levels 1,4,8
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import httpx  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_server(base_url: str, proc: subprocess.Popen, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    last_err: Any = None
    with httpx.Client(base_url=base_url, timeout=1.0, trust_env=False) as client:
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"uvicorn 提前退出，exit={proc.returncode}")
            try:
                r = client.get("/healthz")
                if r.status_code == 200:
                    return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
            time.sleep(0.2)
    raise RuntimeError(f"服务在 {timeout}s 内未就绪: {last_err}")


def wait_run(base_url: str, token: str, run_id: str, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    headers = {"Authorization": f"Bearer {token}"}
    with httpx.Client(base_url=base_url, timeout=5.0, trust_env=False) as client:
        while time.time() < deadline:
            r = client.get(f"/api/v1/runs/{run_id}", headers=headers)
            r.raise_for_status()
            body = r.json()
            if body["status"] in ("completed", "cancelled"):
                return body
            time.sleep(0.02)
    raise RuntimeError(f"运行 {run_id} 在 {timeout}s 内未完成")


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = int(round((len(sorted_values) - 1) * pct))
    return sorted_values[max(0, min(len(sorted_values) - 1, idx))]


def summarize(lats: list[float], total: int, errors: int, statuses: dict[int, int],
              elapsed: float) -> dict[str, Any]:
    lats.sort()
    return {
        "rps": total / elapsed if elapsed > 0 else 0.0,
        "requests": total,
        "errors": errors,
        "statuses": statuses,
        "p50": percentile(lats, 0.50),
        "p95": percentile(lats, 0.95),
        "p99": percentile(lats, 0.99),
        "max": lats[-1] if lats else 0.0,
        "mean": statistics.fmean(lats) if lats else 0.0,
        "wall": round(elapsed, 4),
    }


def run_concurrent(base_url: str, token: str,
                   do_request: Callable[[httpx.Client, int, int], int],
                   concurrency: int, duration: float, warmup: int = 1) -> dict[str, Any]:
    """通用并发压测。do_request(client, thread_idx, req_seq) 返回 HTTP 状态码，
    期望 200/201/202 视为成功。"""
    with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {token}"},
                      timeout=30.0, trust_env=False) as warm:
        for _ in range(warmup):
            code = do_request(warm, 0, 0)
            if code not in (200, 201, 202):
                raise RuntimeError(f"预热请求返回 {code}")

    ready = threading.Barrier(concurrency + 1)
    state: dict[str, Any] = {"end": 0.0}
    per: list[dict[str, Any]] = [{} for _ in range(concurrency)]

    def worker(idx: int) -> None:
        with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {token}"},
                          timeout=30.0, trust_env=False) as client:
            ready.wait()
            end = state["end"]
            lats: list[float] = []
            statuses: dict[int, int] = {}
            errors = 0
            n = 0
            while time.perf_counter() < end:
                t0 = time.perf_counter()
                try:
                    code = do_request(client, idx, n + 1)
                except Exception:  # noqa: BLE001
                    code = -1
                dt = (time.perf_counter() - t0) * 1000.0
                if code in (200, 201, 202):
                    lats.append(dt)
                else:
                    errors += 1
                statuses[code] = statuses.get(code, 0) + 1
                n += 1
            per[idx] = {"n": n, "errors": errors, "statuses": statuses, "lats": lats}

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
    for th in threads:
        th.start()
    start = time.perf_counter()
    state["end"] = start + duration
    ready.wait()
    for th in threads:
        th.join(timeout=duration + 30.0)
    elapsed = max(1e-6, time.perf_counter() - start)
    total = sum(p.get("n", 0) for p in per)
    errors = sum(p.get("errors", 0) for p in per)
    statuses: dict[int, int] = {}
    lats: list[float] = []
    for p in per:
        for k, v in p.get("statuses", {}).items():
            statuses[k] = statuses.get(k, 0) + v
        lats.extend(p.get("lats", []))
    return summarize(lats, total, errors, statuses, elapsed)


def run_cycles(base_url: str, token: str, case_ids: list[str], *, target_id: str, policy_id: str,
               concurrency: int, duration: float, cid: str) -> dict[str, Any]:
    """端到端回放闭环压测：创建运行 → 轮询直到 completed。延迟 = 单次闭环耗时（ms）。"""
    headers = {"Authorization": f"Bearer {token}"}

    def one_cycle(client: httpx.Client, idx: int, seq: int) -> float:
        body = {
            "name": f"bench-{cid}-{idx}-{seq}",
            "baseline_mode": "recorded",
            "candidate_target_id": target_id, "policy_id": policy_id, "policy_version": 1,
            "case_ids": case_ids,
        }
        t0 = time.perf_counter()
        r = client.post("/api/v1/runs", json=body)
        if r.status_code != 202:
            raise RuntimeError(f"创建运行返回 {r.status_code}: {r.text[:200]}")
        run_id = r.json()["run"]["id"]
        deadline = t0 + 15.0
        while True:
            rr = client.get(f"/api/v1/runs/{run_id}")
            if rr.status_code != 200:
                raise RuntimeError(f"查询运行返回 {rr.status_code}")
            if rr.json()["status"] in ("completed", "cancelled"):
                break
            if time.perf_counter() > deadline:
                raise RuntimeError("闭环超时")
            time.sleep(0.005)
        return (time.perf_counter() - t0) * 1000.0

    with httpx.Client(base_url=base_url, headers=headers, timeout=30.0, trust_env=False) as warm:
        lat = one_cycle(warm, 0, 0)
        if lat <= 0:
            raise RuntimeError("预热闭环异常")

    ready = threading.Barrier(concurrency + 1)
    state: dict[str, Any] = {"end": 0.0}
    per: list[dict[str, Any]] = [{} for _ in range(concurrency)]

    def worker(idx: int) -> None:
        with httpx.Client(base_url=base_url, headers=headers, timeout=30.0, trust_env=False) as client:
            ready.wait()
            end = state["end"]
            lats: list[float] = []
            errors = 0
            n = 0
            while time.perf_counter() < end:
                try:
                    lat = one_cycle(client, idx, n + 1)
                    lats.append(lat)
                except Exception:  # noqa: BLE001
                    errors += 1
                n += 1
            per[idx] = {"n": n, "errors": errors, "lats": lats}

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
    for th in threads:
        th.start()
    start = time.perf_counter()
    state["end"] = start + duration
    ready.wait()
    for th in threads:
        th.join(timeout=duration + 60.0)
    elapsed = max(1e-6, time.perf_counter() - start)
    total = sum(p.get("n", 0) for p in per)
    errors = sum(p.get("errors", 0) for p in per)
    lats: list[float] = []
    for p in per:
        lats.extend(p.get("lats", []))
    return summarize(lats, total, errors, {}, elapsed)


def main() -> int:
    ap = argparse.ArgumentParser(description="Refract HTTP 基准压测")
    ap.add_argument("--duration", type=float, default=2.0, help="每档负载窗口秒数（默认 2.0）")
    ap.add_argument("--levels", default="1,4,8", help="并发档位，逗号分隔（默认 1,4,8）")
    args = ap.parse_args()
    levels = [int(x) for x in args.levels.split(",") if x.strip()]

    tmp = Path(tempfile.mkdtemp(prefix="refract-bench-"))
    db_path = str(tmp / "refract.db")
    tokens_path = tmp / "demo_tokens.json"
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    env["REFRACT_DB"] = db_path
    env["REFRACT_WORKERS"] = "1"
    env["REFRACT_WORKER_THREADS"] = "2"
    env["REFRACT_WORKER_INTERVAL"] = "0.01"
    env["REFRACT_RATE_CAPACITY"] = "10000000"
    env["REFRACT_RATE_REFILL"] = "10000000"

    print(f"[1/4] 写入演示种子（port={port}，内置演示上游 v1/v2）...")
    seeded = subprocess.run(
        [sys.executable, "-m", "refract", "--db", db_path, "seed",
         "--tokens-file", str(tokens_path), "--base-url", base_url],
        cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    if seeded.returncode != 0:
        print("SEED STDERR:\n", seeded.stderr, file=sys.stderr)
        return 1
    seed_info = json.loads(seeded.stdout)
    tokens = json.loads(tokens_path.read_text(encoding="utf-8"))["keys"]
    admin = tokens["admin"]["token"]
    recorder = tokens["recorder"]["token"]
    releaser = tokens["releaser"]["token"]
    seed_run_id = seed_info["run"]["id"]
    print(f"  seed: cases={seed_info['cases']} run={seed_run_id} verify_ok={seed_info['verify_ok']}")

    log_path = tmp / "server.log"
    log_fh = open(log_path, "wb")
    print("[2/4] 启动 uvicorn（后台工人 2 线程，限流阈值调高）...")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "refract.api:create_app", "--factory",
         "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=str(ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT,
    )
    try:
        wait_server(base_url, proc)
        with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {admin}"},
                          timeout=10.0, trust_env=False) as pre:
            done = wait_run(base_url, admin, seed_run_id)
            r = pre.get(f"/api/v1/runs/{seed_run_id}/results?limit=50")
            r.raise_for_status()
            items = r.json()["items"]
            print(f"  种子运行完成：verdict={done['verdict']} counts={done['counts']} "
                  f"clusters={done['clusters']['total']}")
            if done["counts"]["matched"] + done["counts"]["mismatched"] != 6:
                print("种子运行结果异常", done, items[:3], file=sys.stderr)
                return 1
            case_ids = [it["case_id"] for it in items if it["status"] in ("match", "mismatch")][:3]
            targets = pre.get("/api/v1/targets").json()["items"]
            cand = next(t for t in targets if t["name"] == "catalog-v2")
            policies = pre.get("/api/v1/policies").json()["items"]
            tolerant = next(p for p in policies if p["name"] == "catalog-tolerant")

        cid = uuid.uuid4().hex[:8]

        def mk_ingest(token: str, start_seq: int):
            def do(client: httpx.Client, idx: int, seq: int) -> int:
                n = start_seq + idx * 100000 + seq
                cases = []
                for i in range(5):
                    cases.append({
                        "case_key": f"bench-{cid}-{n}-{i}", "method": "GET",
                        "path": f"/api/bench/{n % 97}/{i}", "query": f"page={i}",
                        "headers": {"accept": "application/json", "authorization": "Bearer bench-secret"},
                        "body": None,
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "application/json", "set-cookie": "sid=bench"},
                            "body": json.dumps({"ok": True, "n": n, "i": i, "email": "bench@example.com"}),
                        },
                    })
                r = client.post("/api/v1/cases/ingest", json={
                    "batch_id": f"bench-{cid}-{n}", "source": "bench-source", "cases": cases,
                })
                return r.status_code
            return do

        def mk_get(path: str, params: dict[str, Any] | None = None):
            def do(client: httpx.Client, idx: int, seq: int) -> int:
                return client.get(path, params=params).status_code
            return do

        workloads: list[tuple[str, str, Callable[[httpx.Client, int, int], int]]] = [
            ("read_overview", admin, mk_get("/api/v1/overview")),
            ("cases_list", admin, mk_get("/api/v1/cases", {"limit": 50})),
            ("run_detail", admin, mk_get(f"/api/v1/runs/{seed_run_id}")),
            ("clusters", admin, mk_get(f"/api/v1/runs/{seed_run_id}/clusters")),
            ("ingest", recorder, mk_ingest(recorder, 1)),
        ]

        print(f"[3/4] 开始压测（每档 {args.duration}s，并发 {levels}）...")
        header = f"{'case':<15}{'c':>3}{'ops/s':>10}{'reqs':>8}{'err':>5}{'p50ms':>9}{'p95ms':>9}{'p99ms':>9}{'maxms':>9}"
        print("\n" + header)
        print("-" * len(header))
        results: list[dict[str, Any]] = []
        for name, token, fn in workloads:
            for conc in levels:
                res = run_concurrent(base_url, token, fn, conc, args.duration)
                results.append({"case": name, "concurrency": conc, **res})
                print(f"{name:<15}{conc:>3}{res['rps']:>10.1f}{res['requests']:>8}"
                      f"{res['errors']:>5}{res['p50']:>9.2f}{res['p95']:>9.2f}{res['p99']:>9.2f}{res['max']:>9.2f}")
                if res["errors"]:
                    print(f"    statuses={res['statuses']}")
        print("  （replay_cycle 为端到端闭环：每次 = 创建运行 + 后台回放 3 条 GET + 收尾；时间单位 ms/op）")
        for conc in levels:
            res = run_cycles(base_url, releaser, case_ids, target_id=cand["id"],
                             policy_id=tolerant["id"], concurrency=conc,
                             duration=args.duration, cid=cid)
            results.append({"case": "replay_cycle", "concurrency": conc, **res})
            print(f"{'replay_cycle':<15}{conc:>3}{res['rps']:>10.1f}{res['requests']:>8}"
                  f"{res['errors']:>5}{res['p50']:>9.2f}{res['p95']:>9.2f}{res['p99']:>9.2f}{res['max']:>9.2f}")
            if res["errors"]:
                print(f"    errors={res['errors']}")

        print("\n[4/4] 结果摘要（JSON）：")
        print(json.dumps({
            "seed": {k: seed_info[k] for k in ("cases", "run", "verify_ok")},
            "duration_s": args.duration,
            "results": results,
        }, ensure_ascii=False, indent=2))
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_fh.close()
        if proc.returncode not in (0, -15, 1, 143):
            print(f"server 退出码 {proc.returncode}，日志见 {log_path}", file=sys.stderr)
        print(f"临时数据目录（未清理，可手动删除）：{tmp}")


if __name__ == "__main__":
    raise SystemExit(main())
