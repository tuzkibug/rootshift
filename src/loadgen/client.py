"""用户侧 DNS 负载：Zipf(s=1.1) 热点 + 冷域名，端到端成功率与 P95。

默认直连 rec-agent（127.0.0.21:53），避免 Unbound 缓存掩盖上游根故障；
Unbound 的转发链路可通过 `--target-ip 127.0.0.22` 单独验证。冷域名使用
随机后缀，保证缓存未命中、切换期间始终有可观测的上游根流量。
"""

from __future__ import annotations

import argparse
import asyncio
import bisect
import random
import signal
import socket
import string
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque

from src.common.runtime import tune_gc

import httpx
from dnslib import DNSRecord, QTYPE
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from src.common.clock import now_ms
from src.common.config import get_config
from src.common.http_api import ApiServer
from src.common.logging import get_logger
from src.common.metrics import percentile
from src.mockroot.zones import hotspot_name


@dataclass
class RequestSample:
    ts: float
    success: bool
    rtt_ms: float
    cold: bool
    rcode: int
    timeout: bool = False


class _LoadProtocol(asyncio.DatagramProtocol):
    def __init__(self, generator: "LoadGenerator"):
        self.generator = generator

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.generator.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.generator.on_response(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.generator.errors += 1


class LoadGenerator:
    def __init__(self, config: Any):
        self.config = config
        self.logger = get_logger("loadgen")
        cfg = config.get_path("loadgen", {}) or {}
        self.target_ip = str(cfg.get("target_ip", "127.0.0.21"))
        self.target_port = int(cfg.get("target_port", 53))
        self.source_ip = str(cfg.get("source_ip", "127.0.0.51"))
        self.qps = int(cfg.get("qps", 1000))
        # 启动渐升：前 warmup_s 秒从 warmup_qps 线性升到目标 QPS，避免冷缓存
        # 瞬间被全量流量穿透，造成可用率毛刺，也更接近真实压测工具行为。
        self.warmup_s = max(0.0, float(cfg.get("warmup_s", 0.0)))
        self.warmup_qps = max(1, int(cfg.get("warmup_qps", self.qps)))
        self.duration_s = int(cfg.get("duration_s", 0))
        self.cold_ratio = float(cfg.get("cold_ratio", 0.15))
        self.top_n = max(100, int(cfg.get("top_n", 10000)))
        self.timeout_s = float(cfg.get("timeout_s", 1.5))
        self.window_s = float(cfg.get("window_s", 10.0))
        self.zipf_s = float(cfg.get("zipf_s", 1.1))
        self._weights = [1.0 / (rank ** self.zipf_s) for rank in range(1, self.top_n + 1)]
        total = sum(self._weights)
        self._cdf: list[float] = []
        acc = 0.0
        for item in self._weights:
            acc += item / total
            self._cdf.append(acc)
        self._rng = random.Random(20261110)

        self.transport: asyncio.DatagramTransport | None = None
        self.pending: dict[int, tuple[float, bool]] = {}
        self._next_id = self._rng.randint(1, 60000)
        self.samples: Deque[RequestSample] = deque(maxlen=300_000)
        self.sent = 0
        self.received = 0
        self.timeouts = 0
        self.errors = 0
        self.running = False
        self.started_ms = 0
        self.started_mono = 0.0
        self.last_error = ""
        self._task: asyncio.Task | None = None
        self._sweep_task: asyncio.Task | None = None
        self._stop = asyncio.Event()
        self.api: ApiServer | None = None
        self.load_logged_ms = 0

    # ------------------------------------------------------------- 生命周期
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _LoadProtocol(self),
            local_addr=(self.source_ip, 0),
            family=socket.AF_INET,
        )
        api_cfg = self.config.get_path("loadgen", {}) or {}
        self.api = ApiServer(
            create_app(self),
            str(api_cfg.get("http_ip", self.source_ip)),
            int(api_cfg.get("http_port", 18070)),
            name="loadgen",
        )
        await self.api.start()
        await self.start_load()
        self.logger.log(
            "started",
            target=f"{self.target_ip}:{self.target_port}",
            qps=self.qps,
            cold_ratio=self.cold_ratio,
            top_n=self.top_n,
        )

    async def start_load(self, qps: int | None = None, duration_s: int | None = None) -> dict:
        if self.running:
            return {"ok": False, "reason": "already_running"}
        if qps is not None:
            self.qps = max(1, int(qps))
        if duration_s is not None:
            self.duration_s = max(0, int(duration_s))
        if self.transport is None:
            raise RuntimeError("负载生成器尚未启动")
        self.running = True
        self.samples.clear()
        self.pending.clear()
        self.sent = self.received = self.timeouts = self.errors = 0
        self.started_ms = now_ms()
        self.started_mono = time.monotonic()
        self._stop.clear()
        self._task = asyncio.create_task(self._send_loop(), name="loadgen-send")
        self._sweep_task = asyncio.create_task(self._sweep_loop(), name="loadgen-sweep")
        self.logger.log("load_started", qps=self.qps, duration_s=self.duration_s)
        return {"ok": True, "qps": self.qps, "duration_s": self.duration_s}

    async def stop_load(self) -> dict:
        if not self.running:
            return {"ok": False, "reason": "not_running"}
        self._stop.set()
        self.running = False
        for task in (self._task, self._sweep_task):
            if task is not None:
                task.cancel()
        await asyncio.gather(
            *(task for task in (self._task, self._sweep_task) if task),
            return_exceptions=True,
        )
        self._task = None
        self._sweep_task = None
        self.logger.log("load_stopped", sent=self.sent)
        return {"ok": True, **self.summary()}

    # ------------------------------------------------------------- 发送
    def _alloc_id(self) -> int:
        for _ in range(65536):
            self._next_id = (self._next_id + 1) & 0xFFFF
            if self._next_id not in self.pending:
                return self._next_id
        raise RuntimeError("DNS ID 空间耗尽")

    def _pick_name(self) -> tuple[str, bool]:
        cold = self._rng.random() < self.cold_ratio
        index = bisect.bisect_left(self._cdf, self._rng.random())
        rank = min(self.top_n, index + 1)
        if cold:
            token = "".join(self._rng.choices(string.ascii_lowercase + string.digits, k=8))
            return f"d{rank}-{token}.example.test", True
        return hotspot_name(rank), False

    def _effective_qps(self) -> int:
        """渐升期返回当前目标 QPS，之后返回配置 QPS。"""
        if self.warmup_s <= 0 or not self.started_mono:
            return self.qps
        elapsed = time.monotonic() - self.started_mono
        if elapsed >= self.warmup_s:
            return self.qps
        frac = max(0.0, elapsed / self.warmup_s)
        return max(1, int(round(self.warmup_qps + (self.qps - self.warmup_qps) * frac)))

    async def _send_loop(self) -> None:
        batch_s = 0.05
        deadline = time.monotonic()
        try:
            while not self._stop.is_set():
                started = time.monotonic()
                batch = max(1, int(round(self._effective_qps() * batch_s)))
                if self.duration_s and started - self.started_mono >= self.duration_s:
                    self.running = False
                    self._stop.set()
                    if self._sweep_task is not None:
                        self._sweep_task.cancel()
                    self.logger.log("load_finished", sent=self.sent, duration_s=self.duration_s)
                    return
                for _ in range(batch):
                    try:
                        self._send_one()
                    except Exception as exc:
                        self.errors += 1
                        self.last_error = repr(exc)
                deadline += batch_s
                delay = deadline - time.monotonic()
                if delay < -1.0:
                    # 事件循环落后时不补发，避免瞬时放大
                    deadline = time.monotonic()
                    delay = 0
                if delay > 0:
                    await asyncio.sleep(delay)
                else:
                    await asyncio.sleep(0)
        except asyncio.CancelledError:
            raise

    def _send_one(self) -> None:
        if self.transport is None:
            return
        qname, cold = self._pick_name()
        qid = self._alloc_id()
        query = DNSRecord.question(qname.rstrip("."), "A")
        query.header.id = qid
        wire = query.pack()
        self.pending[qid] = (time.monotonic(), cold)
        self.transport.sendto(wire, (self.target_ip, self.target_port))
        self.sent += 1

    def on_response(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            response = DNSRecord.parse(data)
        except Exception:
            return
        qid = int(response.header.id)
        entry = self.pending.pop(qid, None)
        if entry is None:
            return
        sent_mono, cold = entry
        rtt_ms = (time.monotonic() - sent_mono) * 1000.0
        rcode = int(response.header.rcode)
        sample = RequestSample(
            ts=time.monotonic(),
            success=(rcode == 0),
            rtt_ms=rtt_ms,
            cold=cold,
            rcode=rcode,
        )
        self.samples.append(sample)
        self.received += 1

    async def _sweep_loop(self) -> None:
        try:
            while not self._stop.is_set():
                await asyncio.sleep(0.2)
                now = time.monotonic()
                stale = [
                    (qid, cold)
                    for qid, (ts, cold) in self.pending.items()
                    if now - ts > self.timeout_s
                ]
                for qid, cold in stale:
                    self.pending.pop(qid, None)
                    self.timeouts += 1
                    self.samples.append(
                        RequestSample(
                            ts=now,
                            success=False,
                            rtt_ms=self.timeout_s * 1000.0,
                            cold=cold,
                            rcode=-1,
                            timeout=True,
                        )
                    )
        except asyncio.CancelledError:
            raise

    # ------------------------------------------------------------- 统计
    def summary(self) -> dict:
        now = time.monotonic()
        cutoff = now - self.window_s
        recent = [s for s in self.samples if s.ts >= cutoff]
        hot = [s for s in recent if not s.cold]
        cold = [s for s in recent if s.cold]
        latencies = [s.rtt_ms for s in recent if s.success]
        elapsed = max(1e-6, now - self.started_mono) if self.started_mono else 1.0
        by_second: dict[int, dict] = {}
        for sample in recent:
            sec = int(sample.ts)
            bucket = by_second.setdefault(sec, {"total": 0, "success": 0, "cold_total": 0, "cold_success": 0})
            bucket["total"] += 1
            if sample.success:
                bucket["success"] += 1
            if sample.cold:
                bucket["cold_total"] += 1
                if sample.success:
                    bucket["cold_success"] += 1
        trend = []
        for sec in sorted(by_second)[-30:]:
            bucket = by_second[sec]
            trend.append(
                {
                    "second": sec,
                    "total": bucket["total"],
                    "success": bucket["success"],
                    "availability": round(bucket["success"] / bucket["total"], 4)
                    if bucket["total"]
                    else None,
                    "cold_availability": round(
                        bucket["cold_success"] / bucket["cold_total"], 4
                    )
                    if bucket["cold_total"]
                    else None,
                }
            )
        rcodes: dict[int, int] = {}
        for sample in recent:
            rcodes[sample.rcode] = rcodes.get(sample.rcode, 0) + 1
        return {
            "ts_ms": now_ms(),
            "running": self.running,
            "target": f"{self.target_ip}:{self.target_port}",
            "qps_target": self.qps,
            "qps_actual": round(len(recent) / self.window_s, 1),
            "sent": self.sent,
            "received": self.received,
            "timeouts": self.timeouts,
            "errors": self.errors,
            "pending": len(self.pending),
            "window_s": self.window_s,
            "total": len(recent),
            "success": sum(1 for s in recent if s.success),
            "availability": round(
                sum(1 for s in recent if s.success) / len(recent), 4
            )
            if recent
            else None,
            "hot_availability": round(
                sum(1 for s in hot if s.success) / len(hot), 4
            )
            if hot
            else None,
            "cold_availability": round(
                sum(1 for s in cold if s.success) / len(cold), 4
            )
            if cold
            else None,
            "p95_ms": round(percentile(latencies, 0.95), 2),
            "mean_rtt_ms": round(sum(latencies) / len(latencies), 2)
            if latencies
            else 0.0,
            "rcodes": {str(k): v for k, v in sorted(rcodes.items())},
            "trend": trend,
            "last_error": self.last_error,
            "uptime_s": round(elapsed, 1),
        }

    async def stop(self) -> None:
        if self.running:
            await self.stop_load()
        if self.api is not None:
            await self.api.stop()
            self.api = None
        if self.transport is not None:
            self.transport.close()
            self.transport = None
        self.logger.log("stopped")
        self.logger.close()


class StartRequest(BaseModel):
    qps: int | None = Field(default=None, ge=1, le=20000)
    duration_s: int | None = Field(default=None, ge=0, le=86400)


def create_app(generator: LoadGenerator) -> FastAPI:
    app = FastAPI(title="dns-mas-loadgen", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True, "running": generator.running, "qps": generator.qps}

    @app.get("/state")
    async def state() -> dict:
        return generator.summary()

    @app.post("/start")
    async def start(body: StartRequest) -> dict:
        return await generator.start_load(body.qps, body.duration_s)

    @app.post("/stop")
    async def stop() -> dict:
        return await generator.stop_load()

    return app


async def _run(args) -> None:
    config = get_config(args.profile)
    generator = LoadGenerator(config)
    if args.qps is not None:
        generator.qps = args.qps
    if args.duration is not None:
        generator.duration_s = args.duration
    if args.target_ip is not None:
        generator.target_ip = args.target_ip
    if args.cold_ratio is not None:
        generator.cold_ratio = args.cold_ratio
    await generator.start()
    tune_gc()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await generator.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 用户负载生成器")
    parser.add_argument("--profile", default=None)
    parser.add_argument("--qps", type=int, default=None)
    parser.add_argument("--duration", type=int, default=None)
    parser.add_argument("--target-ip", default=None)
    parser.add_argument("--cold-ratio", type=float, default=None)
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
