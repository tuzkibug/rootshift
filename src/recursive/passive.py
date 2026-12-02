"""递归侧被动指标与域名所有权抽样校验。

Success  = 用户查询成功数 / 总查询数
Fail_Verify = 所有权校验失败数 / 校验数
P95 取用户侧成功查询的 95 分位 RTT。

缓存命中的用户查询计入 Success，但不计入某个根的可用率；
切换窗口的逐秒成功率只统计真正转发到上游的查询，避免缓存掩盖目标根故障。
"""

from __future__ import annotations

import asyncio
from collections import deque
from typing import Any, Callable

from src.common.clock import now_ms
from src.common.logging import JsonlLogger
from src.common.metrics import RollingWindow, SecondBuckets
from src.mockroot.zones import TLDS


class PassiveMonitor:
    def __init__(self, window_s: float = 10.0, verify_window_s: float = 60.0):
        self.window_s = float(window_s)
        self.verify_window_ms = int(verify_window_s * 1000)
        self.overall = RollingWindow(window_s=self.window_s)
        self.per_root: dict[str, RollingWindow] = {}
        # 目标根逐秒成功桶：回滚判据
        self.switch_buckets = SecondBuckets()
        # 切换窗口全部上游查询桶：仅用于展示
        self.switch_overall = SecondBuckets()
        self._verify: deque[tuple[int, bool]] = deque()

    def record_user(
        self,
        root_key: str | None,
        success: bool,
        rtt_ms: float,
        rcode: int = 0,
        ts_ms: int | None = None,
    ) -> None:
        self.overall.add(success, rtt_ms, rcode, ts_ms)
        if root_key and root_key != "cache":
            window = self.per_root.get(root_key)
            if window is None:
                window = RollingWindow(window_s=self.window_s)
                self.per_root[root_key] = window
            window.add(success, rtt_ms, rcode, ts_ms)

    def record_switch(
        self,
        success: bool,
        rtt_ms: float,
        is_target: bool = False,
        overall: bool = False,
    ) -> None:
        if is_target:
            self.switch_buckets.add(success, rtt_ms)
        if overall:
            self.switch_overall.add(success, rtt_ms)

    def pop_switch_seconds(self, before_s: int):
        return self.switch_buckets.pop_before(before_s)

    def pop_switch_overall(self, before_s: int):
        return self.switch_overall.pop_before(before_s)

    def clear_switch(self) -> None:
        self.switch_buckets = SecondBuckets()
        self.switch_overall = SecondBuckets()

    def record_verify(self, ok: bool) -> None:
        self._verify.append((now_ms(), bool(ok)))
        self._prune_verify()

    def _prune_verify(self) -> None:
        cutoff = now_ms() - self.verify_window_ms
        while self._verify and self._verify[0][0] < cutoff:
            self._verify.popleft()

    def verify_counts(self) -> tuple[int, int]:
        self._prune_verify()
        total = len(self._verify)
        failures = sum(1 for _, ok in self._verify if not ok)
        return total, failures

    @property
    def fail_verify(self) -> float:
        total, failures = self.verify_counts()
        return failures / total if total else 0.0

    def snapshot(self) -> dict:
        self._prune_verify()
        rcode_counts = self.overall.rcode_counts()
        per_root = {}
        for key, window in self.per_root.items():
            per_root[key] = {
                "success": round(window.availability, 4),
                "p95_ms": round(window.p95, 2),
                "count": window.count,
            }
        total, failures = self.verify_counts()
        return {
            "window_s": self.window_s,
            "total": self.overall.count,
            "success": round(self.overall.availability, 4),
            "p95_ms": round(self.overall.p95, 2),
            "qps": round(self.overall.count / self.window_s, 1) if self.window_s else 0.0,
            "rcodes": {str(key): value for key, value in sorted(rcode_counts.items())},
            "per_root": per_root,
            "fail_verify": round(self.fail_verify, 4),
            "verify_checks": total,
            "verify_failures": failures,
        }


class OwnershipVerifier:
    """周期性向当前根查询 _owner.<tld> TXT，校验所有权声明。"""

    def __init__(
        self,
        forwarder,
        monitor: PassiveMonitor,
        config: Any,
        logger: JsonlLogger,
        get_root_key: Callable[[], str],
    ):
        self.forwarder = forwarder
        self.monitor = monitor
        self.logger = logger
        self.get_root_key = get_root_key
        self.interval_s = max(
            0.5, float(config.get_path("recursive.sample_verify_interval_s", 2.0))
        )
        self.results: deque[dict] = deque(maxlen=60)
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="rec-verify")

    async def _loop(self) -> None:
        await asyncio.sleep(min(2.0, self.interval_s))
        while not self._stop.is_set():
            root_key = self.get_root_key()
            for tld in TLDS:
                try:
                    ok, text = await self.forwarder.verify_owner(root_key, tld)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    ok, text = False, f"error:{exc!r}"
                self.monitor.record_verify(ok)
                self.results.append(
                    {
                        "ts_ms": now_ms(),
                        "root": root_key,
                        "tld": tld,
                        "ok": bool(ok),
                        "text": text[:120],
                    }
                )
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_s)
            except asyncio.TimeoutError:
                pass

    def state(self) -> dict:
        total, failures = self.monitor.verify_counts()
        return {
            "interval_s": self.interval_s,
            "root": self.get_root_key(),
            "fail_verify": round(self.monitor.fail_verify, 4),
            "checks": total,
            "failures": failures,
            "last": list(self.results)[-12:],
        }

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
