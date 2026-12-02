"""Zipf 热点域名周期预热。

按 f(k)=C/k^1.1 的排名生成 Top N 热点域名，以不超过配置 QPS 的速率
向当前根预取 A 记录并写入递归缓存。周期预热而非切换时预热；
切换时无需等待预热完成，但会在切换开始时记录就绪度告警。
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from src.common.clock import mono_ms, now_ms
from src.common.health import zipf_weights
from src.common.logging import JsonlLogger
from src.mockroot.zones import hotspot_name

READINESS_SAMPLE = 200


class CachePreheater:
    def __init__(
        self,
        forwarder,
        config: Any,
        logger: JsonlLogger,
        current_root: Callable[[], str],
    ):
        self.forwarder = forwarder
        self.config = config
        self.logger = logger
        self.current_root = current_root
        self.top_n = max(1, int(config.get_path("switch.preheat.top_n", 10000)))
        self.qps = max(1, int(config.get_path("switch.preheat.qps", 500)))
        self.period_s = max(5.0, float(config.get_path("switch.preheat.period_s", 60.0)))
        self.zipf_s = float(config.get_path("switch.preheat.zipf_s", 1.1))
        self.hit_rate_threshold = float(
            config.get_path("switch.preheat.hit_rate_threshold", 0.95)
        )
        self.initial_delay_s = float(config.get_path("switch.preheat.initial_delay_s", 1.0))
        self.names = [hotspot_name(rank) for rank in range(1, self.top_n + 1)]
        self.weights = zipf_weights(self.top_n, self.zipf_s)

        self.cycle = 0
        self.completed_cycles = 0
        self.prefetch_ok = 0
        self.prefetch_fail = 0
        self.last_cycle: dict | None = None
        self.last_error = ""
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self._stop = asyncio.Event()

    @property
    def running(self) -> bool:
        return self._lock.locked()

    @property
    def readiness(self) -> float:
        # 均匀抽样整个 Top N，避免只检查队首导致“刚开始预热就显示完成”
        stride = max(1, len(self.names) // READINESS_SAMPLE)
        sample = self.names[::stride][:READINESS_SAMPLE]
        if not sample:
            return 0.0
        present = sum(
            1
            for name in sample
            if self.forwarder.cache.peek((name.rstrip(".").lower(), "A"))
        )
        return present / len(sample)

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="rec-preheat")
        self.logger.log(
            "preheat_started",
            top_n=self.top_n,
            qps=self.qps,
            period_s=self.period_s,
            zipf_s=self.zipf_s,
        )

    async def _loop(self) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=self.initial_delay_s)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop.is_set():
            started = mono_ms()
            try:
                await self.run_cycle()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_error = repr(exc)
                self.logger.log("preheat_error", error=self.last_error)
            elapsed_s = (mono_ms() - started) / 1000.0
            wait_s = max(5.0, self.period_s - elapsed_s)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=wait_s)
                return
            except asyncio.TimeoutError:
                pass

    async def run_cycle(self, force: bool = False) -> dict:
        if self._lock.locked():
            return {"started": False, "reason": "cycle_running", **self._cycle_summary()}
        async with self._lock:
            self.cycle += 1
            cycle_no = self.cycle
            root_key = self.current_root()
            started = mono_ms()
            ok = 0
            fail = 0
            aborted = ""
            batch_size = self.qps
            for offset in range(0, len(self.names), batch_size):
                if self._stop.is_set():
                    aborted = "stopped"
                    break
                batch = self.names[offset : offset + batch_size]
                results = await asyncio.gather(
                    *(self.forwarder.prefetch(root_key, name, "A") for name in batch),
                    return_exceptions=True,
                )
                batch_ok = sum(1 for item in results if item is True)
                ok += batch_ok
                fail += len(batch) - batch_ok
                self.prefetch_ok += batch_ok
                self.prefetch_fail += len(batch) - batch_ok

                sent = offset + len(batch)
                if not force and sent >= 2 * batch_size and ok / max(1, ok + fail) < 0.5:
                    aborted = "low_success_rate"
                    break

                target_ms = started + sent * 1000.0 / self.qps
                delay_s = (target_ms - mono_ms()) / 1000.0
                if delay_s > 0:
                    try:
                        await asyncio.wait_for(self._stop.wait(), timeout=delay_s)
                        aborted = "stopped"
                        break
                    except asyncio.TimeoutError:
                        pass

            elapsed_s = (mono_ms() - started) / 1000.0
            readiness = self.readiness
            self.completed_cycles += 1
            self.last_cycle = {
                "cycle": cycle_no,
                "ts_ms": now_ms(),
                "root": root_key,
                "attempted": ok + fail,
                "ok": ok,
                "fail": fail,
                "success_rate": round(ok / (ok + fail), 4) if ok + fail else 0.0,
                "elapsed_s": round(elapsed_s, 2),
                "readiness": round(readiness, 4),
                "aborted": aborted,
            }
            if aborted != "stopped":
                self.logger.log(
                    "preheat_cycle",
                    cycle=cycle_no,
                    root=root_key,
                    ok=ok,
                    fail=fail,
                    elapsed_s=round(elapsed_s, 2),
                    readiness=round(readiness, 4),
                    aborted=aborted,
                )
            return {"started": True, **self.last_cycle}

    def _cycle_summary(self) -> dict:
        return {
            "cycle": self.cycle,
            "completed_cycles": self.completed_cycles,
            "readiness": round(self.readiness, 4),
            "last_cycle": self.last_cycle,
        }

    def state(self) -> dict:
        return {
            "top_n": self.top_n,
            "qps": self.qps,
            "period_s": self.period_s,
            "zipf_s": self.zipf_s,
            "hit_rate_threshold": self.hit_rate_threshold,
            "cycle": self.cycle,
            "completed_cycles": self.completed_cycles,
            "prefetch_ok": self.prefetch_ok,
            "prefetch_fail": self.prefetch_fail,
            "readiness": round(self.readiness, 4),
            "ready": self.readiness >= self.hit_rate_threshold,
            "readiness_sample": min(READINESS_SAMPLE, len(self.names)),
            "current_root": self.current_root(),
            "last_cycle": self.last_cycle,
            "last_error": self.last_error,
            "cache": self.forwarder.cache.stats(),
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
