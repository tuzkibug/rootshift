"""调度器状态聚合客户端。

递归侧每秒轮询 5 个调度器的 HTTP /state，取最先响应的实例作为主视图，
供研判融合根侧健康、交叉确认事件，以及回切时观察原根恢复情况。
调度器全部不可用时不返回陈旧健康，避免误判。
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from src.common.clock import mono_ms, now_ms
from src.common.logging import JsonlLogger
from src.common.nodes import Registry


class SchedulerClient:
    def __init__(self, registry: Registry, config: Any, logger: JsonlLogger):
        self.registry = registry
        self.config = config
        self.logger = logger
        self.poll_s = max(0.2, float(config.get_path("recursive.scheduler_poll_s", 1.0)))
        timeout_s = float(config.get_path("recursive.scheduler_http_timeout_s", 1.0))
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_s))
        # 状态允许短暂缺失，但超过 3 个轮询周期（至少 3s）视为陈旧
        self.stale_ms = int(max(3.0, 3.0 * self.poll_s) * 1000)

        self.states: dict[str, dict] = {}
        self.last_ok_ms: dict[str, int] = {}
        self.response_ms: dict[str, float] = {}
        self.last_error: dict[str, str] = {}
        self.primary: str | None = None
        self.last_poll_ms = 0
        self.poll_ms = 0.0
        self.polls = 0
        self.poll_errors = 0
        self.history: list[dict] = []

        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def start(self) -> None:
        await self.poll_once()
        self._task = asyncio.create_task(self._loop(), name="rec-scheduler-poll")

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.poll_s)
                return
            except asyncio.TimeoutError:
                pass
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_error["_poll"] = repr(exc)
                self.logger.log("scheduler_poll_error", error=repr(exc))

    async def poll_once(self) -> dict:
        started = mono_ms()
        self.polls += 1
        results = await asyncio.gather(
            *(self._fetch(item.key, item.http_url) for item in self.registry.schedulers),
            return_exceptions=True,
        )
        ok = 0
        for scheduler, result in zip(self.registry.schedulers, results):
            if isinstance(result, BaseException):
                self.last_error[scheduler.key] = repr(result)
                self.poll_errors += 1
                continue
            ok += 1
            self.states[scheduler.key] = result
            self.last_ok_ms[scheduler.key] = now_ms()
            self.last_error.pop(scheduler.key, None)

        fresh = self._fresh_keys()
        if fresh:
            self.primary = min(
                fresh,
                key=lambda key: self.response_ms.get(key, 1e9),
            )
        else:
            self.primary = None
        self.poll_ms = float(mono_ms() - started)
        self.last_poll_ms = now_ms()
        summary = {
            "ts_ms": self.last_poll_ms,
            "ok": ok,
            "total": len(self.registry.schedulers),
            "primary": self.primary,
            "poll_ms": round(self.poll_ms, 1),
        }
        self.history.append(summary)
        if len(self.history) > 60:
            del self.history[:-60]
        return summary

    async def _fetch(self, key: str, url: str) -> dict:
        started = mono_ms()
        response = await self.client.get(f"{url}/state")
        response.raise_for_status()
        data = response.json()
        self.response_ms[key] = float(mono_ms() - started)
        return data

    def _fresh_keys(self) -> list[str]:
        now = now_ms()
        return [
            item.key
            for item in self.registry.schedulers
            if item.key in self.states
            and now - self.last_ok_ms.get(item.key, 0) <= self.stale_ms
        ]

    def primary_state(self) -> dict | None:
        if self.primary and self.primary in self.states and self.primary in self._fresh_keys():
            return self.states[self.primary]
        fresh = self._fresh_keys()
        if not fresh:
            return None
        self.primary = fresh[0]
        return self.states[self.primary]

    def root_state(self, root_key: str) -> dict | None:
        """仅在状态新鲜时返回根视图，调度器全故障时返回 None。"""
        state = self.primary_state()
        if state is None:
            return None
        for item in state.get("roots", []) or []:
            if item.get("key") == root_key:
                return item
        return None

    def event_confirmed(self, event_id: int) -> bool:
        state = self.primary_state()
        if state is None:
            return False
        for item in state.get("events", []) or []:
            if int(item.get("event_id", 0)) == int(event_id):
                return bool(item.get("confirmed"))
        return False

    def state(self) -> dict:
        now = now_ms()
        schedulers = []
        for item in self.registry.schedulers:
            seen = self.last_ok_ms.get(item.key, 0)
            schedulers.append(
                {
                    "key": item.key,
                    "url": item.http_url,
                    "alive": bool(seen and now - seen <= self.stale_ms),
                    "age_ms": max(0, now - seen) if seen else None,
                    "response_ms": round(self.response_ms.get(item.key, 0.0), 1),
                    "error": self.last_error.get(item.key),
                    "last_state_ts_ms": int(self.states.get(item.key, {}).get("ts_ms", 0)),
                }
            )
        return {
            "poll_s": self.poll_s,
            "stale_ms": self.stale_ms,
            "polls": self.polls,
            "poll_errors": self.poll_errors,
            "last_poll_ms": self.last_poll_ms,
            "poll_ms": round(self.poll_ms, 2),
            "primary": self.primary,
            "alive": sum(1 for item in schedulers if item["alive"]),
            "schedulers": schedulers,
            "history": self.history[-20:],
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
        await self.client.aclose()
