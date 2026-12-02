"""可信根决策：向 5 个调度器请求候选列表，全部失败时本地降级。

决策来源优先级：
1. 调度器 UDP 响应（300ms 超时，逐实例尝试）；
2. 最近一次成功响应的缓存（300s 内）；
3. 本地默认优先级 [self, union, intl] + 现场时延测量。
"""

from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncquery
import dns.message

from src.common.clock import mono_ms, now_ms
from src.common.crypto import ControlCrypto
from src.common.health import Candidate as HealthCandidate
from src.common.health import score_candidates
from src.common.logging import JsonlLogger
from src.common.nodes import RecursiveNode, Registry, RootNode
from src.common.transport import UdpEndpoint
from src.proto import agent_pb2


class TrustedDecisionClient:
    def __init__(
        self,
        recursive: RecursiveNode,
        registry: Registry,
        config: Any,
        crypto: ControlCrypto,
        endpoint: UdpEndpoint,
        logger: JsonlLogger,
    ):
        self.recursive = recursive
        self.registry = registry
        self.config = config
        self.crypto = crypto
        self.endpoint = endpoint
        self.logger = logger
        self.timeout_s = float(config.get_path("recursive.decision_timeout_ms", 300)) / 1000.0
        self.cache_ttl_ms = 300_000
        self.cached_candidates: list[dict] = []
        self.cached_ts_ms = 0
        self.last: dict | None = None
        self.history: list[dict] = []
        self.request_count = 0
        self.scheduler_ok = 0
        self.scheduler_fail = 0
        self.cache_hits = 0
        self.local_fallbacks = 0

    async def decide(
        self,
        current_root: RootNode,
        level: int,
        event_id: int,
    ) -> dict:
        started = mono_ms()
        request = agent_pb2.TrustedRequest(
            rec_id=self.recursive.num_id,
            root_id=current_root.num_id,
            level=int(level),
            event_id=int(event_id),
        )
        payload = request.SerializeToString(deterministic=True)
        raw: list[dict] = []
        source = ""
        degraded = False
        scheduler_epoch = 0

        # 5 个调度器并行询问，任一有效响应即可；全部故障时总耗时约一个超时窗口，
        # 避免串行 5×300ms×2 次重试导致侧降级超过 1s。
        tasks = [
            asyncio.create_task(self._ask_scheduler(scheduler, payload))
            for scheduler in self.registry.schedulers
        ]
        try:
            for completed in asyncio.as_completed(tasks):
                result = await completed
                if result is None:
                    continue
                raw, degraded, scheduler_epoch, source = result
                self.scheduler_ok += 1
                self.cached_candidates = raw
                self.cached_ts_ms = now_ms()
                break
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        cache_age_s = (
            (now_ms() - self.cached_ts_ms) / 1000.0 if self.cached_ts_ms else None
        )
        if not raw:
            if self.cached_candidates and cache_age_s is not None and cache_age_s * 1000 <= self.cache_ttl_ms:
                raw = list(self.cached_candidates)
                source = "cache"
                degraded = True
                self.cache_hits += 1
            else:
                raw = await self._local_candidates()
                source = "local"
                degraded = True
                self.local_fallbacks += 1

        ranked = score_candidates(self._to_candidates(raw))
        target = next(
            (item for item in ranked if item.root_id != current_root.num_id),
            None,
        )
        decision = {
            "ts_ms": now_ms(),
            "current_root": current_root.key,
            "current_root_id": current_root.num_id,
            "target": target.key if target else None,
            "target_id": target.root_id if target else None,
            "source": source,
            "degraded": bool(degraded),
            "scheduler_epoch": scheduler_epoch,
            "request_ms": round(float(mono_ms() - started), 1),
            "cache_age_s": round(cache_age_s, 1) if cache_age_s is not None else None,
            "level": int(level),
            "event_id": int(event_id),
            "candidates": [item.as_dict() for item in ranked],
        }
        self.last = decision
        self.history.append(decision)
        if len(self.history) > 50:
            del self.history[:-50]
        self.logger.log(
            "decision",
            current_root=current_root.key,
            target=decision["target"],
            source=source,
            degraded=degraded,
            request_ms=decision["request_ms"],
            candidates=[c["key"] for c in decision["candidates"]],
        )
        return decision

    async def _ask_scheduler(
        self, scheduler, payload: bytes
    ) -> tuple[list[dict], bool, int, str] | None:
        """向单个调度器发送可信根请求；失败返回 None。"""
        self.request_count += 1
        env = self.crypto.make_envelope(
            agent_pb2.MSG_TRUSTED_REQ,
            self.recursive.num_id,
            payload,
        )
        try:
            response_env = await self.endpoint.request(
                env,
                scheduler.udp_addr,
                agent_pb2.MSG_TRUSTED_RESP,
                timeout_s=self.timeout_s,
                retries=1,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # 单个实例异常不影响其他并行请求
            self.scheduler_fail += 1
            self.logger.log(
                "decision_scheduler_error",
                scheduler=scheduler.key,
                error=repr(exc),
            )
            return None
        if response_env is None:
            self.scheduler_fail += 1
            return None
        response = agent_pb2.TrustedResponse()
        try:
            response.ParseFromString(response_env.payload)
        except Exception:
            self.scheduler_fail += 1
            return None
        raw = self._raw_from_response(response)
        if not raw:
            self.scheduler_fail += 1
            return None
        # 并发请求下响应可能由任意一个实例返回，用 envelope.node_id 校正来源。
        source_key = scheduler.key
        responder = self.registry.scheduler_by_num(int(response_env.node_id))
        if responder is not None:
            source_key = responder.key
        return raw, bool(response.degraded), int(response.epoch), f"scheduler:{source_key}"

    def _raw_from_response(self, response: agent_pb2.TrustedResponse) -> list[dict]:
        items: list[dict] = []
        for candidate in response.candidates:
            root = self.registry.root_by_num(candidate.root_id)
            if root is None:
                continue
            items.append(
                {
                    "root_id": int(candidate.root_id),
                    "key": root.key,
                    "latency_ms": float(candidate.latency_ms),
                    "load": candidate.load_milli / 1000.0,
                    "avail": candidate.avail_milli / 1000.0,
                    "cred": candidate.cred_milli / 1000.0,
                }
            )
        return items

    @staticmethod
    def _to_candidates(raw: list[dict]) -> list[HealthCandidate]:
        return [
            HealthCandidate(
                root_id=int(item["root_id"]),
                key=str(item["key"]),
                latency_ms=float(item["latency_ms"]),
                load=float(item["load"]),
                avail=float(item["avail"]),
                cred=float(item["cred"]),
            )
            for item in raw
        ]

    async def _local_candidates(self) -> list[dict]:
        priority = list(
            self.config.get_path(
                "recursive.default_priority", ["self", "union", "intl"]
            )
        )
        roots = [self.registry.roots[key] for key in priority if key in self.registry.roots]
        latencies = await asyncio.gather(*(self._measure(root) for root in roots))
        items: list[dict] = []
        for root, rtt in zip(roots, latencies):
            healthy = rtt < 999.0
            items.append(
                {
                    "root_id": root.num_id,
                    "key": root.key,
                    "latency_ms": round(float(rtt), 2),
                    "load": root.base_load,
                    "avail": 1.0 if healthy else 0.0,
                    "cred": root.cred,
                }
            )
        return items

    async def _measure(self, root: RootNode) -> float:
        try:
            query = dns.message.make_query(".", "SOA")
            started = mono_ms()
            await dns.asyncquery.udp(
                query,
                root.ip,
                timeout=0.2,
                port=root.dns_port,
                source=self.recursive.ip,
            )
            return float(mono_ms() - started)
        except asyncio.CancelledError:
            raise
        except Exception:
            return 1000.0

    def state(self) -> dict:
        return {
            "last": self.last,
            "cached_candidates": self.cached_candidates,
            "cached_age_s": round((now_ms() - self.cached_ts_ms) / 1000.0, 1)
            if self.cached_ts_ms
            else None,
            "timeout_ms": int(self.timeout_s * 1000),
            "request_count": self.request_count,
            "scheduler_ok": self.scheduler_ok,
            "scheduler_fail": self.scheduler_fail,
            "cache_hits": self.cache_hits,
            "local_fallbacks": self.local_fallbacks,
            "history": self.history[-20:],
        }
