"""可信根候选池。

调度器从探针健康摘要与模拟根控制接口采集四类属性：
- 时延：各探针窗口 P95 的中位数；
- 负载：模拟根上报的 CPU / 带宽负载，取较大者；
- 可用率：各探针窗口可用率的中位数；
- 信誉权重：根类型对应的静态 Cred（自根 1.0 / 联盟 0.8 / 国际 0.5）。

按评分公式 Score = 0.4*Norm_Latency + 0.25*Norm_Load + 0.2*Norm_Avail + 0.15*Cred
排序后返回前 3 个候选。Demo 中 R_self 的期望得分约为 0.925。
"""

from __future__ import annotations

import statistics
from collections import Counter
from dataclasses import dataclass
from typing import Any

from src.common.clock import now_ms
from src.common.health import Candidate as HealthCandidate
from src.common.health import clamp, score_candidates
from src.common.nodes import Registry, RootNode
from src.proto import agent_pb2


@dataclass
class RootView:
    """单个探针对单个根的最新一次健康摘要。"""

    root_id: int
    probe_id: int
    region_id: int
    operator_id: int
    health: float
    avail: float
    correct: float
    p95_ms: float
    delay_pub_s: float
    level: int
    fault_type: int
    event_id: int
    deviation: float
    sigma: float
    ts_ms: int

    def as_dict(self, now: int) -> dict:
        return {
            "root_id": self.root_id,
            "probe_id": self.probe_id,
            "region_id": self.region_id,
            "operator_id": self.operator_id,
            "health": round(self.health, 4),
            "avail": round(self.avail, 4),
            "correct": round(self.correct, 4),
            "p95_ms": round(self.p95_ms, 2),
            "delay_pub_s": round(self.delay_pub_s, 2),
            "level": self.level,
            "fault_type": self.fault_type,
            "event_id": self.event_id,
            "deviation": round(self.deviation, 4),
            "sigma": round(self.sigma, 4),
            "ts_ms": self.ts_ms,
            "age_ms": max(0, now - self.ts_ms),
        }


class TrustedPool:
    """维护候选根视图，并生成可信根查询响应。"""

    def __init__(self, registry: Registry, config: Any):
        self.registry = registry
        self.config = config
        report_interval = float(config.get_path("probe.report_interval_s", 1.0))
        load_poll = float(config.get_path("scheduler.load_poll_s", 1.0))
        # 摘要有效期取 3 个上报周期，至少 5s；标准参数下为 30s
        self.summary_ttl_ms = int(max(5.0, 3.0 * report_interval) * 1000)
        self.load_ttl_ms = int(max(5.0, 3.0 * load_poll) * 1000)
        self.views: dict[int, dict[int, RootView]] = {}
        self.loads: dict[str, dict] = {}
        self.degraded = False
        self.degraded_reason = ""
        self.decision_count = 0
        self.last_decision_ms = 0
        self.last_decision: list[dict] = []

    def update_summary(self, msg: agent_pb2.HealthSummary) -> None:
        ts = now_ms()
        view = RootView(
            root_id=int(msg.root_id),
            probe_id=int(msg.probe_id),
            region_id=int(msg.region_id),
            operator_id=int(msg.operator_id),
            health=clamp(msg.health_milli / 1000.0),
            avail=clamp(msg.avail_milli / 1000.0),
            correct=clamp(msg.correct_milli / 1000.0),
            p95_ms=float(msg.p95_ms),
            delay_pub_s=float(msg.delay_pub_s),
            level=int(msg.level),
            fault_type=int(msg.fault_type),
            event_id=int(msg.event_id),
            deviation=msg.deviation_milli / 1000.0,
            sigma=msg.sigma_milli / 1000.0,
            ts_ms=ts,
        )
        self.views.setdefault(view.root_id, {})[view.probe_id] = view
        self._prune_views(ts)

    def update_load(self, root_key: str, cpu: float, bandwidth: float) -> None:
        cpu = clamp(float(cpu))
        bandwidth = clamp(float(bandwidth))
        self.loads[root_key] = {
            "cpu": cpu,
            "bandwidth": bandwidth,
            "load": max(cpu, bandwidth),
            "ts_ms": now_ms(),
        }

    def _prune_views(self, now: int) -> None:
        # 保留 60s 内的视图用于排障，超出后清理，避免长时间运行内存增长
        for root_id, probes in list(self.views.items()):
            for probe_id, view in list(probes.items()):
                if now - view.ts_ms > 60_000:
                    del probes[probe_id]
            if not probes:
                del self.views[root_id]

    def _fresh(self, root_id: int, now: int) -> list[RootView]:
        return [
            view
            for view in self.views.get(int(root_id), {}).values()
            if now - view.ts_ms <= self.summary_ttl_ms
        ]

    def _load_for(self, root: RootNode, now: int) -> tuple[float, str]:
        item = self.loads.get(root.key)
        if item is not None and now - int(item["ts_ms"]) <= self.load_ttl_ms:
            return float(item["load"]), "reported"
        return float(root.base_load), "base"

    @staticmethod
    def _median(values: list[float], default: float) -> float:
        return statistics.median(values) if values else default

    def candidates(self, now: int | None = None) -> list[HealthCandidate]:
        now = now if now is not None else now_ms()
        items: list[HealthCandidate] = []
        total_fresh = 0
        for root in self.registry.trusted_roots:
            views = self._fresh(root.num_id, now)
            total_fresh += len(views)
            if views:
                avail = self._median([v.avail for v in views], 1.0)
                latency = self._median([v.p95_ms for v in views], float(root.base_latency_ms))
            else:
                # 尚无有效摘要时按根基线属性参与排序，保证启动阶段仍可给出候选
                avail = 1.0
                latency = float(root.base_latency_ms)
            load, _ = self._load_for(root, now)
            items.append(
                HealthCandidate(
                    root_id=root.num_id,
                    key=root.key,
                    latency_ms=latency,
                    load=load,
                    avail=avail,
                    cred=float(root.cred),
                )
            )

        self.degraded = total_fresh == 0
        self.degraded_reason = "无有效探针摘要，使用根基线属性" if self.degraded else ""
        ranked = score_candidates(items)
        self.last_decision_ms = now
        self.last_decision = [item.as_dict() for item in ranked]
        return ranked

    def build_response(
        self,
        epoch: int,
        max_candidates: int = 3,
    ) -> agent_pb2.TrustedResponse:
        ranked = self.candidates()
        self.decision_count += 1
        response = agent_pb2.TrustedResponse(
            epoch=int(epoch),
            degraded=1 if self.degraded else 0,
        )
        for item in ranked[: max(1, int(max_candidates))]:
            response.candidates.add(
                root_id=item.root_id,
                load_milli=int(round(clamp(item.load) * 1000)),
                avail_milli=int(round(clamp(item.avail) * 1000)),
                cred_milli=int(round(clamp(item.cred) * 1000)),
                latency_ms=int(round(max(0.0, item.latency_ms))),
            )
        return response

    def snapshot(self, now: int | None = None) -> dict:
        now = now if now is not None else now_ms()
        ranked = self.candidates(now)
        loads = {}
        for root in self.registry.roots.values():
            load, source = self._load_for(root, now)
            item = self.loads.get(root.key, {})
            loads[root.key] = {
                "cpu": round(float(item.get("cpu", root.base_load)), 4),
                "bandwidth": round(float(item.get("bandwidth", root.base_load)), 4),
                "load": round(load, 4),
                "source": source,
                "age_ms": max(0, now - int(item["ts_ms"])) if item else None,
            }
        return {
            "epoch": int(self.config.get_path("control.epoch", 1)),
            "candidates": [item.as_dict() for item in ranked],
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "decision_count": self.decision_count,
            "last_decision_ms": self.last_decision_ms,
            "loads": loads,
            "summary_ttl_ms": self.summary_ttl_ms,
        }

    def root_states(self, now: int | None = None) -> list[dict]:
        """聚合各根的多探针状态，供调度器 / 看板展示。"""
        now = now if now is not None else now_ms()
        scores = {c.root_id: c for c in self.candidates(now)}
        result: list[dict] = []
        for root in self.registry.roots.values():
            views = self._fresh(root.num_id, now)
            load, load_source = self._load_for(root, now)
            candidate = scores.get(root.num_id)
            if views:
                faults = Counter(v.fault_type for v in views if v.fault_type)
                fault_type = faults.most_common(1)[0][0] if faults else 0
                latest = max(views, key=lambda v: v.ts_ms)
                item = {
                    "health": round(self._median([v.health for v in views], 0.0), 4),
                    "avail": round(self._median([v.avail for v in views], 0.0), 4),
                    "correct": round(self._median([v.correct for v in views], 0.0), 4),
                    "p95_ms": round(self._median([v.p95_ms for v in views], 0.0), 2),
                    "delay_pub_s": round(self._median([v.delay_pub_s for v in views], 0.0), 2),
                    "level": max(v.level for v in views),
                    "fault_type": fault_type,
                    "event_id": latest.event_id,
                    "deviation": round(self._median([v.deviation for v in views], 0.0), 4),
                    "sigma": round(self._median([v.sigma for v in views], 0.0), 4),
                    "probes": len(views),
                    "regions": len({v.region_id for v in views}),
                    "updated_ms": latest.ts_ms,
                    "data": True,
                }
            else:
                item = {
                    "health": None,
                    "avail": None,
                    "correct": None,
                    "p95_ms": None,
                    "delay_pub_s": None,
                    "level": 0,
                    "fault_type": 0,
                    "event_id": 0,
                    "deviation": 0.0,
                    "sigma": 0.0,
                    "probes": 0,
                    "regions": 0,
                    "updated_ms": 0,
                    "data": False,
                }
            item.update(
                {
                    "key": root.key,
                    "num_id": root.num_id,
                    "name": root.name,
                    "ip": root.ip,
                    "type": root.type,
                    "cred": root.cred,
                    "base_latency_ms": root.base_latency_ms,
                    "load": round(load, 4),
                    "load_source": load_source,
                    "score": round(candidate.score, 4) if candidate else 0.0,
                    "trusted": root.type in ("self", "union", "intl"),
                }
            )
            result.append(item)
        result.sort(key=lambda x: (not x["trusted"], -(x["score"] or 0.0), x["num_id"]))
        return result

    def probe_states(self, now: int | None = None) -> list[dict]:
        """展开 (根, 探针) 最新摘要，供看板下钻。"""
        now = now if now is not None else now_ms()
        items: list[dict] = []
        for root_id, probes in self.views.items():
            for view in probes.values():
                if now - view.ts_ms <= self.summary_ttl_ms:
                    entry = view.as_dict(now)
                    entry["root_key"] = (
                        self.registry.root_by_num(root_id).key
                        if self.registry.root_by_num(root_id)
                        else str(root_id)
                    )
                    items.append(entry)
        items.sort(key=lambda x: (x["probe_id"], x["root_id"]))
        return items
