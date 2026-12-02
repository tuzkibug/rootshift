"""异常研判：EWMA 基线、σ 偏差、分级、故障类型与事件 ID。

分级口径（Demo）：
- Ⅲ级：Health < 0.6，或相对基线偏差 < -2σ；
- Ⅱ级：单探针偏差 < -1σ，且同一事件在递归侧/调度器侧获得 ≥3 个同区域报告；
- Ⅰ级：单探针偏差 < -0.5σ，尚未形成共识；
- 0 级：正常。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .clock import bucket, now_ms
from .metrics import EWMA, SigmaTracker

FAULT_NONE = 0
FAULT_AVAIL = 1
FAULT_CORRECT = 2
FAULT_LATENCY = 3
FAULT_DELAY = 4
FAULT_HEALTH = 5

FAULT_NAMES = {
    FAULT_NONE: "none",
    FAULT_AVAIL: "avail",
    FAULT_CORRECT: "correct",
    FAULT_LATENCY: "latency",
    FAULT_DELAY: "delay",
    FAULT_HEALTH: "health",
}

FAULT_CODES = {name: code for code, name in FAULT_NAMES.items()}


@dataclass
class GradeResult:
    health: float
    baseline: float
    sigma: float
    deviation: float
    ratio: float
    level: int
    fault_type: int
    event_id: int
    ts_ms: int = field(default_factory=now_ms)

    def as_dict(self) -> dict:
        return {
            "health": round(self.health, 4),
            "baseline": round(self.baseline, 4),
            "sigma": round(self.sigma, 4),
            "deviation": round(self.deviation, 4),
            "ratio": round(self.ratio, 2),
            "level": self.level,
            "fault_type": self.fault_type,
            "event_id": self.event_id,
            "ts_ms": self.ts_ms,
        }


class HealthBaseline:
    """维护单根健康基线，输出偏差与分级结果。"""

    def __init__(
        self,
        alpha: float = 0.2,
        sigma_cycles: int = 10,
        sigma_min: float = 0.005,
        level1_sigma: float = 0.5,
        level2_sigma: float = 1.0,
        level3_sigma: float = 2.0,
        level3_health: float = 0.6,
    ):
        self._ewma = EWMA(alpha=alpha)
        self._sigma = SigmaTracker(size=sigma_cycles, min_sigma=sigma_min)
        self.level1_sigma = level1_sigma
        self.level2_sigma = level2_sigma
        self.level3_sigma = level3_sigma
        self.level3_health = level3_health

    @property
    def baseline(self) -> float:
        return self._ewma.value if self._ewma.value is not None else 0.0

    @property
    def sigma(self) -> float:
        return self._sigma.sigma

    def evaluate(
        self,
        health: float,
        avail: float,
        correct: float,
        p95_ms: float,
        delay_pub_s: float,
        root_num_id: int,
        event_bucket_s: int = 10,
        p95_threshold_ms: float = 1000.0,
        delay_threshold_s: float = 30.0,
    ) -> GradeResult:
        health = max(0.0, min(1.0, health))
        if self._ewma.value is None:
            baseline_before = health
            sigma = self._sigma.sigma
            deviation = 0.0
        else:
            baseline_before = self._ewma.value
            sigma = self._sigma.sigma
            deviation = health - baseline_before

        ratio = deviation / sigma if sigma > 0 else 0.0
        level = self._level(health, deviation, sigma)
        fault = fault_type(avail, correct, p95_ms, delay_pub_s, p95_threshold_ms, delay_threshold_s)
        event = event_id(root_num_id, fault, bucket(event_bucket_s))

        # 先评估、后更新基线，保证偏差使用“上一周期基线”。
        # 异常期（Ⅱ级及以上）冻结基线：持续故障若继续参与 EWMA 与 σ 更新，
        # 会被自适应基线逐步吸收，等级自行回落，导致自动切换永远不触发。
        if level < 2:
            self._ewma.update(health)
            self._sigma.update(health)

        return GradeResult(
            health=health,
            baseline=baseline_before,
            sigma=sigma,
            deviation=deviation,
            ratio=ratio,
            level=level,
            fault_type=fault,
            event_id=event,
        )

    def _level(self, health: float, deviation: float, sigma: float) -> int:
        if health < self.level3_health or deviation < -self.level3_sigma * sigma:
            return 3
        if deviation < -self.level2_sigma * sigma:
            return 2
        if deviation < -self.level1_sigma * sigma:
            return 1
        return 0


def fault_type(
    avail: float,
    correct: float,
    p95_ms: float,
    delay_pub_s: float,
    p95_threshold_ms: float = 1000.0,
    delay_threshold_s: float = 30.0,
) -> int:
    """按主导异常维度生成故障类型；用于事件 ID 与看板展示。"""
    if avail < 0.8:
        return FAULT_AVAIL
    if correct < 0.95:
        return FAULT_CORRECT
    if p95_ms > max(p95_threshold_ms, 200.0):
        return FAULT_LATENCY
    if delay_pub_s > delay_threshold_s:
        return FAULT_DELAY
    return FAULT_HEALTH


def event_id(root_num_id: int, fault_code: int, time_bucket: int, metric_signature: str = "") -> int:
    """事件 ID = SHA256(root||fault||bucket||signature)[:8]。

    同一根、同一类故障、同一 10s 时间桶内的探针会得到相同 ID，
    供调度器统计“同区域同事件”报告数。metric_signature 可选，
    默认只用故障类型，避免不同探针的测量噪声导致事件被拆散。
    """
    raw = f"{root_num_id}|{fault_code}|{time_bucket}|{metric_signature}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")


def event_id_hex(value: int) -> str:
    return f"{value:016x}"


@dataclass
class ReportCount:
    event_id: int
    root_id: int
    probe_ids: set[int] = field(default_factory=set)
    regions: dict[int, set[int]] = field(default_factory=dict)
    first_ts_ms: int = field(default_factory=now_ms)
    confirmed: bool = False

    def add(self, probe_id: int, region_id: int) -> None:
        self.probe_ids.add(probe_id)
        self.regions.setdefault(region_id, set()).add(probe_id)

    @property
    def count(self) -> int:
        return len(self.probe_ids)

    def max_same_region(self) -> int:
        return max((len(v) for v in self.regions.values()), default=0)
