"""健康评分与多属性决策公式。

根健康：
    Health = 0.4*Correct + 0.3*Avail + 0.15*Norm_Latency + 0.15*Norm_Delay

递归侧健康：
    Health_rec = 0.6*Success + 0.3*(1-Fail_Verify) + 0.1*Norm_Latency_rec

可信根评分：
    Score = 0.4*Norm_Latency + 0.25*Norm_Load + 0.2*Norm_Avail + 0.15*Cred
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable


def clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, value))


def normalize_latency(p95_ms: float, good_ms: float = 100.0, bad_ms: float = 1000.0) -> float:
    """时延归一化：≤good 为 1，≥bad 为 0，中间线性。"""
    if bad_ms <= good_ms:
        return 1.0 if p95_ms <= good_ms else 0.0
    if p95_ms <= good_ms:
        return 1.0
    if p95_ms >= bad_ms:
        return 0.0
    return clamp((bad_ms - p95_ms) / (bad_ms - good_ms))


def normalize_delay(delay_s: float, good_s: float = 60.0, bad_s: float = 3600.0) -> float:
    """发布时延归一化：≤good 为 1，≥bad 为 0。"""
    if bad_s <= good_s:
        return 1.0 if delay_s <= good_s else 0.0
    if delay_s <= good_s:
        return 1.0
    if delay_s >= bad_s:
        return 0.0
    return clamp((bad_s - delay_s) / (bad_s - good_s))


def root_health(
    correct: float,
    avail: float,
    p95_ms: float,
    delay_pub_s: float,
    weights: dict[str, float] | None = None,
    latency_norm: dict[str, float] | None = None,
    delay_norm: dict[str, float] | None = None,
) -> float:
    w = weights or {"correct": 0.4, "avail": 0.3, "latency": 0.15, "delay": 0.15}
    ln = latency_norm or {"good_ms": 100, "bad_ms": 1000}
    dn = delay_norm or {"good_s": 60, "bad_s": 3600}
    n_lat = normalize_latency(p95_ms, float(ln["good_ms"]), float(ln["bad_ms"]))
    n_delay = normalize_delay(delay_pub_s, float(dn["good_s"]), float(dn["bad_s"]))
    score = (
        w["correct"] * clamp(correct)
        + w["avail"] * clamp(avail)
        + w["latency"] * n_lat
        + w["delay"] * n_delay
    )
    return clamp(score)


def recursive_health(
    success: float,
    fail_verify: float,
    p95_ms: float,
    latency_norm: dict[str, float] | None = None,
) -> float:
    ln = latency_norm or {"good_ms": 100, "bad_ms": 1000}
    n_lat = normalize_latency(p95_ms, float(ln["good_ms"]), float(ln["bad_ms"]))
    score = 0.6 * clamp(success) + 0.3 * (1.0 - clamp(fail_verify)) + 0.1 * n_lat
    return clamp(score)


def sigmoid_weight(t_s: float, duration_s: float, t0_s: float, k: float) -> float:
    """切换权重：W(t)=1/(1+e^{-k(t-t0)})，并在 [0,duration] 端点归一化。"""

    def raw(t: float) -> float:
        return 1.0 / (1.0 + math.exp(-k * (t - t0_s)))

    r0, r1 = raw(0.0), raw(duration_s)
    if abs(r1 - r0) < 1e-12:
        return 1.0 if t_s >= duration_s / 2 else 0.0
    value = (raw(max(0.0, min(duration_s, t_s))) - r0) / (r1 - r0)
    return clamp(value)


@dataclass
class Candidate:
    """可信根候选项；load/avail/cred 均为 0..1。"""

    root_id: int
    key: str
    latency_ms: float
    load: float = 0.5
    avail: float = 1.0
    cred: float = 0.5
    score: float = 0.0
    norm_latency: float = 0.0
    norm_load: float = 0.0
    norm_avail: float = 0.0

    def as_dict(self) -> dict:
        return {
            "root_id": self.root_id,
            "key": self.key,
            "latency_ms": round(self.latency_ms, 3),
            "load": round(self.load, 4),
            "avail": round(self.avail, 4),
            "cred": round(self.cred, 4),
            "norm_latency": round(self.norm_latency, 4),
            "norm_load": round(self.norm_load, 4),
            "norm_avail": round(self.norm_avail, 4),
            "score": round(self.score, 4),
        }


def _minmax(value: float, lo: float, hi: float, invert: bool = False) -> float:
    if hi - lo < 1e-12:
        return 1.0
    norm = (value - lo) / (hi - lo)
    return 1.0 - norm if invert else norm


def score_candidates(candidates: Iterable[Candidate]) -> list[Candidate]:
    """多属性归一化与加权评分；时延越小越好，负载越小越好，可用率/信誉越大越好。"""
    items = list(candidates)
    if not items:
        return []

    lat_values = [c.latency_ms for c in items]
    avail_values = [c.avail for c in items]
    min_lat, max_lat = min(lat_values), max(lat_values)
    min_avail, max_avail = min(avail_values), max(avail_values)

    for c in items:
        c.norm_latency = _minmax(c.latency_ms, min_lat, max_lat, invert=True)
        c.norm_load = clamp(1.0 - c.load)
        c.norm_avail = _minmax(c.avail, min_avail, max_avail)
        c.score = (
            0.4 * c.norm_latency
            + 0.25 * c.norm_load
            + 0.2 * c.norm_avail
            + 0.15 * clamp(c.cred)
        )

    return sorted(items, key=lambda x: x.score, reverse=True)


def zipf_weights(n: int, s: float = 1.1) -> list[float]:
    """Zipf(s) 概率权重，用于热点域名排名与负载生成。"""
    raw = [1.0 / ((i + 1) ** s) for i in range(n)]
    total = sum(raw) or 1.0
    return [x / total for x in raw]
