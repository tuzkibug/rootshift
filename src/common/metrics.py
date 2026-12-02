"""滚动指标：可用率、P95、EWMA 基线、σ 估计、逐秒成功率统计。"""

from __future__ import annotations

import math
import statistics
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Iterable

from .clock import now_ms


def percentile(values: Iterable[float], p: float) -> float:
    """线性插值分位数；空集合返回 0。"""
    data = sorted(float(v) for v in values)
    if not data:
        return 0.0
    if len(data) == 1:
        return data[0]
    rank = (len(data) - 1) * max(0.0, min(1.0, p))
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return data[lo]
    return data[lo] + (data[hi] - data[lo]) * (rank - lo)


@dataclass
class Sample:
    ts_ms: int
    success: bool
    rtt_ms: float
    rcode: int = 0


class RollingWindow:
    """按时间窗口裁剪的请求样本；支持可用率与 P95。"""

    def __init__(self, window_s: float = 10.0):
        self.window_ms = int(window_s * 1000)
        self._samples: Deque[Sample] = deque()

    def add(self, success: bool, rtt_ms: float, rcode: int = 0, ts_ms: int | None = None) -> None:
        self._samples.append(Sample(ts_ms if ts_ms is not None else now_ms(), success, rtt_ms, rcode))
        self._prune()

    def _prune(self) -> None:
        cutoff = now_ms() - self.window_ms
        while self._samples and self._samples[0].ts_ms < cutoff:
            self._samples.popleft()

    def clear(self) -> None:
        self._samples.clear()

    @property
    def count(self) -> int:
        self._prune()
        return len(self._samples)

    @property
    def success_count(self) -> int:
        self._prune()
        return sum(1 for s in self._samples if s.success)

    @property
    def availability(self) -> float:
        total = self.count
        if total == 0:
            return 1.0
        return self.success_count / total

    @property
    def p95(self) -> float:
        self._prune()
        values = [s.rtt_ms for s in self._samples if s.success]
        return percentile(values, 0.95)

    @property
    def mean_rtt(self) -> float:
        self._prune()
        values = [s.rtt_ms for s in self._samples if s.success]
        return statistics.fmean(values) if values else 0.0

    def rcode_counts(self) -> dict[int, int]:
        self._prune()
        counts: dict[int, int] = {}
        for s in self._samples:
            counts[s.rcode] = counts.get(s.rcode, 0) + 1
        return counts


class EWMA:
    """指数加权移动平均：value_t = alpha*x_t + (1-alpha)*value_{t-1}。"""

    def __init__(self, alpha: float = 0.2, initial: float | None = None):
        self.alpha = alpha
        self.value = initial

    def update(self, x: float) -> float:
        if self.value is None:
            self.value = x
        else:
            self.value = self.alpha * x + (1.0 - self.alpha) * self.value
        return self.value


class SigmaTracker:
    """最近 N 个样本的标准差，带最小保护值，避免基线绝对稳定时 σ=0。"""

    def __init__(self, size: int = 10, min_sigma: float = 0.005):
        self.size = size
        self.min_sigma = min_sigma
        self._values: Deque[float] = deque(maxlen=size)

    def update(self, value: float) -> None:
        self._values.append(float(value))

    @property
    def sigma(self) -> float:
        if len(self._values) < 2:
            return self.min_sigma
        return max(self.min_sigma, statistics.pstdev(self._values))

    @property
    def mean(self) -> float:
        return statistics.fmean(self._values) if self._values else 0.0


@dataclass
class SecondStat:
    second: int
    total: int = 0
    success: int = 0
    rtts: list[float] = field(default_factory=list)

    @property
    def availability(self) -> float:
        return 1.0 if self.total == 0 else self.success / self.total

    @property
    def p95(self) -> float:
        return percentile(self.rtts, 0.95)


class SecondBuckets:
    """按自然秒聚合，用于切换期间逐秒成功率与回滚判定。"""

    def __init__(self) -> None:
        self._buckets: dict[int, SecondStat] = {}

    def add(self, success: bool, rtt_ms: float, ts_s: int | None = None) -> None:
        ts_s = ts_s if ts_s is not None else int(now_ms() / 1000)
        bucket = self._buckets.setdefault(ts_s, SecondStat(ts_s))
        bucket.total += 1
        if success:
            bucket.success += 1
            bucket.rtts.append(rtt_ms)

    def pop_before(self, ts_s: int) -> list[SecondStat]:
        ready = [bucket for sec, bucket in sorted(self._buckets.items()) if sec < ts_s]
        for bucket in ready:
            self._buckets.pop(bucket.second, None)
        return ready

    def current(self, ts_s: int | None = None) -> SecondStat:
        ts_s = ts_s if ts_s is not None else int(now_ms() / 1000)
        return self._buckets.get(ts_s, SecondStat(ts_s))
