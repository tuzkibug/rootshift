"""滚动指标、EWMA、σ 与逐秒桶测试。"""

from __future__ import annotations

import pytest

from src.common import metrics
from src.common.metrics import (
    EWMA,
    RollingWindow,
    SecondBuckets,
    SigmaTracker,
    percentile,
)


NOW_MS = 1_700_000_000_000


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch):
    monkeypatch.setattr(metrics, "now_ms", lambda: NOW_MS)


def test_percentile_interpolates_linearly():
    values = [10, 20, 30, 40]
    assert percentile(values, 0.5) == pytest.approx(25.0)
    assert percentile(values, 0.95) == pytest.approx(38.5)
    assert percentile([], 0.95) == 0.0
    assert percentile([7], 0.95) == 7.0


def test_percentile_clamps_probability():
    values = [1, 2, 3]
    assert percentile(values, -1) == 1
    assert percentile(values, 2) == 3


def test_rolling_window_availability_and_p95():
    window = RollingWindow(window_s=10)
    for rtt in (10, 20, 30, 40, 100):
        window.add(True, rtt)
    window.add(False, 0, rcode=2)
    assert window.count == 6
    assert window.success_count == 5
    assert window.availability == pytest.approx(5 / 6)
    # P95 只统计成功样本，失败样本不拉高时延
    assert window.p95 == pytest.approx(88.0)


def test_rolling_window_prunes_expired_samples():
    window = RollingWindow(window_s=10)
    window.add(True, 10, ts_ms=NOW_MS - 11_000)
    window.add(True, 20, ts_ms=NOW_MS - 5_000)
    window.add(False, 30, ts_ms=NOW_MS - 1_000)
    assert window.count == 2
    assert window.availability == pytest.approx(0.5)
    assert window.p95 == pytest.approx(20.0)


def test_rolling_window_empty_is_available():
    window = RollingWindow(window_s=10)
    assert window.availability == 1.0
    assert window.p95 == 0.0
    assert window.mean_rtt == 0.0


def test_ewma_alpha_and_initial_value():
    ewma = EWMA(alpha=0.2)
    assert ewma.value is None
    assert ewma.update(0.8) == pytest.approx(0.8)
    assert ewma.update(1.0) == pytest.approx(0.84)
    assert ewma.update(0.6) == pytest.approx(0.792)


def test_sigma_tracker_uses_minimum_until_two_samples():
    tracker = SigmaTracker(size=10, min_sigma=0.02)
    assert tracker.sigma == pytest.approx(0.02)
    tracker.update(1.0)
    assert tracker.sigma == pytest.approx(0.02)
    tracker.update(1.0)
    assert tracker.sigma == pytest.approx(0.02)
    tracker.update(0.9)
    assert tracker.sigma > 0.02
    assert tracker.mean == pytest.approx((1.0 + 1.0 + 0.9) / 3)


def test_sigma_tracker_keeps_latest_n_values():
    tracker = SigmaTracker(size=3, min_sigma=0.001)
    for value in (1.0, 2.0, 3.0, 4.0):
        tracker.update(value)
    assert tracker.mean == pytest.approx(3.0)


def test_second_buckets_aggregate_and_pop_before():
    buckets = SecondBuckets()
    buckets.add(True, 10, ts_s=100)
    buckets.add(False, 20, ts_s=100)
    buckets.add(True, 30, ts_s=101)
    buckets.add(True, 40, ts_s=102)

    current = buckets.current(100)
    assert current.total == 2
    assert current.success == 1
    assert current.availability == pytest.approx(0.5)

    ready = buckets.pop_before(102)
    assert [item.second for item in ready] == [100, 101]
    assert buckets.current(100).total == 0
    assert buckets.current(102).total == 1
