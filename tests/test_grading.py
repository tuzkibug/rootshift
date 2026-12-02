"""EWMA 基线冻结、σ 分级与故障类型测试。"""

from __future__ import annotations

import pytest

from src.common.grading import (
    FAULT_AVAIL,
    FAULT_CORRECT,
    FAULT_DELAY,
    FAULT_HEALTH,
    FAULT_LATENCY,
    HealthBaseline,
    event_id,
    fault_type,
)


def _baseline(**kwargs) -> HealthBaseline:
    params = dict(
        alpha=0.2,
        sigma_cycles=10,
        sigma_min=0.02,
        level1_sigma=0.5,
        level2_sigma=1.0,
        level3_sigma=2.0,
        level3_health=0.6,
    )
    params.update(kwargs)
    return HealthBaseline(**params)


def _evaluate(baseline: HealthBaseline, health: float, **overrides):
    params = dict(
        health=health,
        avail=1.0,
        correct=1.0,
        p95_ms=30.0,
        delay_pub_s=0.0,
        root_num_id=11,
        event_bucket_s=10,
        p95_threshold_ms=1000.0,
        delay_threshold_s=30.0,
    )
    params.update(overrides)
    return baseline.evaluate(**params)


def test_normal_cycles_update_baseline():
    baseline = _baseline()
    for _ in range(10):
        result = _evaluate(baseline, 0.99)
        assert result.level == 0
    assert baseline.baseline == pytest.approx(0.99, abs=1e-6)
    assert baseline.sigma == pytest.approx(0.02)  # 常数序列触到 σ 下限


def test_baseline_frozen_during_level3():
    """持续故障必须冻结基线，否则 EWMA 会吸收异常、等级自行回落。"""
    baseline = _baseline()
    for _ in range(10):
        _evaluate(baseline, 0.99)
    frozen = baseline.baseline
    sigma_frozen = baseline.sigma

    levels = []
    for _ in range(12):
        result = _evaluate(baseline, 0.94)
        levels.append(result.level)

    assert levels[0] == 3  # 0.94-0.99=-0.05 < -2*0.02
    assert set(levels) == {3}
    assert baseline.baseline == pytest.approx(frozen)
    assert baseline.sigma == pytest.approx(sigma_frozen)


def test_level3_by_absolute_health():
    baseline = _baseline()
    result = _evaluate(baseline, 0.55)
    assert result.level == 3


def test_sigma_min_sensitivity_documented():
    """Demo 的 σ 下限 0.02：健康 0.959 对基线 1.0 的偏差即触发Ⅲ级。

    这正是 S7 启动期批量超时导致误切换的边界，修复训练突发后不再出现。
    """
    baseline = _baseline()
    _evaluate(baseline, 1.0)
    result = _evaluate(baseline, 0.959)
    assert result.sigma == pytest.approx(0.02)
    assert result.ratio == pytest.approx(-2.05)
    assert result.level == 3


def test_level1_and_level2_thresholds():
    baseline = _baseline()
    _evaluate(baseline, 1.0)
    # -0.6σ → Ⅰ级；-1.2σ → Ⅱ级
    assert _evaluate(baseline, 1.0 - 0.6 * 0.02).level == 1
    assert _evaluate(baseline, 1.0 - 1.2 * 0.02).level == 2


def test_fault_type_priority():
    assert fault_type(0.5, 0.5, 5000, 100) == FAULT_AVAIL
    assert fault_type(1.0, 0.9, 5000, 100) == FAULT_CORRECT
    assert fault_type(1.0, 1.0, 1500, 100) == FAULT_LATENCY
    assert fault_type(1.0, 1.0, 100, 60) == FAULT_DELAY
    assert fault_type(1.0, 1.0, 100, 0) == FAULT_HEALTH


def test_event_id_same_bucket_is_stable():
    first = event_id(11, FAULT_CORRECT, 12345)
    second = event_id(11, FAULT_CORRECT, 12345)
    other_bucket = event_id(11, FAULT_CORRECT, 12346)
    assert first == second
    assert first != other_bucket
