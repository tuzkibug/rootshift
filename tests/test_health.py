"""健康评分、可信根多属性评分与 Sigmoid 切换权重测试。"""

from __future__ import annotations

import math

import pytest

from src.common.health import (
    Candidate,
    normalize_delay,
    normalize_latency,
    recursive_health,
    root_health,
    score_candidates,
    sigmoid_weight,
)


def test_root_health_full_score():
    # 正确率/可用率满分、时延 100ms、发布延迟 0s → 归一化全为 1
    assert root_health(1.0, 1.0, 100.0, 0.0) == pytest.approx(1.0)


def test_root_health_weighted_formula():
    # 0.4*0.5 + 0.3*1.0 + 0.15*1.0 + 0.15*1.0 = 0.8
    assert root_health(0.5, 1.0, 100.0, 0.0) == pytest.approx(0.8)


def test_latency_normalization_bounds():
    assert normalize_latency(50) == 1.0
    assert normalize_latency(100) == 1.0
    assert normalize_latency(1000) == 0.0
    assert normalize_latency(2000) == 0.0
    assert normalize_latency(550) == pytest.approx(0.5)


def test_delay_normalization_bounds():
    assert normalize_delay(0) == 1.0
    assert normalize_delay(60) == 1.0
    assert normalize_delay(3600) == 0.0
    # (3600-1830)/(3600-60) = 0.5
    assert normalize_delay(1830) == pytest.approx(0.5)


def test_recursive_health_formula():
    # 0.6*1.0 + 0.3*(1-0) + 0.1*1.0 = 1.0
    assert recursive_health(1.0, 0.0, 50.0) == pytest.approx(1.0)
    # 0.6*0.8 + 0.3*0.5 + 0.1*0.0 = 0.63
    assert recursive_health(0.8, 0.5, 1000.0) == pytest.approx(0.63)


def test_score_candidates_r_self_0925():
    """复现 S7 决策现场：R_self 得分应为设计示例的 0.925。"""

    candidates = [
        Candidate(root_id=2, key="self", latency_ms=437.0, load=0.3, avail=1.0, cred=1.0),
        Candidate(root_id=3, key="union", latency_ms=448.0, load=0.5, avail=1.0, cred=0.8),
        Candidate(root_id=4, key="intl", latency_ms=519.0, load=0.7, avail=1.0, cred=0.5),
    ]
    ranked = score_candidates(candidates)
    assert [item.key for item in ranked] == ["self", "union", "intl"]
    assert ranked[0].score == pytest.approx(0.925)
    assert ranked[1].score == pytest.approx(0.7913, abs=1e-4)
    assert ranked[2].score == pytest.approx(0.35)


def test_sigmoid_weight_endpoints_and_midpoint():
    """W(0)=0、W(duration)=1、W(t0)=0.5（t0 为 duration 中点时）。"""
    assert sigmoid_weight(0.0, 30.0, 15.0, 0.3) == pytest.approx(0.0)
    assert sigmoid_weight(30.0, 30.0, 15.0, 0.3) == pytest.approx(1.0)
    assert sigmoid_weight(15.0, 30.0, 15.0, 0.3) == pytest.approx(0.5)
    # 端点归一化后中点仍为 0.5（对称 Sigmoid）
    assert sigmoid_weight(5.0, 30.0, 15.0, 0.3) + sigmoid_weight(
        25.0, 30.0, 15.0, 0.3
    ) == pytest.approx(1.0)


def test_sigmoid_weight_uses_t0_not_duration_half():
    """t0 偏离中点时，同一点权重应更高，防止把 t0 误写成 duration/2。"""
    w_t0 = sigmoid_weight(10.0, 30.0, 10.0, 0.3)
    w_if_mid = sigmoid_weight(10.0, 30.0, 15.0, 0.3)
    w_half = sigmoid_weight(15.0, 30.0, 10.0, 0.3)
    # 端点归一化使 W(t0) 略低于 0.5，但必须明显高于 t0=15 时同一点的权重。
    assert w_t0 < 0.5
    assert w_t0 > w_if_mid
    assert w_half > w_t0
    assert math.isclose(sigmoid_weight(0.0, 30.0, 10.0, 0.3), 0.0, abs_tol=1e-12)


def test_sigmoid_weight_monotonic():
    previous = -1.0
    for step in range(0, 31):
        value = sigmoid_weight(float(step), 30.0, 15.0, 0.3)
        assert value >= previous
        previous = value
