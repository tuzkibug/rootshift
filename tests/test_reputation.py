"""探针信誉与事件聚合测试。"""

from __future__ import annotations

import pytest

from src.common.reputation import EventAggregator, ReputationStore


def test_reputation_initial_and_updates():
    store = ReputationStore()
    assert store.get(11) == 0.5
    assert store.is_trusted(11)

    assert store.update(11, tp=1) == pytest.approx(0.51)
    assert store.update(11, fp=1) == pytest.approx(0.41)
    assert store.update(11, fp=3) == pytest.approx(0.11)
    assert not store.is_trusted(11)
    assert store.weight(11) == 0.0


def test_reputation_bounds():
    store = ReputationStore()
    assert store.update(12, tp=1000) == 1.0
    assert store.update(13, fp=1000) == 0.0


def test_snapshot_contains_trusted_flag():
    store = ReputationStore()
    store.update(19, tp=1)
    snapshot = store.snapshot()
    assert snapshot[19]["score"] == pytest.approx(0.51)
    assert snapshot[19]["tp"] == 1
    assert snapshot[19]["trusted"] is True


def test_event_aggregator_same_region_count():
    agg = EventAggregator(verify_window_s=20)
    agg.add(event_id=9, root_id=11, probe_id=1, region_id=7)
    agg.add(event_id=9, root_id=11, probe_id=2, region_id=7)
    report = agg.add(event_id=9, root_id=11, probe_id=3, region_id=7)
    assert report.count == 3
    assert agg.same_region_count(9, 7) == 3
    assert agg.max_same_region(9) == 3


def test_event_expiry_returns_unsettled_once():
    agg = EventAggregator(verify_window_s=0.05)
    agg.add(event_id=42, root_id=11, probe_id=1, region_id=1)
    first = agg.expire(now=10**13)
    second = agg.expire(now=10**13)
    assert len(first) == 1
    assert first[0].event_id == 42
    assert second == []


def test_event_expiry_bounds_closed_events_without_resettling():
    """超过保留上限的事件必须同时移出状态表，避免二次结算与内存无界增长。"""
    agg = EventAggregator(verify_window_s=0.05)
    for eid in range(1, 1002):
        agg.add(event_id=eid, root_id=11, probe_id=1, region_id=1)

    first = agg.expire(now=10**13)
    assert len(first) == 1001
    # 只保留最近 1000 个已关闭事件；event_id 为哈希值，不能按大小判断新旧
    assert len(agg._closed) == 1000
    assert len(agg._events) == 1000
    assert agg.get(1) is None  # 最先结算的事件被淘汰

    # 被淘汰事件已不在 _events 中，下一轮不能再次返回
    assert agg.expire(now=10**13) == []
    assert agg.pending() == []
