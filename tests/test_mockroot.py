"""模拟根故障状态机：序列号绝对锚定、时延与丢包匹配。"""

from __future__ import annotations

from src.mockroot import faults
from src.mockroot.faults import FaultState
from src.mockroot.zones import SERIAL_BASE


def test_serial_absolute_time_anchor(monkeypatch):
    """同一时刻各根序列号一致，避免启动时刻不同造成基线漂移。"""
    monkeypatch.setattr(faults.time, "time", lambda: 10_000.0)
    state = FaultState(serial_interval_s=45.0)
    state.tick_serial()
    assert state.serial == SERIAL_BASE + int(10_000.0 // 45.0)


def test_serial_stall_freezes_value(monkeypatch):
    clock = {"now": 10_000.0}
    monkeypatch.setattr(faults.time, "time", lambda: clock["now"])
    state = FaultState(serial_interval_s=45.0)
    state.tick_serial()
    frozen = state.serial
    state.serial_mode = "stall"
    clock["now"] += 60.0
    state.tick_serial()
    assert state.serial == frozen


def test_delay_matches_source_prefix():
    state = FaultState(base_delay_ms=5)
    state.delay_by_src = {"127.0.0.3": 200, "127.0.0": 50}
    assert state.delay_for("127.0.0.31") == 205  # 最长前缀优先
    assert state.delay_for("127.0.0.51") == 55
    assert state.delay_for("10.0.0.1") == 5


def test_drop_probability_and_source_filter():
    state = FaultState(drop_prob=1.0, drop_src={"127.0.0.3"})
    assert state.should_drop("127.0.0.31")
    assert not state.should_drop("127.0.0.51")
    state.drop_prob = 0.0
    assert not state.should_drop("127.0.0.31")


def test_clear_restores_normal():
    state = FaultState()
    state.drop_prob = 1.0
    state.corrupt_tlds.add("test")
    state.serial_mode = "stall"
    state.clear()
    assert state.drop_prob == 0.0
    assert not state.corrupt_tlds
    assert state.serial_mode == "auto"


def test_ownership_txt_roundtrip():
    """verify_owner 依赖 dnslib TXT rdata 的 data 字段；锁定解析口径。"""
    from src.mockroot.zones import ownership_txt_rr, owner_text

    rr = ownership_txt_rr("test", 2026111000)
    chunks = getattr(rr.rdata, "data", None) or getattr(
        rr.rdata, "strings", None
    ) or []
    text = b"".join(chunks).decode("utf-8")
    assert text == owner_text("test", 2026111000)
    assert text.startswith("owner=test-registry;")
    assert owner_text("test", 1, corrupt=True).startswith("owner=corrupt-test;")
