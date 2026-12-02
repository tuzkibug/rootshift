"""模拟根的故障状态机。

支持：丢包、按源 IP 时延、SERVFAIL、NS/glue/所有权 TXT 篡改、
SOA 序列号停滞、负载上报。所有状态通过控制 API 修改，DNS 热路径只读。
"""

from __future__ import annotations

import random
import time
from collections import deque
from dataclasses import dataclass, field

from .zones import SERIAL_BASE


@dataclass
class FaultState:
    base_delay_ms: int = 0
    base_load: float = 0.15
    drop_prob: float = 0.0
    servfail_prob: float = 0.0
    delay_ms: int = 0
    delay_by_src: dict[str, int] = field(default_factory=dict)
    drop_src: set[str] = field(default_factory=set)
    servfail_src: set[str] = field(default_factory=set)
    corrupt_tlds: set[str] = field(default_factory=set)
    corrupt_records: set[str] = field(default_factory=set)
    serial: int = SERIAL_BASE
    serial_mode: str = "auto"          # auto / stall / fixed
    serial_interval_s: float = 20.0
    last_serial_ts: float = field(default_factory=time.monotonic)
    cpu_load: float = 0.12
    bandwidth_load: float = 0.15
    _query_ts: deque[float] = field(default_factory=deque)
    _qps_peak: int = 0
    served: int = 0
    dropped: int = 0
    servfail: int = 0
    rng: random.Random = field(default_factory=lambda: random.Random(20261110))

    def tick_serial(self) -> None:
        if self.serial_mode == "auto":
            # 用绝对时间锚定序列号：各模拟根即使启动/恢复时刻不同，
            # 同一周期内也会得到相同的序列号，避免基线漂移被误判为发布延迟。
            self.serial = SERIAL_BASE + int(time.time() // self.serial_interval_s)
        else:
            self.last_serial_ts = time.monotonic()

    def note_query(self) -> None:
        now = time.monotonic()
        self._query_ts.append(now)
        cutoff = now - 1.0
        while self._query_ts and self._query_ts[0] < cutoff:
            self._query_ts.popleft()
        self._qps_peak = max(self._qps_peak, len(self._query_ts))

    @property
    def qps(self) -> int:
        return len(self._query_ts)

    def _matches(self, src_ip: str, candidates: set[str]) -> bool:
        if not candidates:
            return True
        return any(src_ip.startswith(prefix) for prefix in candidates)

    def should_drop(self, src_ip: str) -> bool:
        if not self._matches(src_ip, self.drop_src):
            return False
        return self.rng.random() < self.drop_prob

    def should_servfail(self, src_ip: str) -> bool:
        if not self._matches(src_ip, self.servfail_src):
            return False
        return self.rng.random() < self.servfail_prob

    def delay_for(self, src_ip: str) -> int:
        fault_delay = 0
        if self.delay_by_src:
            matches = [
                (len(prefix), ms)
                for prefix, ms in self.delay_by_src.items()
                if src_ip.startswith(prefix)
            ]
            if matches:
                fault_delay = max(matches)[1]
        else:
            fault_delay = max(0, int(self.delay_ms))
        return max(0, int(self.base_delay_ms) + fault_delay)

    def clear(self) -> None:
        self.drop_prob = 0.0
        self.servfail_prob = 0.0
        self.delay_ms = 0
        self.delay_by_src.clear()
        self.drop_src.clear()
        self.servfail_src.clear()
        self.corrupt_tlds.clear()
        self.corrupt_records.clear()
        self.serial_mode = "auto"
        self.last_serial_ts = time.monotonic()
        self.cpu_load = self.base_load
        self.bandwidth_load = self.base_load

    def snapshot(self) -> dict:
        return {
            "base_delay_ms": self.base_delay_ms,
            "base_load": round(self.base_load, 4),
            "drop_prob": round(self.drop_prob, 4),
            "servfail_prob": round(self.servfail_prob, 4),
            "delay_ms": self.delay_ms,
            "delay_by_src": dict(sorted(self.delay_by_src.items())),
            "drop_src": sorted(self.drop_src),
            "servfail_src": sorted(self.servfail_src),
            "corrupt_tlds": sorted(self.corrupt_tlds),
            "corrupt_records": sorted(self.corrupt_records),
            "serial": self.serial,
            "serial_mode": self.serial_mode,
            "cpu_load": round(self.cpu_load, 4),
            "bandwidth_load": round(self.bandwidth_load, 4),
            "qps": self.qps,
            "qps_peak": self._qps_peak,
            "served": self.served,
            "dropped": self.dropped,
            "servfail": self.servfail,
        }
