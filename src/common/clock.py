"""统一时钟工具。

Demo 使用真实时间；所有组件以 Unix 毫秒作为跨进程时间基准，
单调时钟用于测量 RTT 与调度间隔，避免系统时间调整造成跳变。
"""

from __future__ import annotations

import time
from datetime import datetime, timezone


def now_ms() -> int:
    """Unix 毫秒时间戳。"""
    return int(time.time() * 1000)


def mono_ms() -> int:
    """单调毫秒，用于测量间隔与超时。"""
    return int(time.monotonic() * 1000)


def iso_now() -> str:
    """UTC ISO8601 时间字符串。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def bucket(seconds: int) -> int:
    """按秒数取时间桶编号，用于事件 ID 与去重。"""
    return now_ms() // max(1, seconds * 1000)


def seconds_since(ts_ms: int) -> float:
    return max(0.0, (now_ms() - ts_ms) / 1000.0)
