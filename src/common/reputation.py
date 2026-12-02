"""探针信誉与事件聚合。

信誉公式：Score_new = Score_old + 0.01*TP - 0.1*FP，初始 0.5，<0.2 不可信。
事件聚合用于Ⅱ级判定：同一事件 ID 至少 3 个同区域探针报告。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .clock import now_ms
from .grading import ReportCount


class ReputationStore:
    def __init__(
        self,
        initial: float = 0.5,
        tp_delta: float = 0.01,
        fp_delta: float = 0.1,
        untrusted: float = 0.2,
    ):
        self.initial = initial
        self.tp_delta = tp_delta
        self.fp_delta = fp_delta
        self.untrusted = untrusted
        self._scores: dict[int, float] = {}
        self._tp: dict[int, int] = {}
        self._fp: dict[int, int] = {}

    def get(self, probe_id: int) -> float:
        return self._scores.get(int(probe_id), self.initial)

    def is_trusted(self, probe_id: int) -> bool:
        return self.get(probe_id) >= self.untrusted

    def weight(self, probe_id: int) -> float:
        score = self.get(probe_id)
        return score if score >= self.untrusted else 0.0

    def update(self, probe_id: int, tp: int = 0, fp: int = 0) -> float:
        probe_id = int(probe_id)
        tp, fp = max(0, int(tp)), max(0, int(fp))
        score = self.get(probe_id) + self.tp_delta * tp - self.fp_delta * fp
        score = max(0.0, min(1.0, score))
        self._scores[probe_id] = score
        self._tp[probe_id] = self._tp.get(probe_id, 0) + tp
        self._fp[probe_id] = self._fp.get(probe_id, 0) + fp
        return score

    def snapshot(self) -> dict[int, dict]:
        ids = set(self._scores) | set(self._tp) | set(self._fp)
        return {
            pid: {
                "score": round(self.get(pid), 4),
                "tp": self._tp.get(pid, 0),
                "fp": self._fp.get(pid, 0),
                "trusted": self.is_trusted(pid),
            }
            for pid in sorted(ids)
        }


@dataclass
class _EventState:
    report: ReportCount
    last_ts_ms: int = field(default_factory=now_ms)
    closed: bool = False


class EventAggregator:
    """按 event_id 聚合探针报告，并在验证窗口结束后结算 TP/FP。"""

    def __init__(self, verify_window_s: float = 20.0):
        self.verify_window_ms = int(verify_window_s * 1000)
        self._events: dict[int, _EventState] = {}
        # 按结算顺序保存已关闭事件（dict 保持插入顺序），用于限制保留数量。
        # event_id 是哈希值而非时间戳，不能用 sorted() 判断新旧。
        self._closed: dict[int, None] = {}

    def add(self, event_id: int, root_id: int, probe_id: int, region_id: int) -> ReportCount:
        state = self._events.get(event_id)
        if state is None:
            state = _EventState(report=ReportCount(event_id=event_id, root_id=root_id))
            self._events[event_id] = state
        state.report.add(probe_id, region_id)
        state.last_ts_ms = now_ms()
        return state.report

    def get(self, event_id: int) -> ReportCount | None:
        state = self._events.get(event_id)
        return state.report if state else None

    def count(self, event_id: int) -> int:
        report = self.get(event_id)
        return report.count if report else 0

    def same_region_count(self, event_id: int, region_id: int) -> int:
        report = self.get(event_id)
        if report is None:
            return 0
        return len(report.regions.get(region_id, set()))

    def max_same_region(self, event_id: int) -> int:
        report = self.get(event_id)
        return report.max_same_region() if report else 0

    def confirm(self, event_id: int) -> None:
        state = self._events.get(event_id)
        if state:
            state.report.confirmed = True

    def expire(self, now: int | None = None) -> list[ReportCount]:
        """关闭超过验证窗口且尚未结算的事件，返回需要更新信誉的报告。"""
        now = now if now is not None else now_ms()
        results: list[ReportCount] = []
        for event_id, state in list(self._events.items()):
            if event_id in self._closed:
                continue
            if now - state.last_ts_ms >= self.verify_window_ms:
                self._closed[event_id] = None
                results.append(state.report)
                # 保留最近 1000 个已关闭事件，供看板查询。
                # 淘汰时必须同步删除 _events 中的状态，否则该事件会在
                # 下一轮 expire() 中再次返回，造成 TP/FP 重复结算，
                # 且 _events 会无界增长。
                if len(self._closed) > 1000:
                    oldest = next(iter(self._closed))
                    del self._closed[oldest]
                    self._events.pop(oldest, None)
        return results

    def pending(self) -> list[ReportCount]:
        return [s.report for eid, s in self._events.items() if eid not in self._closed]
