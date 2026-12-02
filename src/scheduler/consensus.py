"""事件共识与探针信誉结算。

- 探针Ⅱ级及以上报告按 event_id 聚合；
- 同一事件同一区域达到 3 个探针报告时，调度器标记确认并通知递归侧；
- 验证窗口结束后结算：确认事件记 TP，未确认事件记 FP；
- 信誉更新公式由 ReputationStore 实现：+0.01*TP - 0.1*FP，<0.2 不可信。
"""

from __future__ import annotations

from typing import Any, Callable

from src.common.clock import now_ms
from src.common.grading import ReportCount, event_id_hex
from src.common.logging import JsonlLogger
from src.common.reputation import EventAggregator, ReputationStore
from src.proto import agent_pb2

SendVerify = Callable[[int, int, bool, int], None]
SendReputation = Callable[[int, int, int, float], None]


class ConsensusManager:
    def __init__(
        self,
        config: Any,
        reputation: ReputationStore,
        send_verify: SendVerify,
        send_reputation: SendReputation,
        logger: JsonlLogger,
    ):
        self.min_reports = int(config.get_path("grading.level2_min_reports", 3))
        self.events = EventAggregator(
            verify_window_s=float(config.get_path("grading.verify_window_s", 20))
        )
        self.reputation = reputation
        self.send_verify = send_verify
        self.send_reputation = send_reputation
        self.logger = logger
        self.max_events = int(config.get_path("scheduler.max_events", 200))
        # 调度器刚启动时各探针尚未形成一致视图，先就绪探针报告的孤立事件
        # 会被结算为 FP，可能把正常探针信誉误扣到不可信阈值以下。启动宽限
        # 内的未确认事件只归档、不扣分。
        self.settle_grace_ms = int(
            float(config.get_path("reputation.settle_grace_s", 0.0)) * 1000
        )
        self.started_ms = now_ms()
        self.probe_addrs: dict[int, tuple[str, int]] = {}
        self.history: dict[int, dict] = {}
        # 使用 dict 作为有序集合（插入顺序即确认顺序），并限制保留量。
        # 若无限增长，长时间运行会持续占用内存；event_id 是哈希值，
        # 不能按数值大小判断新旧，只能按插入顺序淘汰。
        self.confirmed_events: dict[int, None] = {}
        self.verify_results: dict[int, dict] = {}
        self.max_tracked_events = max(1000, self.max_events)
        self.stats = {
            "reports": 0,
            "events": 0,
            "confirmed": 0,
            "settled": 0,
            "tp_updates": 0,
            "fp_updates": 0,
        }

    def register(
        self,
        level: int,
        event_id: int,
        root_id: int,
        probe_id: int,
        region_id: int,
        addr: tuple[str, int] | None = None,
    ) -> ReportCount | None:
        """登记一次探针报告；Ⅱ级及以上才进入事件聚合。"""
        probe_id = int(probe_id)
        if addr is not None:
            self.probe_addrs[probe_id] = (addr[0], int(addr[1]))
        if int(level) < 2 or int(event_id) == 0:
            return None

        event_id = int(event_id)
        existing = self.events.get(event_id)
        is_new_report = existing is None or probe_id not in existing.probe_ids
        report = self.events.add(event_id, int(root_id), probe_id, int(region_id))
        now = now_ms()

        entry = self.history.get(event_id)
        if entry is None:
            entry = {
                "event_id": event_id,
                "event_id_hex": event_id_hex(event_id),
                "root_id": int(root_id),
                "count": 0,
                "same_region": 0,
                "regions": {},
                "probes": [],
                "confirmed": False,
                "settled": False,
                "tp": 0,
                "fp": 0,
                "first_ts_ms": report.first_ts_ms,
                "last_ts_ms": now,
            }
            self.history[event_id] = entry
            self.stats["events"] += 1
        entry.update(
            {
                "count": report.count,
                "same_region": report.max_same_region(),
                "regions": {rid: len(ids) for rid, ids in sorted(report.regions.items())},
                "probes": sorted(report.probe_ids),
                "last_ts_ms": now,
            }
        )
        if is_new_report:
            self.stats["reports"] += 1

        if (
            report.max_same_region() >= self.min_reports
            and event_id not in self.confirmed_events
        ):
            self._remember_confirmed(event_id)
            self.events.confirm(event_id)
            entry["confirmed"] = True
            self.stats["confirmed"] += 1
            self.send_verify(event_id, int(root_id), True, 3)
            self.logger.log(
                "event_confirmed",
                event_id=event_id_hex(event_id),
                root_id=int(root_id),
                count=report.count,
                same_region=report.max_same_region(),
                regions={str(k): len(v) for k, v in report.regions.items()},
            )

        self._trim_history()
        return report

    def on_verify(self, msg: agent_pb2.VerifyResult) -> None:
        """接收递归侧交叉验证结果。"""
        event_id = int(msg.event_id)
        item = {
            "event_id": event_id,
            "event_id_hex": event_id_hex(event_id),
            "root_id": int(msg.root_id),
            "confirmed": bool(msg.confirmed),
            "source": int(msg.source),
            "ts_ms": now_ms(),
        }
        self.verify_results[event_id] = item
        if len(self.verify_results) > self.max_tracked_events:
            # 按插入顺序淘汰最旧的交叉验证结果，避免长期运行内存无界增长。
            self.verify_results.pop(next(iter(self.verify_results)), None)
        if not msg.confirmed:
            return
        self.events.confirm(event_id)
        entry = self.history.get(event_id)
        if entry is not None:
            entry["confirmed"] = True
            entry["verify_source"] = int(msg.source)
        if event_id not in self.confirmed_events:
            self._remember_confirmed(event_id)
            self.stats["confirmed"] += 1

    def _remember_confirmed(self, event_id: int) -> None:
        self.confirmed_events[event_id] = None
        if len(self.confirmed_events) > self.max_tracked_events:
            self.confirmed_events.pop(next(iter(self.confirmed_events)), None)

    def tick(self) -> None:
        """结算过期事件，并向报告探针下发信誉更新。"""
        now = now_ms()
        for report in self.events.expire():
            confirmed = bool(report.confirmed)
            if (
                not confirmed
                and self.settle_grace_ms > 0
                and now - self.started_ms < self.settle_grace_ms
            ):
                entry = self.history.get(report.event_id)
                if entry is not None:
                    entry.update(
                        {
                            "settled": True,
                            "settled_ms": now,
                            "tp": 0,
                            "fp": 0,
                            "confirmed": False,
                            "grace": True,
                        }
                    )
                self.logger.log(
                    "event_settle_grace",
                    event_id=event_id_hex(report.event_id),
                    root_id=report.root_id,
                    reporters=len(report.probe_ids),
                )
                continue
            tp, fp = (1, 0) if confirmed else (0, 1)
            for probe_id in sorted(report.probe_ids):
                score = self.reputation.update(probe_id, tp=tp, fp=fp)
                self.send_reputation(probe_id, tp, fp, score)
                self.logger.log(
                    "reputation_settled",
                    probe_id=probe_id,
                    event_id=event_id_hex(report.event_id),
                    root_id=report.root_id,
                    confirmed=confirmed,
                    tp=tp,
                    fp=fp,
                    score=round(score, 4),
                )
            self.stats["settled"] += 1
            key = "tp_updates" if confirmed else "fp_updates"
            self.stats[key] += len(report.probe_ids)
            entry = self.history.get(report.event_id)
            if entry is not None:
                entry.update(
                    {
                        "settled": True,
                        "settled_ms": now_ms(),
                        "tp": tp,
                        "fp": fp,
                        "confirmed": confirmed,
                    }
                )
            self.logger.log(
                "event_settled",
                event_id=event_id_hex(report.event_id),
                root_id=report.root_id,
                confirmed=confirmed,
                reporters=len(report.probe_ids),
            )

    def event_list(self) -> list[dict]:
        items = sorted(
            self.history.values(), key=lambda x: x.get("last_ts_ms", 0), reverse=True
        )
        return items[:50]

    def _trim_history(self) -> None:
        if len(self.history) <= self.max_events:
            return
        ordered = sorted(self.history.items(), key=lambda kv: kv[1].get("last_ts_ms", 0))
        for event_id, _ in ordered[: len(self.history) - self.max_events]:
            self.history.pop(event_id, None)
