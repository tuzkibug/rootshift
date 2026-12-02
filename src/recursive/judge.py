"""递归侧协同研判。

融合：
- 根侧探针汇总健康（来自调度器 HTTP 状态，若可用）；
- 递归侧 Success / Fail_Verify / P95 计算的 Health_rec；
- 两侧的事件 ID 与调度器确认结果。

融合健康用于 EWMA 基线与 σ 偏差定级；Ⅲ级触发切换。
"""

from __future__ import annotations

from typing import Any

from src.common.clock import now_ms
from src.common.grading import FAULT_NAMES, HealthBaseline, event_id_hex
from src.common.health import recursive_health
from src.common.logging import JsonlLogger
from src.common.nodes import RootNode
from src.proto import agent_pb2


class RecursiveJudge:
    def __init__(self, config: Any, logger: JsonlLogger):
        grade = config.get_path("grading", {}) or {}
        latency_norm = config.get_path("health.latency_norm", None)
        self.latency_norm = latency_norm
        self.baseline = HealthBaseline(
            alpha=float(config.get_path("probe.ewma_alpha", 0.2)),
            sigma_cycles=int(config.get_path("probe.sigma_cycles", 10)),
            sigma_min=float(config.get_path("probe.sigma_min", 0.005)),
            level1_sigma=float(grade.get("level1_sigma", 0.5)),
            level2_sigma=float(grade.get("level2_sigma", 1.0)),
            level3_sigma=float(grade.get("level3_sigma", 2.0)),
            level3_health=float(grade.get("level3_health", 0.6)),
        )
        self.event_bucket_s = int(grade.get("event_bucket_s", 10))
        self.p95_threshold_ms = float(config.get_path("probe.p95_threshold_ms", 1000))
        self.verify_events: dict[int, dict] = {}
        self.last_result: dict | None = None
        self.logger = logger

    def on_verify(self, msg: agent_pb2.VerifyResult) -> None:
        event_id = int(msg.event_id)
        self.verify_events[event_id] = {
            "event_id": event_id,
            "event_id_hex": event_id_hex(event_id),
            "root_id": int(msg.root_id),
            "confirmed": bool(msg.confirmed),
            "source": int(msg.source),
            "ts_ms": now_ms(),
        }
        if len(self.verify_events) > 200:
            oldest = sorted(self.verify_events.items(), key=lambda kv: kv[1]["ts_ms"])
            for key, _ in oldest[: len(self.verify_events) - 200]:
                self.verify_events.pop(key, None)

    def evaluate(
        self,
        snapshot: dict,
        root_state: dict | None,
        scheduler_state: dict | None,
        current_root: RootNode,
        cache_hit_rate: float,
        model_level: int = 0,
    ) -> dict:
        success = float(snapshot.get("success", 1.0))
        p95_ms = float(snapshot.get("p95_ms", 0.0))
        fail_verify = float(snapshot.get("fail_verify", 0.0))
        rec_health = recursive_health(success, fail_verify, p95_ms, self.latency_norm)

        root_health: float | None = None
        if root_state and root_state.get("data") and root_state.get("health") is not None:
            root_health = float(root_state["health"])
        fused_health = rec_health if root_health is None else 0.6 * root_health + 0.4 * rec_health

        grade = self.baseline.evaluate(
            health=fused_health,
            avail=success,
            correct=1.0 - fail_verify,
            p95_ms=p95_ms,
            delay_pub_s=0.0,
            root_num_id=current_root.num_id,
            event_bucket_s=self.event_bucket_s,
            p95_threshold_ms=self.p95_threshold_ms,
            delay_threshold_s=float("inf"),
        )

        cross_ok = self._cross_ok(grade.event_id, current_root.num_id, scheduler_state)
        level = grade.level
        force_reason = ""
        if cross_ok and level < 2:
            level = 2
        if fail_verify >= 0.5:
            level = 3
            force_reason = "ownership_fail_verify"
        if int(model_level) > level:
            level = int(model_level)
            force_reason = force_reason or "model"

        result = {
            "ts_ms": now_ms(),
            "root": current_root.key,
            "root_id": current_root.num_id,
            "level": int(level),
            "rule_level": grade.level,
            "model_level": int(model_level),
            "health_rec": round(rec_health, 4),
            "root_health": round(root_health, 4) if root_health is not None else None,
            "fused_health": round(fused_health, 4),
            "baseline": round(grade.baseline, 4),
            "sigma": round(grade.sigma, 4),
            "deviation": round(grade.deviation, 4),
            "ratio": round(grade.ratio, 2),
            "success": round(success, 4),
            "fail_verify": round(fail_verify, 4),
            "p95_ms": round(p95_ms, 2),
            "cache_hit_rate": round(cache_hit_rate, 4),
            "fault_type": grade.fault_type,
            "fault_name": FAULT_NAMES.get(grade.fault_type, "unknown"),
            "event_id": grade.event_id,
            "event_id_hex": event_id_hex(grade.event_id),
            "cross_ok": bool(cross_ok),
            "force_reason": force_reason,
        }
        self.last_result = result
        return result

    def _cross_ok(
        self, event_id: int, root_num_id: int, scheduler_state: dict | None
    ) -> bool:
        verified = self.verify_events.get(int(event_id))
        if verified and verified.get("confirmed"):
            return True
        if not scheduler_state:
            return False
        now = now_ms()
        for event in scheduler_state.get("events", []) or []:
            if int(event.get("root_id", 0)) != int(root_num_id):
                continue
            if not event.get("confirmed"):
                continue
            last_ts = int(event.get("last_ts_ms", 0))
            if last_ts and now - last_ts <= 15_000:
                return True
            if int(event.get("event_id", 0)) == int(event_id):
                return True
        return False

    def state(self) -> dict:
        return self.last_result or {}
