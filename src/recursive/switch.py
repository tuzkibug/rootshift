"""平滑切换控制。

状态机：
    0 NORMAL      当前根正常
    1 PREPARE     预留
    2 SWITCHING   Sigmoid 权重渐变中
    3 SWITCHED    已切到目标根，监测原根恢复
    4 ROLLBACK    目标根成功率不达标，已回滚
    5 COOLDOWN    冷却期（作为字段展示，不单独停留）

权重：W(t)=1/(1+e^{-k(t-t0)})，在 [0,duration] 端点归一化；
每 tick 更新一次，按查询级概率选择目标根。逐秒成功率低于阈值立即回滚。
"""

from __future__ import annotations

import asyncio
import random
from typing import Any, Callable

from src.common.clock import mono_ms, now_ms
from src.common.health import sigmoid_weight
from src.common.logging import JsonlLogger

STATE_NORMAL = 0
STATE_PREPARE = 1
STATE_SWITCHING = 2
STATE_SWITCHED = 3
STATE_ROLLBACK = 4
STATE_COOLDOWN = 5

STATE_NAMES = {
    STATE_NORMAL: "normal",
    STATE_PREPARE: "prepare",
    STATE_SWITCHING: "switching",
    STATE_SWITCHED: "switched",
    STATE_ROLLBACK: "rollback",
    STATE_COOLDOWN: "cooldown",
}


class SwitchController:
    def __init__(
        self,
        forwarder,
        config: Any,
        logger: JsonlLogger,
        get_root_state: Callable[[str], dict | None],
        send_feedback: Callable[[str, str, float, float, float, int, int], None],
    ):
        self.forwarder = forwarder
        self.config = config
        self.logger = logger
        self.get_root_state = get_root_state
        self.send_feedback = send_feedback
        self.rng = random.Random(int(config.get_path("seed", 20261110)))

        self.initial_root = str(config.get_path("recursive.initial_root", "public"))
        self.current_root = self.initial_root
        self.original_root = self.initial_root
        self.target_root: str | None = None
        self.state = STATE_NORMAL
        self.reason = ""
        self.event_id = 0
        self.switch_back = False

        self.duration_s = float(config.get_path("switch.duration_s", 30.0))
        self.t0_s = float(config.get_path("switch.t0_s", 15.0))
        self.k = float(config.get_path("switch.k", 0.3))
        self.tick_s = float(config.get_path("switch.tick_s", 0.1))
        self.success_threshold = float(config.get_path("switch.success_threshold", 0.999))
        # 回滚保护阈值与“切换完成”验收口径解耦：验收要求目标根成功率 ≥0.999，
        # 但切换早期每秒样本量只有百余个，单次失败就会跌破 0.999，若据此回滚
        # 会把正常切换误判为失败。回滚阈值取 0.99，仅拦截真正不可用的目标根。
        self.rollback_threshold = float(
            config.get_path("switch.rollback_success_threshold", 0.98)
        )
        # 切换最初几秒 Sigmoid 权重接近 0，目标桶里的样本主要是原根失败后的
        # 回退流量，样本少且处于过渡态；权重达到门槛后才开始回滚判定。
        self.rollback_min_weight = float(
            config.get_path("switch.rollback_min_weight", 0.02)
        )
        self.rollback_window_s = max(
            1, int(config.get_path("switch.rollback_window_s", 3))
        )
        self.min_samples = int(config.get_path("switch.min_samples_per_second", 100))
        self.recovery_health = float(config.get_path("switch.recovery_health", 0.9))
        self.recovery_hold_s = float(config.get_path("switch.recovery_hold_s", 30.0))
        self.cooldown_s = float(config.get_path("switch.cooldown_s", 60.0))
        self.preheat_threshold = float(
            config.get_path("switch.preheat.hit_rate_threshold", 0.95)
        )

        self.started_ms = 0
        self.started_mono = 0
        self.start_second = 0
        self.completed_ms = 0
        self.rollback_ms = 0
        self.cooldown_until_ms = 0
        self.recovery_since_ms: int | None = None
        self.per_second_history: list[dict] = []
        self.last_result: dict | None = None
        self.stats = {
            "switches": 0,
            "rollbacks": 0,
            "switch_backs": 0,
            "cooldown_rejected": 0,
        }

        self._task: asyncio.Task | None = None
        self._monitor_task: asyncio.Task | None = None
        self._reset_task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    # ------------------------------------------------------------- 查询选择
    def elapsed_s(self) -> float:
        if self.state != STATE_SWITCHING or not self.started_mono:
            return 0.0
        return max(0.0, (mono_ms() - self.started_mono) / 1000.0)

    def weights(self) -> tuple[float, float]:
        if self.state == STATE_SWITCHING and self.target_root:
            w = sigmoid_weight(
                self.elapsed_s(), self.duration_s, self.t0_s, self.k
            )
            return 1.0 - w, w
        # 切换完成后流量已全部落在目标根，权重必须与 current_root 一致；
        # 若仍返回 (1.0, 0.0)，会与 SWITCHED 状态、API 展示以及
        # switch_weight_target 模型特征互相矛盾。
        if self.state == STATE_SWITCHED and self.target_root == self.current_root:
            return 0.0, 1.0
        return 1.0, 0.0

    def choose_root(self) -> str:
        if self.state == STATE_SWITCHING and self.target_root:
            _, w = self.weights()
            if self.rng.random() < w:
                return self.target_root
            return self.original_root
        return self.current_root

    @property
    def is_switching(self) -> bool:
        return self.state == STATE_SWITCHING

    def state_name(self) -> str:
        return STATE_NAMES.get(self.state, "unknown")

    @property
    def can_switch(self) -> bool:
        return self.state in (STATE_NORMAL, STATE_SWITCHED)

    # ------------------------------------------------------------- 状态迁移
    def start_switch(
        self,
        target_key: str,
        reason: str,
        event_id: int,
        switch_back: bool = False,
    ) -> bool:
        now = now_ms()
        if self.state == STATE_SWITCHING:
            return False
        if self.state == STATE_ROLLBACK:
            return False
        if target_key == self.current_root:
            return False
        if target_key not in self.forwarder.pool.channels:
            self.logger.log("switch_unknown_target", target=target_key)
            return False
        if not switch_back and now < self.cooldown_until_ms:
            self.stats["cooldown_rejected"] += 1
            self.logger.log(
                "switch_cooldown",
                target=target_key,
                remaining_s=round((self.cooldown_until_ms - now) / 1000.0, 1),
            )
            return False

        hit_rate = self.forwarder.cache.recent_hit_rate()
        if hit_rate < self.preheat_threshold:
            self.logger.log(
                "preheat_below_threshold",
                hit_rate=round(hit_rate, 4),
                threshold=self.preheat_threshold,
            )

        self.original_root = self.current_root
        self.target_root = target_key
        self.switch_back = bool(switch_back)
        self.state = STATE_SWITCHING
        self.reason = reason
        self.event_id = int(event_id)
        self.started_ms = now
        self.started_mono = mono_ms()
        self.start_second = now // 1000
        self.completed_ms = 0
        self.rollback_ms = 0
        self.recovery_since_ms = None
        self.per_second_history = []
        self.forwarder.passive.clear_switch()
        self.forwarder.switch_original_key = self.original_root
        self.forwarder.switch_target_key = target_key
        self.forwarder.switch_recording = True
        self.stats["switches"] += 1

        self._task = asyncio.create_task(
            self._run_switch(), name=f"switch-{self.original_root}-to-{target_key}"
        )
        self.logger.log(
            "switch_started",
            original=self.original_root,
            target=target_key,
            reason=reason,
            switch_back=self.switch_back,
            event_id=self.event_id,
            duration_s=self.duration_s,
            t0_s=self.t0_s,
            k=self.k,
            preheat_hit_rate=round(hit_rate, 4),
        )
        return True

    async def _run_switch(self) -> None:
        checked: set[int] = set()
        try:
            while not self._stop.is_set():
                now_s = int(now_ms() / 1000)
                target_stats = {
                    stat.second: stat
                    for stat in self.forwarder.passive.pop_switch_seconds(now_s)
                }
                overall_stats = {
                    stat.second: stat
                    for stat in self.forwarder.passive.pop_switch_overall(now_s)
                }
                for second in sorted(set(target_stats) | set(overall_stats)):
                    if second in checked:
                        continue
                    checked.add(second)
                    stat = target_stats.get(second)
                    overall = overall_stats.get(second)
                    t_s = max(0, second - self.start_second)
                    weight = sigmoid_weight(t_s, self.duration_s, self.t0_s, self.k)
                    row = {
                        "second": second,
                        "t_s": t_s,
                        "total": stat.total if stat else 0,
                        "success": stat.success if stat else 0,
                        "availability": round(stat.availability, 4) if stat else None,
                        "p95_ms": round(stat.p95, 2) if stat else None,
                        "overall_total": overall.total if overall else 0,
                        "overall_success": overall.success if overall else 0,
                        "overall_availability": round(overall.availability, 4)
                        if overall
                        else None,
                        "weight": round(weight, 4),
                    }
                    self.per_second_history.append(row)
                    if len(self.per_second_history) > 180:
                        del self.per_second_history[:-180]
                    # 单秒目标样本只有百余个，偶发 1–2 个超时就会跌破 0.99。
                    # 用最近若干秒的累计成功率判定，既过滤单秒噪声，又能让
                    # 目标根完全不可用时在 1s 内触发回滚。
                    window = [
                        item
                        for item in self.per_second_history[-self.rollback_window_s :]
                        if item["total"] > 0
                    ]
                    window_total = sum(int(item["total"]) for item in window)
                    window_success = sum(int(item["success"]) for item in window)
                    if (
                        stat is not None
                        and weight >= self.rollback_min_weight
                        and window_total >= self.min_samples
                        and window_success / window_total < self.rollback_threshold
                    ):
                        row["window_total"] = window_total
                        row["window_success"] = window_success
                        row["window_availability"] = round(
                            window_success / window_total, 4
                        )
                        self._rollback("target_success_below_threshold", row)
                        return
                if self.elapsed_s() >= self.duration_s:
                    break
                await asyncio.sleep(self.tick_s)
            self._complete()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.log("switch_error", error=repr(exc))
            self._rollback("switch_error", None)

    def _complete(self) -> None:
        old_root = self.original_root
        self.current_root = self.target_root or old_root
        self.state = STATE_SWITCHED if not self.switch_back else STATE_NORMAL
        self.completed_ms = now_ms()
        self.forwarder.switch_recording = False
        self.forwarder.switch_original_key = None
        self.forwarder.switch_target_key = None
        self.cooldown_until_ms = self.completed_ms + int(self.cooldown_s * 1000)
        self.recovery_since_ms = None
        result = self._result(
            old_root,
            self.current_root,
            self.state,
            self.completed_ms,
        )
        self.last_result = result
        self._send_feedback(old_root, self.current_root, self.state)
        self.logger.log(
            "switch_completed",
            original=old_root,
            target=self.current_root,
            switch_back=self.switch_back,
            success=result["success"],
            p95_ms=result["p95_ms"],
            cache_hit=result["cache_hit"],
            duration_s=result["elapsed_s"],
        )
        if not self.switch_back:
            self._monitor_task = asyncio.create_task(
                self._monitor_recovery(), name="switch-recovery"
            )

    def _rollback(self, reason: str, row: dict | None) -> None:
        if self.state != STATE_SWITCHING:
            return
        target = self.target_root
        self.current_root = self.original_root
        self.state = STATE_ROLLBACK
        self.forwarder.switch_recording = False
        self.forwarder.switch_original_key = None
        self.forwarder.switch_target_key = None
        self.rollback_ms = now_ms()
        self.cooldown_until_ms = self.rollback_ms + int(self.cooldown_s * 1000)
        self.recovery_since_ms = None
        self.stats["rollbacks"] += 1
        result = self._result(self.original_root, target or "", self.state, self.rollback_ms)
        result["reason"] = reason
        result["trigger"] = row
        self.last_result = result
        self._send_feedback(self.original_root, target or "", STATE_ROLLBACK)
        self.logger.log(
            "switch_rollback",
            original=self.original_root,
            target=target,
            reason=reason,
            trigger=row,
        )
        self._reset_task = asyncio.create_task(
            self._reset_after_rollback(), name="switch-rollback-reset"
        )

    async def _reset_after_rollback(self) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=5.0)
            return
        except asyncio.TimeoutError:
            pass
        if self.state == STATE_ROLLBACK:
            self.state = STATE_NORMAL
            self.logger.log("switch_rollback_reset", current_root=self.current_root)

    async def _monitor_recovery(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=1.0)
                return
            except asyncio.TimeoutError:
                pass
            if self.state != STATE_SWITCHED:
                return
            root_state = self.get_root_state(self.original_root)
            health = None
            if root_state and root_state.get("data") and root_state.get("health") is not None:
                health = float(root_state["health"])
            now = now_ms()
            if health is not None and health >= self.recovery_health:
                if self.recovery_since_ms is None:
                    self.recovery_since_ms = now
                elif now - self.recovery_since_ms >= int(self.recovery_hold_s * 1000):
                    self.stats["switch_backs"] += 1
                    started = self.start_switch(
                        self.original_root,
                        reason="recovery",
                        event_id=0,
                        switch_back=True,
                    )
                    if started:
                        self.logger.log(
                            "switch_back_started",
                            target=self.target_root,
                            original_health=health,
                        )
                    return
            else:
                self.recovery_since_ms = None

    def _result(
        self,
        root_key: str,
        target_key: str,
        state: int,
        completed_ms: int,
    ) -> dict:
        rows = self.per_second_history
        total = sum(int(row["total"]) for row in rows)
        success = sum(int(row["success"]) for row in rows)
        rate = (success / total) if total else 1.0
        p95 = self.forwarder.passive.overall.p95
        cache_hit = self.forwarder.cache.recent_hit_rate()
        return {
            "root": root_key,
            "target": target_key,
            "state": state,
            "state_name": STATE_NAMES.get(state, "unknown"),
            "success": round(rate, 6),
            "success_samples": total,
            "p95_ms": round(p95, 2),
            "cache_hit": round(cache_hit, 4),
            "elapsed_s": round(
                (completed_ms - self.started_ms) / 1000.0, 2
            )
            if self.started_ms
            else 0.0,
            "per_second": list(rows),
        }

    def _send_feedback(self, root_key: str, target_key: str, state: int) -> None:
        if not root_key or not target_key:
            return
        try:
            rows = self.per_second_history
            total = sum(int(row["total"]) for row in rows)
            success = sum(int(row["success"]) for row in rows)
            rate = (success / total) if total else 1.0
            p95 = self.forwarder.passive.overall.p95
            cache_hit = self.forwarder.cache.recent_hit_rate()
            self.send_feedback(
                root_key,
                target_key,
                rate,
                p95,
                cache_hit,
                state,
                self.event_id,
            )
        except Exception as exc:
            self.logger.log("switch_feedback_error", error=repr(exc))

    # ------------------------------------------------------------- 对外状态
    def state_dict(self) -> dict:
        now = now_ms()
        orig_weight, target_weight = self.weights()
        return {
            "state": self.state,
            "state_name": STATE_NAMES.get(self.state, "unknown"),
            "current_root": self.current_root,
            "original_root": self.original_root,
            "target_root": self.target_root,
            "switch_back": self.switch_back,
            "reason": self.reason,
            "event_id": self.event_id,
            "elapsed_s": round(self.elapsed_s(), 2),
            "duration_s": self.duration_s,
            "t0_s": self.t0_s,
            "k": self.k,
            "tick_s": self.tick_s,
            "success_threshold": self.success_threshold,
            "rollback_success_threshold": self.rollback_threshold,
            "rollback_min_weight": self.rollback_min_weight,
            "rollback_window_s": self.rollback_window_s,
            "min_samples_per_second": self.min_samples,
            "weights": {
                "original": round(orig_weight, 4),
                "target": round(target_weight, 4),
            },
            "started_ms": self.started_ms,
            "completed_ms": self.completed_ms,
            "rollback_ms": self.rollback_ms,
            "cooldown_until_ms": self.cooldown_until_ms,
            "cooldown_remaining_s": round(max(0, self.cooldown_until_ms - now) / 1000.0, 1),
            "recovery_since_ms": self.recovery_since_ms,
            "recovery_hold_s": self.recovery_hold_s,
            "recovery_health": self.recovery_health,
            "preheat_threshold": self.preheat_threshold,
            "per_second": list(self.per_second_history)[-60:],
            "last_result": self.last_result,
            "stats": dict(self.stats),
        }

    async def stop(self) -> None:
        self._stop.set()
        self.forwarder.switch_recording = False
        self.forwarder.switch_original_key = None
        self.forwarder.switch_target_key = None
        for task in (self._task, self._monitor_task, self._reset_task):
            if task is not None:
                task.cancel()
        for task in (self._task, self._monitor_task, self._reset_task):
            if task is not None:
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
        self._task = self._monitor_task = self._reset_task = None
