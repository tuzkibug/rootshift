"""递归智能体：转发、被动监测、研判、决策、切换、回切与存证。

数据路径：
    Unbound/loadgen -> rec-agent:53 -> 当前根
                       |-> 被动指标 + 所有权校验
                       |-> 1s 研判（根侧健康 + 本地健康 + 基线/σ）
                       |-> Ⅲ级：调度器决策 -> Sigmoid 切换 -> 逐秒回滚判据
                       |-> 反馈调度器 + Merkle 证据周期广播
"""

from __future__ import annotations

import asyncio
from typing import Any

from src.common.clock import now_ms
from src.common.crypto import ControlCrypto
from src.common.http_api import ApiServer
from src.common.logging import JsonlLogger
from src.common.nodes import RecursiveNode, Registry
from src.common.transport import UdpEndpoint
from src.fedlearn.features import build_features
from src.fedlearn.model import SoftmaxRegression
from src.proto import agent_pb2
from src.recursive.decision import TrustedDecisionClient
from src.recursive.evidence import RecEvidence
from src.recursive.forwarder import DnsForwarder
from src.recursive.judge import RecursiveJudge
from src.recursive.preheat import CachePreheater
from src.recursive.scheduler_client import SchedulerClient
from src.recursive.switch import STATE_ROLLBACK, STATE_SWITCHED, SwitchController
from src.recursive.passive import OwnershipVerifier


class RecursiveAgent:
    def __init__(
        self,
        recursive: RecursiveNode,
        registry: Registry,
        config: Any,
        crypto: ControlCrypto,
        logger: JsonlLogger,
    ):
        self.recursive = recursive
        self.registry = registry
        self.config = config
        self.crypto = crypto
        self.logger = logger
        self._started_ms = now_ms()

        self.forwarder = DnsForwarder(recursive, registry, config, logger)
        self.endpoint = UdpEndpoint(
            local_ip=recursive.ip,
            port=recursive.control_port,
            crypto=crypto,
            on_message=self.on_message,
            logger=logger,
            replay_window_s=float(config.get_path("control.replay_window_s", 5)),
            dedup_ttl_s=float(config.get_path("control.dedup_ttl_s", 30)),
        )
        self.scheduler_client = SchedulerClient(registry, config, logger)
        self.switch = SwitchController(
            forwarder=self.forwarder,
            config=config,
            logger=logger,
            get_root_state=self.scheduler_client.root_state,
            send_feedback=self._send_switch_feedback,
        )
        self.forwarder.set_selector(self.switch.choose_root)
        self.verifier = OwnershipVerifier(
            forwarder=self.forwarder,
            monitor=self.forwarder.passive,
            config=config,
            logger=logger,
            get_root_key=lambda: self.switch.current_root,
        )
        self.decision_client = TrustedDecisionClient(
            recursive=recursive,
            registry=registry,
            config=config,
            crypto=crypto,
            endpoint=self.endpoint,
            logger=logger,
        )
        self.preheat = CachePreheater(
            forwarder=self.forwarder,
            config=config,
            logger=logger,
            current_root=lambda: self.switch.current_root,
        )
        self.judge = RecursiveJudge(config, logger)
        self.evidence = RecEvidence(
            recursive=recursive,
            config=config,
            logger=logger,
            send_evidence=self._send_evidence,
        )

        self.api: ApiServer | None = None
        self._tasks: list[asyncio.Task] = []
        self._bg: set[asyncio.Task] = set()
        self._stop = asyncio.Event()
        self.judge_interval_s = max(
            0.2, float(config.get_path("recursive.judge_interval_s", 1.0))
        )
        self.attempt_interval_ms = int(
            float(config.get_path("recursive.switch_attempt_interval_s", 5.0)) * 1000
        )
        self._last_attempt_ms = 0
        self._last_attempt_log_ms = 0
        # 启动宽限与连续确认：探针/调度器刚上线时根视图可能短暂缺失，
        # 单周期健康毛刺不应直接触发自动切换。
        self.startup_grace_ms = int(
            float(config.get_path("switch.startup_grace_s", 30.0)) * 1000
        )
        self.level3_confirm_cycles = max(
            1, int(config.get_path("switch.level3_confirm_cycles", 3))
        )
        self._started_ms = now_ms()
        self._level3_streak = 0
        self._grace_logged = False
        self._last_judge: dict | None = None
        self._last_decision: dict | None = None
        self._sent_verify: dict[int, int] = {}
        self.model_level = 0
        self.model_confidence = 0.0
        self.model_info: dict | None = None
        self.model: SoftmaxRegression | None = None
        self.model_round = 0
        self.model_fetch_s = float(config.get_path("federated.fetch_s", 5.0))
        self.model_min_confidence = float(
            config.get_path("federated.infer_confidence", 0.6)
        )
        self._model_last_error_log_ms = 0
        self.stats = {
            "judge_cycles": 0,
            "level2_cycles": 0,
            "level3_cycles": 0,
            "switch_requests": 0,
            "verify_sent": 0,
            "verify_received": 0,
            "evidence_sent": 0,
            "decision_errors": 0,
            "model_fetches": 0,
            "model_errors": 0,
            "model_predictions": 0,
            "model_overrides": 0,
        }

    # ------------------------------------------------------------- 生命周期
    async def start(self) -> None:
        await self.forwarder.start()
        await self.endpoint.start()
        await self.scheduler_client.start()
        await self.verifier.start()
        await self.preheat.start()
        await self.evidence.start()
        self._tasks = [
            asyncio.create_task(self._judge_loop(), name="rec-judge"),
            asyncio.create_task(self._heartbeat_loop(), name="rec-heartbeat"),
            asyncio.create_task(self._model_loop(), name="rec-model"),
        ]
        # 延迟导入，避免 api -> agent -> api 的循环依赖
        from src.recursive.api import create_app

        self.api = ApiServer(
            create_app(self),
            self.recursive.ip,
            self.recursive.http_port,
            name="recursive",
        )
        await self.api.start()
        self.logger.log(
            "started",
            node=self.recursive.key,
            ip=self.recursive.ip,
            dns_port=self.recursive.dns_port,
            http_port=self.recursive.http_port,
            initial_root=self.switch.current_root,
        )

    async def stop(self) -> None:
        self._stop.set()
        if self.api is not None:
            await self.api.stop()
            self.api = None
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        for task in list(self._bg):
            task.cancel()
        if self._bg:
            await asyncio.gather(*self._bg, return_exceptions=True)
        self._bg.clear()
        await self.switch.stop()
        await self.verifier.stop()
        await self.preheat.stop()
        await self.evidence.stop()
        await self.scheduler_client.stop()
        await self.forwarder.stop()
        self.endpoint.close()
        self.logger.log("stopped", node=self.recursive.key)
        self.logger.close()

    # ------------------------------------------------------------- 控制面
    async def on_message(
        self, env: agent_pb2.Envelope, addr: tuple[str, int]
    ) -> agent_pb2.Envelope | None:
        msg_type = int(env.type)
        if msg_type == agent_pb2.MSG_VERIFY_RESULT:
            msg = agent_pb2.VerifyResult()
            try:
                msg.ParseFromString(env.payload)
            except Exception:
                return None
            self.stats["verify_received"] += 1
            self.judge.on_verify(msg)
            self.logger.log(
                "verify_result",
                event_id=f"{int(msg.event_id):016x}",
                root_id=int(msg.root_id),
                confirmed=bool(msg.confirmed),
                source=int(msg.source),
            )
        elif msg_type == agent_pb2.MSG_SWITCH_FEEDBACK:
            self.logger.log("switch_feedback_received", node_id=int(env.node_id))
        elif msg_type == agent_pb2.MSG_HEARTBEAT:
            pass
        else:
            self.logger.log(
                "unknown_message", type=msg_type, node_id=int(env.node_id)
            )
        return None

    def _send_evidence(
        self,
        node_id: int,
        node_type: int,
        cycle: int,
        root_hash: bytes,
        record_count: int,
        ts_ms: int,
    ) -> None:
        msg = agent_pb2.EvidenceRoot(
            node_id=int(node_id),
            node_type=int(node_type),
            cycle=int(cycle),
            root_hash=root_hash,
            record_count=int(record_count),
            ts_ms=int(ts_ms),
        )
        env = self.crypto.make_envelope(
            agent_pb2.MSG_EVIDENCE_ROOT,
            self.recursive.num_id,
            msg.SerializeToString(deterministic=True),
        )
        for scheduler in self.registry.schedulers:
            try:
                self.endpoint.send(env, scheduler.udp_addr)
                self.stats["evidence_sent"] += 1
            except Exception as exc:
                self.logger.log(
                    "evidence_send_error",
                    scheduler=scheduler.key,
                    cycle=cycle,
                    error=repr(exc),
                )

    def _send_switch_feedback(
        self,
        root_key: str,
        target_key: str,
        success: float,
        p95_ms: float,
        cache_hit: float,
        state: int,
        event_id: int,
    ) -> None:
        if self.endpoint.transport is None:
            return
        root = self.registry.roots.get(root_key)
        target = self.registry.roots.get(target_key)
        if root is None or target is None:
            return
        msg = agent_pb2.SwitchFeedback(
            root_id=root.num_id,
            target_id=target.num_id,
            success_milli=max(0, min(1000, int(round(success * 1000)))),
            p95_ms=max(0, int(round(p95_ms))),
            cache_hit_milli=max(0, min(1000, int(round(cache_hit * 1000)))),
            state=int(state),
            event_id=int(event_id),
        )
        env = self.crypto.make_envelope(
            agent_pb2.MSG_SWITCH_FEEDBACK,
            self.recursive.num_id,
            msg.SerializeToString(deterministic=True),
        )
        for scheduler in self.registry.schedulers:
            try:
                self.endpoint.send(env, scheduler.udp_addr)
            except Exception as exc:
                self.logger.log(
                    "switch_feedback_send_error",
                    scheduler=scheduler.key,
                    error=repr(exc),
                )
        self.evidence.record(
            "switch_feedback",
            root=root_key,
            target=target_key,
            success=round(success, 6),
            p95_ms=round(p95_ms, 2),
            cache_hit=round(cache_hit, 4),
            state=int(state),
            event_id=int(event_id),
        )

    async def _heartbeat_loop(self) -> None:
        """向调度器发送递归侧心跳，便于看板展示存活与角色。"""
        interval = 5.0
        while not self._stop.is_set():
            try:
                msg = agent_pb2.Heartbeat(
                    node_id=self.recursive.num_id,
                    node_type=3,
                    status=0 if self.switch.state != STATE_ROLLBACK else 1,
                    ts_ms=now_ms(),
                    epoch=int(self.config.get_path("control.epoch", 1)),
                )
                env = self.crypto.make_envelope(
                    agent_pb2.MSG_HEARTBEAT,
                    self.recursive.num_id,
                    msg.SerializeToString(deterministic=True),
                )
                for scheduler in self.registry.schedulers:
                    try:
                        self.endpoint.send(env, scheduler.udp_addr)
                    except Exception:
                        pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.logger.log("heartbeat_error", error=repr(exc))
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass

    # ------------------------------------------------------------- 研判循环
    async def _judge_loop(self) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=1.0)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop.is_set():
            try:
                await self._judge_tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.logger.log("judge_error", error=repr(exc))
            try:
                await asyncio.wait_for(
                    self._stop.wait(), timeout=self.judge_interval_s
                )
            except asyncio.TimeoutError:
                pass

    async def _judge_tick(self) -> None:
        snapshot = self.forwarder.passive.snapshot()
        cache_hit = self.forwarder.cache.recent_hit_rate()
        scheduler_state = self.scheduler_client.primary_state()
        current_root = self.registry.root(self.switch.current_root)
        root_state = self.scheduler_client.root_state(current_root.key)
        result = self.judge.evaluate(
            snapshot=snapshot,
            root_state=root_state,
            scheduler_state=scheduler_state,
            current_root=current_root,
            cache_hit_rate=cache_hit,
            model_level=self.model_level,
        )
        result["switch_state"] = self.switch.state
        result["switch_state_name"] = self.switch.state_name()
        result["current_root"] = self.switch.current_root
        result["weights"] = self.switch.weights()
        self._apply_model(result, snapshot, root_state, current_root)
        self._last_judge = result
        self.stats["judge_cycles"] += 1
        if result["level"] >= 3:
            self.stats["level3_cycles"] += 1
            self._level3_streak += 1
        elif result["level"] == 2:
            self.stats["level2_cycles"] += 1
            self._level3_streak = 0
        else:
            self._level3_streak = 0

        self.evidence.record(
            "judge",
            root=current_root.key,
            level=result["level"],
            rule_level=result["rule_level"],
            model_level=result["model_level"],
            health=result["fused_health"],
            health_rec=result["health_rec"],
            root_health=result["root_health"],
            baseline=result["baseline"],
            sigma=result["sigma"],
            deviation=result["deviation"],
            success=result["success"],
            fail_verify=result["fail_verify"],
            p95_ms=result["p95_ms"],
            event_id=result["event_id"],
            fault_type=result["fault_type"],
            switch_state=result["switch_state"],
        )
        self._maybe_confirm_event(result, root_state)
        if result["level"] >= 3:
            await self._maybe_switch(result, current_root)

    def _maybe_confirm_event(self, result: dict, root_state: dict | None) -> None:
        """递归侧确认所有权异常事件，反馈调度器以形成跨源印证。"""
        if not root_state or not root_state.get("event_id"):
            return
        event_id = int(root_state["event_id"])
        if result["fail_verify"] < 0.5 and not result.get("cross_ok"):
            return
        now = now_ms()
        last = self._sent_verify.get(event_id, 0)
        if now - last < 10_000:
            return
        self._sent_verify[event_id] = now
        if len(self._sent_verify) > 200:
            oldest = sorted(self._sent_verify.items(), key=lambda kv: kv[1])
            for key, _ in oldest[: len(self._sent_verify) - 200]:
                self._sent_verify.pop(key, None)
        msg = agent_pb2.VerifyResult(
            event_id=event_id,
            root_id=int(result["root_id"]),
            confirmed=1,
            source=1,
        )
        env = self.crypto.make_envelope(
            agent_pb2.MSG_VERIFY_RESULT,
            self.recursive.num_id,
            msg.SerializeToString(deterministic=True),
        )
        for scheduler in self.registry.schedulers:
            try:
                self.endpoint.send(env, scheduler.udp_addr)
                self.stats["verify_sent"] += 1
            except Exception:
                pass

    async def _maybe_switch(self, result: dict, current_root) -> None:
        if not self.switch.can_switch:
            return
        now = now_ms()
        if now - self._started_ms < self.startup_grace_ms:
            if not self._grace_logged:
                self._grace_logged = True
                self.logger.log(
                    "switch_deferred",
                    reason="startup_grace",
                    grace_s=round(self.startup_grace_ms / 1000.0, 1),
                    level=result["level"],
                )
            return
        if self._level3_streak < self.level3_confirm_cycles:
            # 只有连续多个研判周期均为Ⅲ级才发起切换，过滤启动/抖动毛刺。
            return
        if now < self.switch.cooldown_until_ms:
            if now - self._last_attempt_log_ms >= 5_000:
                self._last_attempt_log_ms = now
                self.logger.log(
                    "switch_deferred",
                    reason="cooldown",
                    remaining_s=round(
                        (self.switch.cooldown_until_ms - now) / 1000.0, 1
                    ),
                    level=result["level"],
                )
            return
        if now - self._last_attempt_ms < self.attempt_interval_ms:
            return
        self._last_attempt_ms = now
        self.stats["switch_requests"] += 1
        try:
            decision = await self.decision_client.decide(
                current_root=current_root,
                level=int(result["level"]),
                event_id=int(result["event_id"]),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stats["decision_errors"] += 1
            self.logger.log("decision_error", error=repr(exc))
            return
        self._last_decision = decision
        self.evidence.record(
            "decision",
            level=decision["level"],
            current_root=decision["current_root"],
            target=decision["target"],
            source=decision["source"],
            degraded=decision["degraded"],
            scheduler_epoch=decision["scheduler_epoch"],
            request_ms=decision["request_ms"],
            cache_age_s=decision["cache_age_s"],
            candidates=[c["key"] for c in decision["candidates"]],
            scores=[c["score"] for c in decision["candidates"]],
            event_id=decision["event_id"],
        )
        target = decision.get("target")
        if not target or target == self.switch.current_root:
            self.evidence.record(
                "switch_skipped",
                reason="no_alternative",
                event_id=decision["event_id"],
            )
            return
        started = self.switch.start_switch(
            target_key=target,
            reason="level3_auto",
            event_id=decision["event_id"],
        )
        self.evidence.record(
            "switch_request",
            target=target,
            started=bool(started),
            event_id=decision["event_id"],
            decision_source=decision["source"],
        )
        if not started:
            self.logger.log(
                "switch_rejected",
                target=target,
                event_id=decision["event_id"],
            )

    # ------------------------------------------------------------- 联邦模型
    async def _model_loop(self) -> None:
        """周期性拉取调度器聚合的全局模型；失败时沿用上一版模型。"""
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=3.0)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop.is_set():
            try:
                await self._fetch_global_model()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.stats["model_errors"] += 1
                self._log_model_error("fetch", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.model_fetch_s)
            except asyncio.TimeoutError:
                pass

    async def _fetch_global_model(self) -> None:
        async def _get(url: str):
            response = await self.scheduler_client.client.get(f"{url}/fed/global")
            if response.status_code == 404:
                return None
            response.raise_for_status()
            msg = agent_pb2.FedGlobal()
            msg.ParseFromString(response.content)
            model = SoftmaxRegression.from_proto(msg)
            return msg, model

        results = await asyncio.gather(
            *(_get(item.http_url) for item in self.registry.schedulers),
            return_exceptions=True,
        )
        best = None
        errors: list[str] = []
        for item, result in zip(self.registry.schedulers, results):
            if isinstance(result, BaseException):
                errors.append(f"{item.key}: {result!r}")
                continue
            if result is None:
                continue
            msg, model = result
            if best is None or int(msg.round) > int(best[0].round):
                best = (msg, model, item.key)
        if best is None:
            if errors:
                self.stats["model_errors"] += 1
                self._log_model_error("all_schedulers", RuntimeError("; ".join(errors[:2])))
            elif self.model is None:
                self.model_info = {"ready": False, "reason": "global model not ready"}
            return

        msg, model, source = best
        changed = int(msg.round) != self.model_round or self.model is None
        self.model = model
        self.model_round = int(msg.round)
        self.stats["model_fetches"] += 1
        self.model_info = {
            "ready": True,
            "round": int(msg.round),
            "source": source,
            "participants": int(msg.participants),
            "accuracy": round(int(msg.accuracy_milli) / 1000.0, 4),
            "fetched_ms": now_ms(),
            "min_confidence": self.model_min_confidence,
        }
        if changed:
            self.logger.log(
                "fed_model_loaded",
                round=int(msg.round),
                source=source,
                participants=int(msg.participants),
                accuracy=round(int(msg.accuracy_milli) / 1000.0, 4),
            )

    def _log_model_error(self, stage: str, exc: BaseException) -> None:
        now = now_ms()
        if now - self._model_last_error_log_ms < 60_000:
            return
        self._model_last_error_log_ms = now
        self.logger.log("fed_model_error", stage=stage, error=repr(exc))

    def _apply_model(
        self,
        result: dict,
        snapshot: dict,
        root_state: dict | None,
        current_root,
    ) -> None:
        """用全局模型做 4 类推理；模型等级只上探，不下调规则等级。"""
        self.model_level = 0
        self.model_confidence = 0.0
        result["model_confidence"] = 0.0
        if self.model is None:
            return
        root_health = result.get("root_health")
        if root_health is None:
            root_health = result.get("health_rec", 0.0)
        weights = result.get("weights") or self.switch.weights()
        updated_ms = int((root_state or {}).get("updated_ms", 0))
        metrics = {
            "health": result["fused_health"],
            "baseline": result["baseline"],
            "sigma": result["sigma"],
            "deviation": result["deviation"],
            "ratio": result["ratio"],
            "root_health": root_health,
            "fused_health": result["fused_health"],
            "avail": result["success"],
            "correct": 1.0 - result["fail_verify"],
            "p95_ms": result["p95_ms"],
            "mean_rtt_ms": snapshot.get("mean_rtt_ms", result["p95_ms"]),
            "delay_pub_s": (root_state or {}).get("delay_pub_s", 0.0),
            "success": result["success"],
            "fail_verify": result["fail_verify"],
            "health_rec": result["health_rec"],
            "cache_hit": result["cache_hit_rate"],
            "qps": snapshot.get("qps", 0.0),
            "load": (root_state or {}).get("load", 0.0),
            "cred": current_root.cred,
            "level": result["rule_level"],
            "fault_type": result["fault_type"],
            "rcodes": snapshot.get("rcodes", {}),
            "total": snapshot.get("total", 0),
            "window_count": snapshot.get("total", 0),
            "window_success_count": int(
                round(float(snapshot.get("total", 0)) * float(snapshot.get("success", 0)))
            ),
            "verify_checks": snapshot.get("verify_checks", 0),
            "switch_total": 0,
            "probes_reporting": (root_state or {}).get("probes", 0),
            "regions_reporting": (root_state or {}).get("regions", 0),
            "event_confirmed": 1 if result.get("cross_ok") else 0,
            "event_age_s": (
                max(0.0, (now_ms() - updated_ms) / 1000.0) if updated_ms else 60.0
            ),
            "switch_state": result["switch_state"],
            "switch_weight_target": weights[1] if len(weights) > 1 else 0.0,
            "switch_elapsed_s": self.switch.elapsed_s(),
        }
        features = build_features(
            metrics,
            root_type=current_root.type,
            node_type=3,
            ts_ms=now_ms(),
        )
        predicted, confidence = self.model.predict_level(features)
        self.model_confidence = confidence
        self.stats["model_predictions"] += 1
        result["model_confidence"] = round(confidence, 4)
        if confidence < self.model_min_confidence:
            return
        self.model_level = int(predicted)
        result["model_level"] = int(predicted)
        if int(predicted) > int(result["level"]):
            result["level"] = int(predicted)
            if not result.get("force_reason"):
                result["force_reason"] = "model"
            self.stats["model_overrides"] += 1

    # ------------------------------------------------------------- 状态
    def state(self) -> dict:
        current_root = self.registry.root(self.switch.current_root)
        return {
            "ts_ms": now_ms(),
            "profile": self.config.profile,
            "node": {
                "key": self.recursive.key,
                "num_id": self.recursive.num_id,
                "ip": self.recursive.ip,
                "dns_port": self.recursive.dns_port,
                "http_port": self.recursive.http_port,
                "uptime_s": round((now_ms() - self._started_ms) / 1000.0, 1),
            },
            "current_root": {
                "key": current_root.key,
                "num_id": current_root.num_id,
                "name": current_root.name,
                "type": current_root.type,
            },
            "switch": self.switch.state_dict(),
            "judge": self._last_judge,
            "passive": self.forwarder.passive.snapshot(),
            "cache": self.forwarder.cache.stats(),
            "upstream": self.forwarder.pool.stats(),
            "decision": self.decision_client.state(),
            "last_decision": self._last_decision,
            "preheat": self.preheat.state(),
            "verifier": self.verifier.state(),
            "schedulers": self.scheduler_client.state(),
            "current_root_health": self.scheduler_client.root_state(current_root.key),
            "original_root_health": (
                self.scheduler_client.root_state(self.switch.original_root)
                if self.switch.state == STATE_SWITCHED
                else None
            ),
            "evidence": self.evidence.state(),
            "control": self.endpoint.stats,
            "model": {
                "level": self.model_level,
                "confidence": round(self.model_confidence, 4),
                "round": self.model_round,
                "info": self.model_info,
            },
            "stats": dict(self.stats),
        }

    def create_background_task(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._bg.add(task)
        task.add_done_callback(self._bg.discard)
        return task
