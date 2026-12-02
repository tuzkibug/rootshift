"""单个调度器智能体。

职责：
- 接收 9 个探针的健康摘要与告警，维护根状态与事件共识；
- 响应递归智能体的可信根查询（UDP + Protobuf + HMAC，≤128B）；
- 轮询 4 个模拟根的控制接口获取负载，参与多属性决策；
- 收集 Merkle 根并与其它调度器交叉校验，发现不一致即冻结；
- 接收联邦模型上传并按信誉加权聚合；
- 通过 HTTP API 向看板与运维脚本暴露状态。
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

from src.common.clock import now_ms
from src.common.crypto import ControlCrypto
from src.common.grading import event_id_hex
from src.common.http_api import ApiServer
from src.common.logging import JsonlLogger
from src.common.nodes import Registry, SchedulerNode
from src.common.reputation import ReputationStore
from src.common.transport import UdpEndpoint
from src.proto import agent_pb2
from src.scheduler.consensus import ConsensusManager
from src.scheduler.fedavg import FedAvgManager
from src.scheduler.trusted_pool import TrustedPool


class SchedulerAgent:
    def __init__(
        self,
        scheduler: SchedulerNode,
        registry: Registry,
        config: Any,
        crypto: ControlCrypto,
        logger: JsonlLogger,
    ):
        self.scheduler = scheduler
        self.registry = registry
        self.config = config
        self.crypto = crypto
        self.logger = logger
        self.epoch = int(config.get_path("control.epoch", 1))
        self.load_poll_s = float(config.get_path("scheduler.load_poll_s", 1.0))
        self.peer_timeout_ms = int(
            float(config.get_path("scheduler.peer_timeout_s", 5.0)) * 1000
        )
        self.crosscheck_s = float(
            config.get_path("scheduler.evidence_crosscheck_s", 15.0)
        )

        self.trusted = TrustedPool(registry, config)
        self.reputation = ReputationStore(
            initial=float(config.get_path("reputation.initial", 0.5)),
            tp_delta=float(config.get_path("reputation.tp_delta", 0.01)),
            fp_delta=float(config.get_path("reputation.fp_delta", 0.1)),
            untrusted=float(config.get_path("reputation.untrusted", 0.2)),
        )
        self.consensus = ConsensusManager(
            config=config,
            reputation=self.reputation,
            send_verify=self._send_verify,
            send_reputation=self._send_reputation,
            logger=logger,
        )
        self.fedavg = FedAvgManager(config, self.reputation, logger)

        self.endpoint: UdpEndpoint | None = None
        self.api: ApiServer | None = None
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self._started_ms = now_ms()

        self.peer_seen: dict[int, int] = {}
        self.probe_seen: dict[int, int] = {}
        self.alerts: list[dict] = []
        self._alert_log_ts: dict[tuple[int, int, int], int] = {}
        self.evidence: dict[tuple[int, int], dict] = {}
        self.evidence_frozen: dict[tuple[int, int], dict] = {}
        self.switch_history: list[dict] = []
        self.last_switch: dict | None = None
        self.last_trusted: dict | None = None
        self._crosscheck_cursor = 0
        self._last_load_log: dict[str, int] = {}
        self._last_load_ok: dict[str, int] = {}
        self.stats = {
            "health_msgs": 0,
            "alert_msgs": 0,
            "trusted_requests": 0,
            "trusted_responses": 0,
            "verify_results": 0,
            "evidence_roots": 0,
            "switch_feedback": 0,
            "heartbeats": 0,
            "reputation_sent": 0,
            "identity_mismatch": 0,
            "load_polls_ok": 0,
            "load_polls_err": 0,
            "crosschecks": 0,
            "crosscheck_errors": 0,
            "evidence_bad": 0,
        }

    async def start(self) -> None:
        self.endpoint = UdpEndpoint(
            local_ip=self.scheduler.ip,
            port=self.scheduler.udp_port,
            crypto=self.crypto,
            on_message=self.on_message,
            logger=self.logger,
            replay_window_s=float(self.config.get_path("control.replay_window_s", 5)),
            dedup_ttl_s=float(self.config.get_path("control.dedup_ttl_s", 30)),
        )
        await self.endpoint.start()
        self.api = ApiServer(
            create_app(self),
            self.scheduler.ip,
            self.scheduler.http_port,
            name=f"scheduler-{self.scheduler.key}",
        )
        await self.api.start()
        self._tasks = [
            asyncio.create_task(self._load_loop(), name=f"{self.scheduler.key}-load"),
            asyncio.create_task(self._consensus_loop(), name=f"{self.scheduler.key}-consensus"),
            asyncio.create_task(self._heartbeat_loop(), name=f"{self.scheduler.key}-heartbeat"),
            asyncio.create_task(self._crosscheck_loop(), name=f"{self.scheduler.key}-crosscheck"),
        ]
        self.logger.log(
            "started",
            scheduler=self.scheduler.key,
            ip=self.scheduler.ip,
            udp_port=self.scheduler.udp_port,
            http_port=self.scheduler.http_port,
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
        if self.endpoint is not None:
            self.endpoint.close()
            self.endpoint = None
        self.logger.log("stopped", scheduler=self.scheduler.key)
        self.logger.close()

    async def _sleep(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    # ------------------------------------------------------------------ UDP
    async def on_message(
        self, env: agent_pb2.Envelope, addr: tuple[str, int]
    ) -> agent_pb2.Envelope | None:
        msg_type = int(env.type)
        if msg_type == agent_pb2.MSG_HEALTH:
            self._on_health(env, addr)
        elif msg_type == agent_pb2.MSG_ALERT:
            self._on_alert(env, addr)
        elif msg_type == agent_pb2.MSG_TRUSTED_REQ:
            return self._on_trusted_request(env)
        elif msg_type == agent_pb2.MSG_VERIFY_RESULT:
            self._on_verify_result(env)
        elif msg_type == agent_pb2.MSG_EVIDENCE_ROOT:
            self._on_evidence_root(env, addr)
        elif msg_type == agent_pb2.MSG_HEARTBEAT:
            self._on_heartbeat(env)
        elif msg_type == agent_pb2.MSG_SWITCH_FEEDBACK:
            self._on_switch_feedback(env)
        else:
            self.logger.log("unknown_message", type=msg_type, node_id=int(env.node_id))
        return None

    def _on_health(self, env: agent_pb2.Envelope, addr: tuple[str, int]) -> None:
        msg = agent_pb2.HealthSummary()
        try:
            msg.ParseFromString(env.payload)
        except Exception:
            return
        if int(msg.probe_id) != int(env.node_id):
            self.stats["identity_mismatch"] += 1
            return
        self.stats["health_msgs"] += 1
        self.probe_seen[int(msg.probe_id)] = now_ms()
        self.trusted.update_summary(msg)
        self.consensus.register(
            level=msg.level,
            event_id=msg.event_id,
            root_id=msg.root_id,
            probe_id=msg.probe_id,
            region_id=msg.region_id,
            addr=addr,
        )

    def _on_alert(self, env: agent_pb2.Envelope, addr: tuple[str, int]) -> None:
        msg = agent_pb2.Alert()
        try:
            msg.ParseFromString(env.payload)
        except Exception:
            return
        if int(msg.probe_id) != int(env.node_id):
            self.stats["identity_mismatch"] += 1
            return
        self.stats["alert_msgs"] += 1
        self.probe_seen[int(msg.probe_id)] = now_ms()
        self.consensus.register(
            level=msg.level,
            event_id=msg.event_id,
            root_id=msg.root_id,
            probe_id=msg.probe_id,
            region_id=msg.region_id,
            addr=addr,
        )
        if int(msg.level) < 2:
            return
        now = now_ms()
        item = {
            "ts_ms": now,
            "root_id": int(msg.root_id),
            "level": int(msg.level),
            "event_id": int(msg.event_id),
            "event_id_hex": event_id_hex(int(msg.event_id)),
            "probe_id": int(msg.probe_id),
            "region_id": int(msg.region_id),
            "operator_id": int(msg.operator_id),
            "health": round(msg.health_milli / 1000.0, 4),
            "deviation": msg.deviation_milli / 1000.0,
            "sigma": msg.sigma_milli / 1000.0,
            "fault_type": int(msg.fault_type),
        }
        self.alerts.append(item)
        if len(self.alerts) > 200:
            del self.alerts[:-200]
        key = (item["root_id"], item["probe_id"], item["level"])
        if now - self._alert_log_ts.get(key, 0) >= 2000:
            self._alert_log_ts[key] = now
            self.logger.log("alert_received", **item)

    def _on_trusted_request(self, env: agent_pb2.Envelope) -> agent_pb2.Envelope:
        request = agent_pb2.TrustedRequest()
        try:
            request.ParseFromString(env.payload)
        except Exception:
            request = agent_pb2.TrustedRequest()
        self.stats["trusted_requests"] += 1
        response = self.trusted.build_response(self.epoch)
        payload = response.SerializeToString(deterministic=True)
        response_env = self.crypto.make_envelope(
            agent_pb2.MSG_TRUSTED_RESP,
            self.scheduler.num_id,
            payload,
        )
        try:
            size = len(self.crypto.encode(response_env))
        except ValueError:
            # 理论上 3 个候选仍在预算内；极端情况下退化为 1 个候选
            response = self.trusted.build_response(self.epoch, max_candidates=1)
            response_env = self.crypto.make_envelope(
                agent_pb2.MSG_TRUSTED_RESP,
                self.scheduler.num_id,
                response.SerializeToString(deterministic=True),
            )
            size = len(self.crypto.encode(response_env))
        self.stats["trusted_responses"] += 1
        candidates = self.trusted.last_decision
        self.last_trusted = {
            "ts_ms": now_ms(),
            "rec_id": int(request.rec_id),
            "current_root": int(request.root_id),
            "level": int(request.level),
            "event_id": int(request.event_id),
            "degraded": bool(response.degraded),
            "candidates": candidates,
            "size": size,
        }
        self.logger.log(
            "trusted_decision",
            rec_id=int(request.rec_id),
            current_root=int(request.root_id),
            level=int(request.level),
            degraded=bool(response.degraded),
            candidates=[
                {"key": c["key"], "score": c["score"], "latency_ms": c["latency_ms"]}
                for c in candidates
            ],
            size=size,
        )
        return response_env

    def _on_verify_result(self, env: agent_pb2.Envelope) -> None:
        msg = agent_pb2.VerifyResult()
        try:
            msg.ParseFromString(env.payload)
        except Exception:
            return
        self.stats["verify_results"] += 1
        self.consensus.on_verify(msg)

    def _on_evidence_root(self, env: agent_pb2.Envelope, addr: tuple[str, int]) -> None:
        msg = agent_pb2.EvidenceRoot()
        try:
            msg.ParseFromString(env.payload)
        except Exception:
            return
        if len(msg.root_hash) != 32:
            self.stats["evidence_bad"] += 1
            return
        node_id = int(msg.node_id) or int(env.node_id)
        if node_id != int(env.node_id):
            self.stats["identity_mismatch"] += 1
            return
        now = now_ms()
        key = (node_id, int(msg.cycle))
        item = {
            "node_id": node_id,
            "node_type": int(msg.node_type),
            "cycle": int(msg.cycle),
            "root_hash": msg.root_hash.hex(),
            "record_count": int(msg.record_count),
            "ts_ms": int(msg.ts_ms),
            "received_ms": now,
            "source": f"{addr[0]}:{addr[1]}",
        }
        previous = self.evidence.get(key)
        if previous is not None and previous["root_hash"] != item["root_hash"]:
            if key not in self.evidence_frozen:
                frozen = {
                    "node_id": node_id,
                    "cycle": int(msg.cycle),
                    "local_root": previous["root_hash"],
                    "new_root": item["root_hash"],
                    "local_ts_ms": previous["ts_ms"],
                    "new_ts_ms": item["ts_ms"],
                    "detected_ms": now,
                }
                self.evidence_frozen[key] = frozen
                self.logger.log("evidence_conflict", **frozen)
        else:
            self.evidence[key] = item
        self.stats["evidence_roots"] += 1
        self._prune_evidence()

    def _on_heartbeat(self, env: agent_pb2.Envelope) -> None:
        self.stats["heartbeats"] += 1
        self.peer_seen[int(env.node_id)] = now_ms()

    def _on_switch_feedback(self, env: agent_pb2.Envelope) -> None:
        msg = agent_pb2.SwitchFeedback()
        try:
            msg.ParseFromString(env.payload)
        except Exception:
            return
        now = now_ms()
        item = {
            "ts_ms": now,
            "root_id": int(msg.root_id),
            "target_id": int(msg.target_id),
            "success": round(msg.success_milli / 1000.0, 4),
            "p95_ms": int(msg.p95_ms),
            "cache_hit": round(msg.cache_hit_milli / 1000.0, 4),
            "state": int(msg.state),
            "event_id": int(msg.event_id),
            "event_id_hex": event_id_hex(int(msg.event_id)),
        }
        self.switch_history.append(item)
        if len(self.switch_history) > 100:
            del self.switch_history[:-100]
        self.last_switch = item
        self.stats["switch_feedback"] += 1
        self.logger.log("switch_feedback", **item)

    # --------------------------------------------------------------- 外发
    def _send_reputation(self, probe_id: int, tp: int, fp: int, score: float) -> None:
        addr = self.consensus.probe_addrs.get(int(probe_id))
        if addr is None or self.endpoint is None:
            return
        msg = agent_pb2.ReputationUpdate(
            probe_id=int(probe_id),
            tp=int(tp),
            fp=int(fp),
            score_milli=int(round(max(0.0, min(1.0, score)) * 1000)),
        )
        env = self.crypto.make_envelope(
            agent_pb2.MSG_REPUTATION,
            self.scheduler.num_id,
            msg.SerializeToString(deterministic=True),
        )
        try:
            self.endpoint.send(env, addr)
            self.stats["reputation_sent"] += 1
        except ValueError as exc:
            self.logger.log("send_oversize", type=agent_pb2.MSG_REPUTATION, error=str(exc))

    def _send_verify(
        self, event_id: int, root_id: int, confirmed: bool, source: int
    ) -> None:
        if self.endpoint is None:
            return
        msg = agent_pb2.VerifyResult(
            event_id=int(event_id),
            root_id=int(root_id),
            confirmed=1 if confirmed else 0,
            source=int(source),
        )
        env = self.crypto.make_envelope(
            agent_pb2.MSG_VERIFY_RESULT,
            self.scheduler.num_id,
            msg.SerializeToString(deterministic=True),
        )
        try:
            self.endpoint.send(env, self.registry.recursive.control_addr)
        except ValueError as exc:
            self.logger.log("send_oversize", type=agent_pb2.MSG_VERIFY_RESULT, error=str(exc))

    # --------------------------------------------------------------- 后台循环
    async def _load_loop(self) -> None:
        roots = list(self.registry.roots.values())
        async with httpx.AsyncClient(timeout=0.4) as client:
            while not self._stop.is_set():
                await asyncio.gather(
                    *(self._poll_root(client, root) for root in roots),
                    return_exceptions=True,
                )
                await self._sleep(self.load_poll_s)

    async def _poll_root(self, client: httpx.AsyncClient, root) -> None:
        try:
            resp = await client.get(f"{root.control_url}/state")
            resp.raise_for_status()
            data = resp.json()
            self.trusted.update_load(
                root.key,
                float(data.get("cpu_load", root.base_load)),
                float(data.get("bandwidth_load", root.base_load)),
            )
            self._last_load_ok[root.key] = now_ms()
            self.stats["load_polls_ok"] += 1
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stats["load_polls_err"] += 1
            now = now_ms()
            if now - self._last_load_log.get(root.key, 0) >= 10_000:
                self._last_load_log[root.key] = now
                self.logger.log("load_poll_error", root=root.key, error=repr(exc))

    async def _consensus_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.consensus.tick()
                self.fedavg.maybe_aggregate()
            except Exception as exc:
                self.logger.log("consensus_error", error=repr(exc))
            await self._sleep(1.0)

    async def _heartbeat_loop(self) -> None:
        peers = [
            s for s in self.registry.schedulers if s.num_id != self.scheduler.num_id
        ]
        while not self._stop.is_set():
            for peer in peers:
                msg = agent_pb2.Heartbeat(
                    node_id=self.scheduler.num_id,
                    node_type=2,
                    status=0,
                    ts_ms=now_ms(),
                    epoch=self.epoch,
                )
                env = self.crypto.make_envelope(
                    agent_pb2.MSG_HEARTBEAT,
                    self.scheduler.num_id,
                    msg.SerializeToString(deterministic=True),
                )
                try:
                    self.endpoint.send(env, peer.udp_addr)
                except (ValueError, RuntimeError) as exc:
                    self.logger.log("heartbeat_error", peer=peer.key, error=str(exc))
                    break
            await self._sleep(1.0)

    async def _crosscheck_loop(self) -> None:
        peers = [
            s for s in self.registry.schedulers if s.num_id != self.scheduler.num_id
        ]
        if not peers:
            return
        async with httpx.AsyncClient(timeout=0.3) as client:
            while not self._stop.is_set():
                await self._sleep(self.crosscheck_s)
                if self._stop.is_set():
                    return
                try:
                    await self._crosscheck_once(client, peers)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.logger.log("crosscheck_error", error=repr(exc))

    async def _crosscheck_once(self, client: httpx.AsyncClient, peers) -> None:
        items = sorted(self.evidence.values(), key=lambda x: x["ts_ms"])[-10:]
        if not items:
            return
        for index, item in enumerate(items):
            key = (item["node_id"], item["cycle"])
            if key in self.evidence_frozen:
                continue
            for offset in range(min(2, len(peers))):
                peer = peers[(self._crosscheck_cursor + index + offset) % len(peers)]
                try:
                    resp = await client.get(
                        f"{peer.http_url}/evidence/root",
                        params={"node_id": item["node_id"], "cycle": item["cycle"]},
                    )
                    self.stats["crosschecks"] += 1
                    if resp.status_code != 200:
                        continue
                    data = resp.json()
                    if not data.get("found"):
                        continue
                    peer_root = str(data.get("root_hash", ""))
                    if peer_root and peer_root != item["root_hash"]:
                        frozen = {
                            "node_id": item["node_id"],
                            "cycle": item["cycle"],
                            "local_root": item["root_hash"],
                            "peer_root": peer_root,
                            "peer": peer.key,
                            "detected_ms": now_ms(),
                        }
                        self.evidence_frozen[key] = frozen
                        self.logger.log("evidence_frozen", **frozen)
                        break
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.stats["crosscheck_errors"] += 1
                    continue
        self._crosscheck_cursor = (self._crosscheck_cursor + len(items)) % len(peers)
        self._prune_evidence()

    def _prune_evidence(self) -> None:
        if len(self.evidence) > 2000:
            ordered = sorted(self.evidence.items(), key=lambda kv: kv[1]["ts_ms"])
            for key, _ in ordered[: len(self.evidence) - 2000]:
                self.evidence.pop(key, None)
        # 冻结记录同样按发现时间保留最近 1000 条；它只用于去重与看板展示，
        # 长时间运行不清理会随每个冲突周期持续增长。
        if len(self.evidence_frozen) > 1000:
            ordered_frozen = sorted(
                self.evidence_frozen.items(),
                key=lambda kv: kv[1].get("detected_ms", 0),
            )
            for key, _ in ordered_frozen[: len(self.evidence_frozen) - 1000]:
                self.evidence_frozen.pop(key, None)

    # --------------------------------------------------------------- 状态
    def evidence_root(self, node_id: int, cycle: int) -> dict:
        key = (int(node_id), int(cycle))
        item = self.evidence.get(key)
        if item is None:
            return {"found": False, "node_id": int(node_id), "cycle": int(cycle)}
        return {"found": True, **item}

    def evidence_state(self) -> dict:
        items = sorted(
            self.evidence.values(), key=lambda x: (x["ts_ms"], x["node_id"], x["cycle"])
        )[-200:]
        return {
            "count": len(self.evidence),
            "items": items,
            "last": items[-1] if items else None,
            "frozen_count": len(self.evidence_frozen),
            "frozen": list(self.evidence_frozen.values())[-50:],
        }

    def state(self) -> dict:
        now = now_ms()
        peers = []
        for peer in self.registry.schedulers:
            if peer.num_id == self.scheduler.num_id:
                continue
            seen = self.peer_seen.get(peer.num_id, 0)
            peers.append(
                {
                    "key": peer.key,
                    "num_id": peer.num_id,
                    "alive": bool(seen and now - seen <= self.peer_timeout_ms),
                    "last_seen_ms": seen,
                    "age_ms": max(0, now - seen) if seen else None,
                }
            )
        roots = self.trusted.root_states(now)
        return {
            "ts_ms": now,
            "profile": self.config.profile,
            "epoch": self.epoch,
            "scheduler": self.scheduler.key,
            "scheduler_id": self.scheduler.num_id,
            "ip": self.scheduler.ip,
            "udp_port": self.scheduler.udp_port,
            "http_port": self.scheduler.http_port,
            "uptime_s": round((now - self._started_ms) / 1000.0, 1),
            "endpoint": self.endpoint.stats if self.endpoint else {},
            "peers": peers,
            "peer_alive": sum(1 for peer in peers if peer["alive"]),
            "probes_reporting": len(self.probe_seen),
            "root_count": len(roots),
            "roots": roots,
            "trusted": self.trusted.snapshot(now),
            "reputation": self.reputation.snapshot(),
            "untrusted_threshold": self.reputation.untrusted,
            "events": self.consensus.event_list(),
            "event_stats": dict(self.consensus.stats),
            "alerts": self.alerts[-20:],
            "evidence": self.evidence_state(),
            "fed": self.fedavg.state(),
            "switch": {
                "last": self.last_switch,
                "history": self.switch_history[-20:],
            },
            "last_trusted": self.last_trusted,
            "stats": dict(self.stats),
        }


def create_app(agent: SchedulerAgent) -> FastAPI:
    app = FastAPI(title=f"dns-mas-{agent.scheduler.key}", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {
            "ok": True,
            "scheduler": agent.scheduler.key,
            "uptime_s": round((now_ms() - agent._started_ms) / 1000.0, 1),
        }

    @app.get("/state")
    async def state() -> dict:
        return agent.state()

    @app.get("/trusted")
    async def trusted() -> dict:
        return agent.trusted.snapshot()

    @app.get("/reputation")
    async def reputation() -> dict:
        return {
            "scores": agent.reputation.snapshot(),
            "untrusted_threshold": agent.reputation.untrusted,
        }

    @app.get("/events")
    async def events() -> dict:
        return {
            "events": agent.consensus.event_list(),
            "stats": dict(agent.consensus.stats),
        }

    @app.get("/evidence")
    async def evidence() -> dict:
        return agent.evidence_state()

    @app.get("/evidence/root")
    async def evidence_root(node_id: int, cycle: int) -> dict:
        return agent.evidence_root(node_id, cycle)

    @app.get("/probe/{probe_id}")
    async def probe_state(probe_id: int) -> dict:
        items = [p for p in agent.trusted.probe_states() if p["probe_id"] == probe_id]
        if not items:
            raise HTTPException(status_code=404, detail="probe not found or stale")
        return {"probe_id": probe_id, "roots": items}

    @app.get("/fed")
    async def fed() -> dict:
        return agent.fedavg.state()

    @app.get("/fed/global")
    async def fed_global() -> Response:
        model = agent.fedavg.global_model
        if model is None:
            raise HTTPException(status_code=404, detail="global model not ready")
        return Response(
            content=model.SerializeToString(deterministic=True),
            media_type="application/x-protobuf",
        )

    @app.post("/fed/upload")
    async def fed_upload(request: Request) -> dict:
        body = await request.body()
        model = agent_pb2.FedModel()
        try:
            model.ParseFromString(body)
        except Exception:
            raise HTTPException(status_code=400, detail="invalid FedModel payload")
        if not agent.fedavg.on_upload(model):
            raise HTTPException(status_code=400, detail="FedModel rejected")
        return {
            "ok": True,
            "probe_id": int(model.probe_id),
            "pending": sorted(agent.fedavg.uploads),
        }

    @app.get("/switch")
    async def switch() -> dict:
        return {"last": agent.last_switch, "history": agent.switch_history[-50:]}

    return app
