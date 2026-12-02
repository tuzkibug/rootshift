"""探针上报通道：健康摘要、告警、Merkle 根广播。"""

from __future__ import annotations

from typing import Any, Callable

from src.common.crypto import ControlCrypto
from src.common.logging import JsonlLogger
from src.common.nodes import ProbeNode, Registry
from src.common.transport import UdpEndpoint
from src.proto import agent_pb2


class Reporter:
    def __init__(
        self,
        probe: ProbeNode,
        registry: Registry,
        crypto: ControlCrypto,
        config: Any,
        logger: JsonlLogger,
        on_reputation: Callable[[agent_pb2.ReputationUpdate], None] | None = None,
    ):
        self.probe = probe
        self.registry = registry
        self.crypto = crypto
        self.config = config
        self.logger = logger
        self.on_reputation = on_reputation
        self.endpoint: UdpEndpoint | None = None
        self._scheduler_addrs = registry.scheduler_addrs

    async def start(self) -> None:
        self.endpoint = UdpEndpoint(
            local_ip=self.probe.ip,
            port=0,
            crypto=self.crypto,
            on_message=self._on_message,
            logger=self.logger,
            replay_window_s=float(self.config.get_path("control.replay_window_s", 5)),
            dedup_ttl_s=float(self.config.get_path("control.dedup_ttl_s", 30)),
        )
        await self.endpoint.start()

    async def _on_message(self, env: agent_pb2.Envelope, addr: tuple[str, int]):
        if env.type == agent_pb2.MSG_REPUTATION:
            msg = agent_pb2.ReputationUpdate()
            try:
                msg.ParseFromString(env.payload)
            except Exception:
                return None
            if self.on_reputation is not None:
                self.on_reputation(msg)
        return None

    def _broadcast(self, env: agent_pb2.Envelope) -> None:
        if self.endpoint is None:
            return
        try:
            for addr in self._scheduler_addrs:
                self.endpoint.send(env, addr)
        except ValueError as exc:
            self.logger.log("send_oversize", error=str(exc), type=env.type)

    def send_health(self, summary: agent_pb2.HealthSummary) -> None:
        env = self.crypto.make_envelope(
            agent_pb2.MSG_HEALTH,
            self.probe.num_id,
            summary.SerializeToString(deterministic=True),
        )
        self._broadcast(env)

    def send_alert(self, alert: agent_pb2.Alert) -> None:
        env = self.crypto.make_envelope(
            agent_pb2.MSG_ALERT,
            self.probe.num_id,
            alert.SerializeToString(deterministic=True),
        )
        self._broadcast(env)

    def send_evidence_root(self, evidence: agent_pb2.EvidenceRoot) -> None:
        env = self.crypto.make_envelope(
            agent_pb2.MSG_EVIDENCE_ROOT,
            self.probe.num_id,
            evidence.SerializeToString(deterministic=True),
        )
        self._broadcast(env)

    def close(self) -> None:
        if self.endpoint is not None:
            self.endpoint.close()
            self.endpoint = None
