"""UDP + Protobuf + HMAC 控制面传输。

特性：
- 发送前签名，接收后验签；
- 按 (node_id, nonce) 去重，重传请求命中缓存时重发原响应；
- 时间戳 ±replay_window 拒绝重放；
- 请求默认 500ms 超时、最多 3 次尝试；
- 控制面消息超过 128B 直接拒绝，保持协议预算一致。
"""

from __future__ import annotations

import asyncio
import socket
from collections import OrderedDict
from typing import Awaitable, Callable

from src.proto import agent_pb2

from .clock import mono_ms, now_ms
from .crypto import ControlCrypto
from .logging import JsonlLogger

MessageHandler = Callable[
    [agent_pb2.Envelope, tuple[str, int]],
    Awaitable[agent_pb2.Envelope | None],
]


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, endpoint: "UdpEndpoint"):
        self.endpoint = endpoint

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.endpoint.transport = transport
        self.endpoint.local_addr = transport.get_extra_info("sockname")

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.endpoint._on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.endpoint._log("udp_error", error=str(exc))

    def connection_lost(self, exc: Exception | None) -> None:
        if exc:
            self.endpoint._log("udp_connection_lost", error=str(exc))


class UdpEndpoint:
    def __init__(
        self,
        local_ip: str,
        port: int,
        crypto: ControlCrypto,
        on_message: MessageHandler | None = None,
        logger: JsonlLogger | None = None,
        replay_window_s: float = 5.0,
        dedup_ttl_s: float = 30.0,
    ):
        self.local_ip = local_ip
        self.port = int(port)
        self.crypto = crypto
        self.on_message = on_message
        self.logger = logger
        self.replay_window_ms = int(replay_window_s * 1000)
        self.dedup_ttl_ms = int(dedup_ttl_s * 1000)
        self.transport: asyncio.DatagramTransport | None = None
        self.local_addr: tuple[str, int] | None = None
        self._seen: OrderedDict[tuple[int, bytes], int] = OrderedDict()
        self._responses: OrderedDict[tuple[int, bytes], tuple[int, bytes]] = OrderedDict()
        self._pending: dict[int, list[asyncio.Future]] = {}
        self._tasks: set[asyncio.Task] = set()
        self._closed = False
        self._sent = 0
        self._recv = 0
        self._rejected = 0

    async def start(self) -> tuple[str, int]:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _Protocol(self),
            local_addr=(self.local_ip, self.port),
            family=socket.AF_INET,
        )
        return self.local_addr or (self.local_ip, self.port)

    def _log(self, event: str, **fields) -> None:
        if self.logger is not None:
            self.logger.log(event, **fields)

    def _prune(self) -> None:
        now = mono_ms()
        while self._seen:
            key, expiry = next(iter(self._seen.items()))
            if expiry >= now:
                break
            self._seen.popitem(last=False)
        while self._responses:
            key, (expiry, _) = next(iter(self._responses.items()))
            if expiry >= now:
                break
            self._responses.popitem(last=False)

    def _on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._closed:
            return
        self._recv += 1
        env = self.crypto.decode(data)
        if env is None:
            self._rejected += 1
            self._log("reject_signature", addr=f"{addr[0]}:{addr[1]}", size=len(data))
            return
        if abs(now_ms() - int(env.ts_ms)) > self.replay_window_ms:
            self._rejected += 1
            self._log("reject_replay", node_id=env.node_id, type=env.type)
            return

        self._prune()
        key = (int(env.node_id), bytes(env.nonce))
        if key in self._seen:
            cached = self._responses.get(key)
            if cached is not None and self.transport is not None:
                self.transport.sendto(cached[1], addr)
                self._log("dedup_resend", node_id=env.node_id, type=env.type)
            return
        self._seen[key] = mono_ms() + self.dedup_ttl_ms

        # 响应先匹配等待中的请求，避免同类型请求与响应混在一起
        pending = self._pending.get(int(env.type))
        if pending:
            while pending:
                fut = pending.pop(0)
                if not fut.done():
                    fut.set_result(env)
                    return

        task = asyncio.create_task(self._handle(env, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle(self, env: agent_pb2.Envelope, addr: tuple[str, int]) -> None:
        if self.on_message is None:
            return
        key = (int(env.node_id), bytes(env.nonce))
        try:
            response = await self.on_message(env, addr)
            if response is None:
                return
            self.crypto.sign_envelope(response)
            payload = self.crypto.encode(response)
            self._responses[key] = (mono_ms() + self.dedup_ttl_ms, payload)
            if self.transport is not None and not self._closed:
                self.transport.sendto(payload, addr)
        except Exception as exc:  # 单个消息处理失败不应拖垮整个端点
            self._log(
                "handler_error",
                node_id=env.node_id,
                type=env.type,
                error=repr(exc),
            )

    def send(self, env: agent_pb2.Envelope, addr: tuple[str, int]) -> int:
        if self.transport is None or self._closed:
            raise RuntimeError("UDP 端点尚未启动")
        self.crypto.sign_envelope(env)
        data = self.crypto.encode(env)
        self.transport.sendto(data, addr)
        self._sent += 1
        return len(data)

    async def request(
        self,
        env: agent_pb2.Envelope,
        addr: tuple[str, int],
        expected_type: int,
        timeout_s: float = 0.5,
        retries: int = 3,
    ) -> agent_pb2.Envelope | None:
        """发送请求并等待指定类型响应；同一请求使用同一 nonce，便于去重缓存。"""
        if self.transport is None or self._closed:
            raise RuntimeError("UDP 端点尚未启动")
        self.crypto.sign_envelope(env)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        expected_type = int(expected_type)
        self._pending.setdefault(expected_type, []).append(fut)
        data = self.crypto.encode(env)
        try:
            for _ in range(max(1, int(retries))):
                if fut.done():
                    return fut.result()
                self.transport.sendto(data, addr)
                self._sent += 1
                try:
                    return await asyncio.wait_for(asyncio.shield(fut), timeout_s)
                except asyncio.TimeoutError:
                    continue
        finally:
            waiting = self._pending.get(expected_type)
            if waiting and fut in waiting:
                waiting.remove(fut)
            if not fut.done():
                fut.cancel()
        return None

    @property
    def stats(self) -> dict:
        return {
            "sent": self._sent,
            "recv": self._recv,
            "rejected": self._rejected,
            "local": f"{self.local_ip}:{self.port if self.port else (self.local_addr or (0, 0))[1]}",
        }

    def close(self) -> None:
        self._closed = True
        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()
        for pending in self._pending.values():
            for fut in pending:
                if not fut.done():
                    fut.cancel()
        self._pending.clear()
        if self.transport is not None:
            self.transport.close()
            self.transport = None


def build_request(crypto: ControlCrypto, msg_type: int, node_id: int, msg) -> agent_pb2.Envelope:
    """构造带业务载荷的信封。"""
    payload = msg.SerializeToString(deterministic=True) if msg is not None else b""
    return crypto.make_envelope(msg_type=msg_type, node_id=node_id, payload=payload)


def parse_payload(env: agent_pb2.Envelope, msg_cls):
    """解析业务载荷；失败返回 None。"""
    msg = msg_cls()
    try:
        msg.ParseFromString(env.payload)
    except Exception:
        return None
    return msg
