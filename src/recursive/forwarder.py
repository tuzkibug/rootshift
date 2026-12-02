"""递归侧 DNS 转发与缓存。

- 监听 127.0.0.21:53，接收 Unbound 转发或 loadgen 直连；
- 每个根一条独立 UDP 通道，按 DNS ID 匹配响应，超时重试；
- LRU + TTL 缓存，缓存命中的响应按已过时间递减 TTL；
- 切换期间由 SwitchController.choose_root() 按 Sigmoid 权重选择上游；
- 记录用户侧 Success / P95 以及切换期间的逐秒上游成功率。
"""

from __future__ import annotations

import asyncio
import random
import socket
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Callable

from dnslib import DNSHeader, DNSRecord, QTYPE

from src.common.clock import mono_ms, now_ms
from src.common.logging import JsonlLogger
from src.common.nodes import RecursiveNode, Registry, RootNode
from src.recursive.passive import PassiveMonitor


class _ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, forwarder: "DnsForwarder"):
        self.forwarder = forwarder

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.forwarder.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.forwarder.on_client_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.forwarder.logger.log("client_udp_error", error=str(exc))


class _UpstreamProtocol(asyncio.DatagramProtocol):
    def __init__(self, channel: "RootChannel"):
        self.channel = channel

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.channel.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.channel.on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.channel.errors += 1


class RootChannel:
    """单个根的一条 UDP 通道；按 DNS ID 复用。"""

    def __init__(self, root: RootNode, local_ip: str):
        self.root = root
        self.local_ip = local_ip
        self.transport: asyncio.DatagramTransport | None = None
        self.pending: dict[int, tuple[asyncio.Future, int]] = {}
        self._next_id = random.randint(0, 65535)
        self.sent = 0
        self.recv = 0
        self.timeouts = 0
        self.errors = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _UpstreamProtocol(self),
            local_addr=(self.local_ip, 0),
            family=socket.AF_INET,
        )

    def _alloc_id(self) -> int:
        for _ in range(65536):
            self._next_id = (self._next_id + 1) & 0xFFFF
            if self._next_id not in self.pending:
                return self._next_id
        raise RuntimeError("DNS ID 空间耗尽")

    def on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            response = DNSRecord.parse(data)
        except Exception:
            self.errors += 1
            return
        self.recv += 1
        entry = self.pending.pop(int(response.header.id), None)
        if entry is None:
            return
        future, _ = entry
        if not future.done():
            future.set_result(response)

    async def query(
        self,
        qname: str,
        qtype: str,
        timeout_s: float,
        retries: int,
    ) -> tuple[DNSRecord, float]:
        if self.transport is None:
            raise RuntimeError(f"根通道 {self.root.key} 未启动")
        query = DNSRecord.question(qname, qtype)
        qid = self._alloc_id()
        query.header.id = qid
        wire = query.pack()
        loop = asyncio.get_running_loop()
        start = mono_ms()
        last_error: Exception | None = None
        for _ in range(max(0, int(retries)) + 1):
            future: asyncio.Future = loop.create_future()
            self.pending[qid] = (future, start)
            try:
                self.transport.sendto(wire, self.root.dns_addr)
                self.sent += 1
                response = await asyncio.wait_for(asyncio.shield(future), timeout_s)
                return response, float(mono_ms() - start)
            except asyncio.TimeoutError as exc:
                self.timeouts += 1
                last_error = exc
                entry = self.pending.get(qid)
                if entry is not None and entry[0] is future:
                    self.pending.pop(qid, None)
                if not future.done():
                    future.cancel()
            except Exception as exc:
                last_error = exc
                self.pending.pop(qid, None)
                if not future.done():
                    future.cancel()
                break
        raise TimeoutError(f"{self.root.key} 查询超时：{qname} {qtype}") from last_error

    def close(self) -> None:
        for future, _ in list(self.pending.values()):
            if not future.done():
                future.cancel()
        self.pending.clear()
        if self.transport is not None:
            self.transport.close()
            self.transport = None

    def stats(self) -> dict:
        return {
            "root": self.root.key,
            "ip": self.root.ip,
            "sent": self.sent,
            "recv": self.recv,
            "pending": len(self.pending),
            "timeouts": self.timeouts,
            "errors": self.errors,
        }


class UpstreamPool:
    def __init__(self, roots: list[RootNode], local_ip: str):
        self.channels = {root.key: RootChannel(root, local_ip) for root in roots}

    async def start(self) -> None:
        for channel in self.channels.values():
            await channel.start()

    async def query(
        self,
        root_key: str,
        qname: str,
        qtype: str,
        timeout_s: float,
        retries: int,
    ) -> tuple[DNSRecord, float]:
        channel = self.channels.get(root_key)
        if channel is None:
            raise KeyError(f"未知根通道：{root_key}")
        return await channel.query(qname, qtype, timeout_s, retries)

    def stats(self) -> list[dict]:
        return [channel.stats() for channel in self.channels.values()]

    def close(self) -> None:
        for channel in self.channels.values():
            channel.close()


@dataclass
class CacheEntry:
    wire: bytes
    stored_mono: int
    expiry_mono: int
    ttl_s: int


class DnsCache:
    """LRU + TTL 缓存；额外记录最近命中率供切换前就绪度判断。"""

    def __init__(self, max_entries: int = 200000, hit_window_s: float = 10.0):
        self.max_entries = max(1, int(max_entries))
        self.hit_window_ms = int(hit_window_s * 1000)
        self._data: OrderedDict[tuple[str, str], CacheEntry] = OrderedDict()
        self._recent: deque[tuple[int, bool]] = deque()
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple[str, str]) -> CacheEntry | None:
        now = mono_ms()
        entry = self._data.get(key)
        if entry is None or now >= entry.expiry_mono:
            if entry is not None:
                self._data.pop(key, None)
            self.misses += 1
            self._record(False)
            return None
        self._data.move_to_end(key)
        self.hits += 1
        self._record(True)
        return entry

    def peek(self, key: tuple[str, str]) -> bool:
        """只读检查缓存是否有效，不影响命中率统计，供预热就绪度检查。"""
        entry = self._data.get(key)
        if entry is None:
            return False
        if mono_ms() >= entry.expiry_mono:
            self._data.pop(key, None)
            return False
        return True

    def put(self, key: tuple[str, str], wire: bytes, ttl_s: int) -> None:
        if ttl_s <= 0:
            return
        now = mono_ms()
        self._data[key] = CacheEntry(
            wire=wire,
            stored_mono=now,
            expiry_mono=now + int(ttl_s) * 1000,
            ttl_s=int(ttl_s),
        )
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)

    def _record(self, hit: bool) -> None:
        now = now_ms()
        self._recent.append((now, hit))
        cutoff = now - self.hit_window_ms
        while self._recent and self._recent[0][0] < cutoff:
            self._recent.popleft()

    def recent_hit_rate(self) -> float:
        now = now_ms()
        cutoff = now - self.hit_window_ms
        while self._recent and self._recent[0][0] < cutoff:
            self._recent.popleft()
        if not self._recent:
            return 0.0
        return sum(1 for _, hit in self._recent if hit) / len(self._recent)

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "entries": len(self._data),
            "max_entries": self.max_entries,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "recent_hit_rate": round(self.recent_hit_rate(), 4),
        }


class DnsForwarder:
    def __init__(
        self,
        recursive: RecursiveNode,
        registry: Registry,
        config: Any,
        logger: JsonlLogger,
    ):
        self.recursive = recursive
        self.registry = registry
        self.config = config
        self.logger = logger
        self.timeout_s = float(config.get_path("recursive.upstream_timeout_s", 0.5))
        # 切换期单根超时：过短会把递归自身的排队延迟误判为目标根失败，
        # 导致正常切换被回滚；加长到 0.35s 仍远小于 2.5s 的回滚验收窗口。
        self.switch_query_timeout_s = float(
            config.get_path("recursive.switch_query_timeout_s", 0.35)
        )
        # 高故障率下限制上游事件日志速率，避免同步写盘拖慢事件循环。
        self.event_log_per_second = max(
            0, int(config.get_path("recursive.event_log_per_second", 5))
        )
        self._event_log_second = -1
        self._event_log_counts: dict[str, int] = {}
        self._event_log_suppressed = 0
        self.retries = int(config.get_path("recursive.retries", 2))
        self.initial_root = str(config.get_path("recursive.initial_root", "public"))
        self.passive = PassiveMonitor(
            window_s=float(config.get_path("recursive.health_window_s", 10.0)),
            verify_window_s=60.0,
        )
        self.cache = DnsCache(
            max_entries=int(config.get_path("recursive.cache_size", 200000)),
            hit_window_s=10.0,
        )
        self.pool = UpstreamPool(list(registry.roots.values()), recursive.ip)
        self.transport: asyncio.DatagramTransport | None = None
        self.switch_recording = False
        self.switch_target_key: str | None = None
        # 切换期的原根，用于“目标根失败时回退原根 / 原根失败时提前借用目标根”
        self.switch_original_key: str | None = None
        self._root_selector: Callable[[], str] = lambda: self.initial_root
        self._tasks: set[asyncio.Task] = set()
        self._stop = asyncio.Event()
        self.prefetch_ok = 0
        self.prefetch_fail = 0

    def set_selector(self, selector: Callable[[], str]) -> None:
        self._root_selector = selector

    def _log_upstream_event(self, event: str, root: str, **fields: Any) -> None:
        """限制高故障率下的上游事件日志速率。

        JsonlLogger 每条日志都会 flush；故障注入时每秒数百条失败日志
        会占用事件循环并拖慢正常查询。这里按秒限流并输出抑制计数，
        保留排障样本的同时把日志开销压到常数级。
        """
        second = int(mono_ms() / 1000.0)
        if second != self._event_log_second:
            if self._event_log_suppressed:
                self.logger.log(
                    "upstream_event_suppressed",
                    second=self._event_log_second,
                    suppressed=self._event_log_suppressed,
                )
            self._event_log_second = second
            self._event_log_counts.clear()
            self._event_log_suppressed = 0
        count = self._event_log_counts.get(event, 0)
        self._event_log_counts[event] = count + 1
        if count < self.event_log_per_second:
            self.logger.log(event, root=root, **fields)
        else:
            self._event_log_suppressed += 1

    def selector_root(self) -> str:
        try:
            return self._root_selector()
        except Exception:
            return self.initial_root

    async def start(self) -> None:
        await self.pool.start()
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _ClientProtocol(self),
            local_addr=(self.recursive.ip, self.recursive.dns_port),
            family=socket.AF_INET,
        )
        self.logger.log(
            "dns_started",
            ip=self.recursive.ip,
            port=self.recursive.dns_port,
            initial_root=self.initial_root,
        )

    def on_client_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._stop.is_set():
            return
        try:
            request = DNSRecord.parse(data)
        except Exception:
            self.logger.log("client_parse_error", src=f"{addr[0]}:{addr[1]}")
            return
        if request.header.qr or request.q is None:
            return
        # 缓存命中（约 85%）直接在 UDP 回调里同步应答，避免高 QPS 下
        # 每秒创建上千个任务拖慢事件循环；只有未命中才进入异步上游路径。
        qname = str(request.q.qname).rstrip(".").lower()
        try:
            qtype = QTYPE[request.q.qtype]
        except KeyError:
            qtype = str(request.q.qtype)
        key = (qname, qtype)
        entry = self.cache.get(key)
        if entry is not None and self._serve_cached(request, entry, addr):
            return
        task = asyncio.create_task(self._handle_client(request, addr, qname, qtype, key))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _serve_cached(self, request: DNSRecord, entry: "CacheEntry", addr: tuple[str, int]) -> bool:
        """同步回放缓存响应；缓存损坏时返回 False 交由上游路径处理。"""
        try:
            response = DNSRecord.parse(entry.wire)
            age_s = max(0, (mono_ms() - entry.stored_mono) // 1000)
            self._age_ttls(response, age_s)
            response.header.id = request.header.id
            response.header.qr = 1
            response.header.ra = 1
            self._send(response.pack(), addr)
            self.passive.record_user(None, True, 0.0, int(response.header.rcode))
            return True
        except Exception:
            return False

    async def _handle_client(
        self,
        request: DNSRecord,
        addr: tuple[str, int],
        qname: str,
        qtype: str,
        key: tuple[str, str],
    ) -> None:
        # 未命中路径已经查过一次缓存，这里只处理上游查询。

        root_key = self.selector_root()
        if root_key not in self.pool.channels:
            root_key = self.initial_root

        # 切换期间的单根超时缩短且不重传，为跨根回退留出用户可接受的时间；
        # 正常运行时保持配置的 500ms×3，避免牺牲稳定性。
        switch_target = self.switch_target_key if self.switch_recording else None
        query_timeout_s = self.timeout_s
        query_retries = self.retries
        attempt_roots = [root_key]
        if self.switch_recording and switch_target:
            query_timeout_s = min(self.timeout_s, self.switch_query_timeout_s)
            query_retries = 0
            fallback = (
                self.switch_original_key
                if root_key == switch_target
                else switch_target
            )
            if (
                fallback
                and fallback != root_key
                and fallback in self.pool.channels
            ):
                attempt_roots.append(fallback)

        start = mono_ms()
        success = False
        rcode = 2
        served_root = root_key
        last_response: DNSRecord | None = None
        target_attempted = False
        target_success = False
        target_rtt_ms = 0.0
        # 仅统计“按 Sigmoid 权重选中目标根”的请求；原根故障后的跨根回退
        # 属于救援流量，若计入会把原根的故障算到目标根头上。
        target_is_primary = bool(
            self.switch_recording and switch_target and root_key == switch_target
        )

        for attempt_root in attempt_roots:
            attempt_start = mono_ms()
            try:
                response, _ = await self.pool.query(
                    attempt_root,
                    qname,
                    qtype,
                    query_timeout_s,
                    query_retries,
                )
                attempt_rtt = float(mono_ms() - attempt_start)
                rcode = int(response.header.rcode)
                last_response = response
                if attempt_root == switch_target and target_is_primary:
                    target_attempted = True
                    target_success = rcode == 0
                    target_rtt_ms = attempt_rtt
                if rcode == 0:
                    success = True
                    served_root = attempt_root
                    ttl_s = self._min_ttl(response)
                    self.cache.put(key, response.pack(), ttl_s)
                    break
                self._log_upstream_event(
                    "upstream_rcode",
                    attempt_root,
                    qname=qname,
                    qtype=qtype,
                    rcode=rcode,
                    fallback=(len(attempt_roots) > 1 and attempt_root != attempt_roots[-1]),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                attempt_rtt = float(mono_ms() - attempt_start)
                if attempt_root == switch_target and target_is_primary:
                    target_attempted = True
                    target_success = False
                    target_rtt_ms = attempt_rtt
                self._log_upstream_event(
                    "upstream_failure",
                    attempt_root,
                    qname=qname,
                    qtype=qtype,
                    error=repr(exc),
                    fallback=(len(attempt_roots) > 1 and attempt_root != attempt_roots[-1]),
                )

        rtt_ms = float(mono_ms() - start)
        try:
            if success:
                assert last_response is not None
                last_response.header.id = request.header.id
                last_response.header.qr = 1
                last_response.header.ra = 1
                self._send(last_response.pack(), addr)
            elif last_response is not None:
                # 上游返回了非零 RCODE（如 SERVFAIL），原样回传，便于用户侧观察
                last_response.header.id = request.header.id
                last_response.header.qr = 1
                last_response.header.ra = 1
                self._send(last_response.pack(), addr)
            else:
                self._send(self._servfail(request), addr)
        finally:
            # 用户侧指标按“实际提供答案的根”归属；全部失败则归属首选根。
            self.passive.record_user(
                served_root if success else root_key, success, rtt_ms, rcode
            )
            if self.switch_recording:
                # 回滚判据只看真正路由到目标根的尝试，避免原根故障把目标根"拖下水"。
                if target_attempted:
                    self.passive.record_switch(
                        target_success,
                        target_rtt_ms,
                        is_target=True,
                    )
                self.passive.record_switch(success, rtt_ms, overall=True)

    @staticmethod
    def _servfail(request: DNSRecord) -> bytes:
        response = DNSRecord(
            DNSHeader(
                id=request.header.id,
                qr=1,
                aa=0,
                ra=1,
                rcode=2,
            ),
            q=request.q,
        )
        return response.pack()

    def _send(self, wire: bytes, addr: tuple[str, int]) -> None:
        if self.transport is not None:
            self.transport.sendto(wire, addr)

    @staticmethod
    def _age_ttls(response: DNSRecord, age_s: int) -> None:
        if age_s <= 0:
            return
        for section in (response.rr, response.auth, response.ar):
            for record in section:
                if record.rtype == QTYPE.OPT:
                    continue
                record.ttl = max(1, int(record.ttl) - int(age_s))

    @staticmethod
    def _min_ttl(response: DNSRecord) -> int:
        ttls: list[int] = []
        for section in (response.rr, response.auth, response.ar):
            for record in section:
                if record.rtype == QTYPE.OPT:
                    continue
                ttls.append(int(record.ttl))
        if not ttls:
            return 10
        return max(1, min(300, min(ttls)))

    async def prefetch(self, root_key: str, qname: str, qtype: str = "A") -> bool:
        try:
            response, _ = await self.pool.query(
                root_key, qname, qtype, self.timeout_s, self.retries
            )
            if int(response.header.rcode) != 0:
                self.prefetch_fail += 1
                return False
            self.cache.put(
                (qname.rstrip(".").lower(), qtype),
                response.pack(),
                self._min_ttl(response),
            )
            self.prefetch_ok += 1
            return True
        except asyncio.CancelledError:
            raise
        except Exception:
            self.prefetch_fail += 1
            return False

    async def verify_owner(self, root_key: str, tld: str) -> tuple[bool, str]:
        response, _ = await self.pool.query(
            root_key,
            f"_owner.{tld}",
            "TXT",
            min(self.timeout_s, 0.8),
            0,
        )
        parts: list[str] = []
        for record in response.rr:
            if record.rtype != QTYPE.TXT:
                continue
            # dnslib 的 RR 不可迭代，TXT rdata 暴露 data（bytes 列表）；
            # 兼容旧版 strings 属性。
            chunks = getattr(record.rdata, "data", None) or getattr(
                record.rdata, "strings", None
            ) or []
            parts.append(b"".join(chunks).decode("utf-8", "replace"))
        text = "|".join(parts)
        return text.startswith(f"owner={tld}-registry;"), text

    def stats(self) -> dict:
        return {
            "timeout_s": self.timeout_s,
            "retries": self.retries,
            "cache": self.cache.stats(),
            "prefetch_ok": self.prefetch_ok,
            "prefetch_fail": self.prefetch_fail,
            "upstream": self.pool.stats(),
        }

    async def stop(self) -> None:
        self._stop.set()
        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()
        self.pool.close()
        if self.transport is not None:
            self.transport.close()
            self.transport = None
        self.logger.log("dns_stopped")
