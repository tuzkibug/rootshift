"""用户态 DNS 采集回退与公共统计存储。

BCC/eBPF 不可用（内核无 BTF、无特权或编译失败）时，使用 AF_PACKET
原始套接字在 lo 上抓包。解析口径与 eBPF 路径完全一致：五元组 + DNS ID
配对请求/响应，按根统计可用率、RCODE 与 P95。

lo 上每个报文会收到 OUTGOING 与 HOST 两份，这里用 recvfrom 返回的
PACKET_OUTGOING 标志丢弃其中一份。
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable


@dataclass
class RootMetrics:
    key: str
    ip: str
    queries: int = 0
    responses: int = 0
    successes: int = 0
    timeouts: int = 0
    rcodes: dict[int, int] = field(default_factory=dict)
    last_ms: int = 0
    query_ts: list[float] = field(default_factory=list)
    success_ts: list[float] = field(default_factory=list)
    latency_ts: list[tuple[float, float]] = field(default_factory=list)

    def note_query(self, ts: float) -> None:
        self.queries += 1
        self.last_ms = int(ts * 1000)
        self.query_ts.append(ts)

    def note_response(self, ts: float, rtt_ms: float, rcode: int) -> None:
        self.responses += 1
        self.last_ms = int(ts * 1000)
        self.rcodes[rcode] = self.rcodes.get(rcode, 0) + 1
        if rcode == 0:
            self.successes += 1
            self.success_ts.append(ts)
        if rtt_ms > 0:
            self.latency_ts.append((ts, rtt_ms))

    def prune(self, now: float, window_s: float = 10.0) -> None:
        cutoff = now - window_s
        self.query_ts = [ts for ts in self.query_ts if ts >= cutoff]
        self.success_ts = [ts for ts in self.success_ts if ts >= cutoff]
        self.latency_ts = [(ts, rtt) for ts, rtt in self.latency_ts if ts >= cutoff]

    def snapshot(self, now: float, window_s: float = 10.0) -> dict:
        self.prune(now, window_s)
        latencies = sorted(rtt for _, rtt in self.latency_ts)
        attempts = len(self.query_ts)
        successes = len(self.success_ts)
        last_1s = now - 1.0
        return {
            "key": self.key,
            "ip": self.ip,
            "queries": self.queries,
            "responses": self.responses,
            "successes": self.successes,
            "timeouts": self.timeouts,
            "qps": sum(1 for ts in self.query_ts if ts >= last_1s),
            "window_attempts": attempts,
            "window_successes": successes,
            "availability": round(min(1.0, successes / attempts), 4) if attempts else 1.0,
            "p95_ms": round(_percentile(latencies, 0.95), 2),
            "rcodes": {str(k): v for k, v in sorted(self.rcodes.items())},
            "last_ms": self.last_ms,
        }


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return values[0]
    rank = (len(values) - 1) * max(0.0, min(1.0, p))
    lo = int(rank)
    hi = min(len(values) - 1, lo + 1)
    return values[lo] + (values[hi] - values[lo]) * (rank - lo)


class MetricsStore:
    """线程安全的请求/响应配对与聚合。"""

    def __init__(self, roots: dict[str, str], timeout_s: float = 3.0):
        self.roots = dict(roots)
        self.ip_to_key = {ip: key for key, ip in self.roots.items()}
        self.timeout_s = timeout_s
        self.pending: dict[tuple, tuple[float, str]] = {}
        self.metrics = {
            key: RootMetrics(key=key, ip=ip) for key, ip in self.roots.items()
        }
        self.lock = threading.Lock()
        self.events = 0
        self.packets = 0
        self.unmatched = 0
        self.last_event_ms = 0
        self.started = time.monotonic()

    def on_event(
        self,
        ts: float,
        src_ip: str,
        dst_ip: str,
        sport: int,
        dport: int,
        dns_id: int,
        qr: int,
        rcode: int,
    ) -> None:
        self.packets += 1
        if qr == 0 and dport == 53:
            root_key = self.ip_to_key.get(dst_ip)
            if root_key is None:
                return
            self.events += 1
            key = (src_ip, dst_ip, sport, dport, dns_id)
            with self.lock:
                self.pending[key] = (ts, root_key)
                self.metrics[root_key].note_query(ts)
                self.last_event_ms = int(ts * 1000)
            return
        if qr == 1 and sport == 53:
            root_key = self.ip_to_key.get(src_ip)
            if root_key is None:
                return
            self.events += 1
            key = (dst_ip, src_ip, dport, sport, dns_id)
            with self.lock:
                entry = self.pending.pop(key, None)
                if entry is None:
                    self.unmatched += 1
                    return
                sent_ts, _ = entry
                now = time.monotonic()
                rtt_ms = max(0.0, (now - sent_ts) * 1000.0) if ts <= 0 else max(
                    0.0, (ts - sent_ts) * 1000.0
                )
                self.metrics[root_key].note_response(now, rtt_ms, rcode)
                self.last_event_ms = int(now * 1000)

    def prune(self) -> None:
        now = time.monotonic()
        with self.lock:
            stale = [
                key
                for key, (ts, _) in self.pending.items()
                if now - ts > self.timeout_s
            ]
            for key in stale:
                _, root_key = self.pending.pop(key)
                self.metrics[root_key].timeouts += 1

    def snapshot(self) -> dict:
        self.prune()
        now = time.monotonic()
        roots: list[dict] = []
        with self.lock:
            for item in self.metrics.values():
                item.prune(now)
                roots.append(item.snapshot(now))
        total_attempts = sum(item["window_attempts"] for item in roots)
        total_success = sum(item["window_successes"] for item in roots)
        lat = []
        with self.lock:
            for item in self.metrics.values():
                lat.extend(rtt for _, rtt in item.latency_ts)
        overall = {
            "qps": sum(item["qps"] for item in roots),
            "window_attempts": total_attempts,
            "window_successes": total_success,
            "availability": (
                round(min(1.0, total_success / total_attempts), 4)
                if total_attempts
                else 1.0
            ),
            "p95_ms": round(_percentile(sorted(lat), 0.95), 2),
        }
        return {
            "ts_ms": int(time.time() * 1000),
            "uptime_s": round(now - self.started, 1),
            "packets": self.packets,
            "events": self.events,
            "unmatched": self.unmatched,
            "pending": len(self.pending),
            "last_event_ms": self.last_event_ms,
            "overall": overall,
            "roots": roots,
        }


class UserspaceCapture:
    """AF_PACKET 原始套接字回退采集。"""

    ETH_P_ALL = 0x0003
    PACKET_OUTGOING = 4

    def __init__(
        self,
        store: MetricsStore,
        iface: str = "lo",
        on_error: Callable[[str], None] | None = None,
    ):
        self.store = store
        self.iface = iface
        self.on_error = on_error
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.error = ""

    def start(self) -> None:
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(self.ETH_P_ALL))
        self.sock.settimeout(1.0)
        self.sock.bind((self.iface, 0))
        self.thread = threading.Thread(target=self._loop, name="dns-userspace-capture", daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        assert self.sock is not None
        while not self.stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self.stop_event.is_set():
                    self.error = repr(exc)
                    if self.on_error:
                        self.on_error(self.error)
                return
            try:
                if len(addr) >= 3 and int(addr[2]) == self.PACKET_OUTGOING:
                    continue
                event = parse_frame(data)
                if event is not None:
                    self.store.on_event(time.monotonic(), *event)
            except Exception:
                continue

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None


def parse_frame(data: bytes) -> tuple | None:
    """解析 Ethernet + IPv4 + UDP + DNS 头，返回 store.on_event 参数。"""
    if len(data) < 14 + 20 + 8 + 12:
        return None
    eth_proto = struct.unpack("!H", data[12:14])[0]
    if eth_proto != 0x0800:
        return None
    ip = data[14:]
    version_ihl = ip[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl + 8 + 12:
        return None
    if ip[9] != 17:
        return None
    src_ip = socket.inet_ntoa(ip[12:16])
    dst_ip = socket.inet_ntoa(ip[16:20])
    udp = ip[ihl:]
    sport, dport = struct.unpack("!HH", udp[0:4])
    if sport != 53 and dport != 53:
        return None
    dns = udp[8:]
    dns_id = struct.unpack("!H", dns[0:2])[0]
    flags1 = dns[2]
    flags2 = dns[3]
    qr = flags1 >> 7
    rcode = flags2 & 0x0F
    return src_ip, dst_ip, sport, dport, dns_id, qr, rcode
