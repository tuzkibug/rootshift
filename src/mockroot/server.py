"""模拟根 DNS 服务进程。

启动示例：
    python -m src.mockroot.server --root public
    python -m src.mockroot.server --root self
"""

from __future__ import annotations

import argparse
import asyncio
import re
import signal
from typing import Any

from dnslib import A, DNSHeader, DNSRecord, EDNS0, QTYPE, RR

from src.common.config import get_config
from src.common.http_api import ApiServer
from src.common.logging import get_logger
from src.common.nodes import Registry, RootNode
from src.common.runtime import tune_gc

from .control import create_app
from .faults import FaultState
from .zones import (
    TLDS,
    fqdn,
    glue_ip,
    hotspot_ip,
    normalize_name,
    ns_name,
    ownership_txt_rr,
    root_glue_rrs,
    root_ns_rrs,
    root_soa_rr,
    tld_glue_rrs,
    tld_ns_rrs,
)


class _DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: "MockRootServer"):
        self.server = server

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.server.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.server.on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.server.logger.log("dns_error", error=str(exc))


class MockRootServer:
    def __init__(self, root: RootNode, config: Any):
        self.root = root
        self.config = config
        self.state = FaultState(
            base_delay_ms=root.base_latency_ms,
            base_load=root.base_load,
            cpu_load=root.base_load,
            bandwidth_load=root.base_load,
            serial_interval_s=float(
                config.get_path("mockroot.serial_interval_s", 45.0)
            ),
        )
        token = config.get_path("mockroot.control_token")
        if not token:
            raise ValueError("缺少 mockroot.control_token；请运行 scripts/gen_demo_keys.py")
        self.token = str(token)
        self.logger = get_logger(f"mockroot-{root.key}")
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task] = set()
        self._api: ApiServer | None = None
        self._stats_task: asyncio.Task | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _DnsProtocol(self),
            local_addr=(self.root.ip, self.root.dns_port),
        )
        self._api = ApiServer(
            create_app(self),
            self.root.ip,
            self.root.control_port,
            name=f"mockroot-{self.root.key}",
        )
        await self._api.start()
        self._stats_task = asyncio.create_task(self._stats_loop(), name="mockroot-stats")
        self.logger.log(
            "started",
            root=self.root.key,
            ip=self.root.ip,
            dns_port=self.root.dns_port,
            control_port=self.root.control_port,
        )

    async def stop(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()
        if self._stats_task is not None:
            self._stats_task.cancel()
            self._stats_task = None
        if self._api is not None:
            await self._api.stop()
            self._api = None
        if self.transport is not None:
            self.transport.close()
            self.transport = None
        self.logger.log("stopped", root=self.root.key)

    def on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip, _ = addr
        self.state.note_query()
        try:
            request = DNSRecord.parse(data)
        except Exception:
            return
        self.state.tick_serial()
        if self.state.should_drop(src_ip):
            self.state.dropped += 1
            return
        delay_ms = self.state.delay_for(src_ip)
        task = asyncio.create_task(self._respond(request, addr, delay_ms))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _respond(self, request: DNSRecord, addr: tuple[str, int], delay_ms: int) -> None:
        try:
            if delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000.0)
            if self.transport is None:
                return
            if self.state.should_servfail(addr[0]):
                reply = DNSRecord(
                    DNSHeader(id=request.header.id, qr=1, aa=1, ra=0, rcode=2),
                    q=request.q,
                )
                self.state.servfail += 1
            else:
                reply = self.build_response(request)
                self.state.served += 1
            self.transport.sendto(reply.pack(), addr)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.log("respond_error", src=f"{addr[0]}:{addr[1]}", error=repr(exc))

    def _is_corrupt(self, tld: str, kind: str) -> bool:
        if tld not in self.state.corrupt_tlds:
            return False
        return not self.state.corrupt_records or kind in self.state.corrupt_records

    def build_response(self, request: DNSRecord) -> DNSRecord:
        qname = normalize_name(str(request.q.qname))
        try:
            qtype = QTYPE[request.q.qtype]
        except KeyError:
            qtype = str(request.q.qtype)

        reply = DNSRecord(
            DNSHeader(id=request.header.id, qr=1, aa=1, ra=0, rcode=0),
            q=request.q,
        )

        if qname == "" and qtype == "SOA":
            reply.add_answer(root_soa_rr(self.state.serial))
        elif qname == "" and qtype == "NS":
            for rr in root_ns_rrs():
                reply.add_answer(rr)
            for rr in root_glue_rrs(self.root.ip):
                reply.add_ar(rr)
        elif qname.startswith("_owner."):
            tld = qname.split(".", 1)[1]
            if tld in TLDS:
                corrupt = self._is_corrupt(tld, "owner")
                reply.add_answer(ownership_txt_rr(tld, self.state.serial, corrupt))
            else:
                reply.header.rcode = 3
        elif qtype == "NS" and qname in TLDS:
            corrupt = self._is_corrupt(qname, "ns")
            for rr in tld_ns_rrs(qname, corrupt):
                reply.add_auth(rr)
            for rr in tld_glue_rrs(qname, corrupt):
                reply.add_ar(rr)
        elif qtype == "A" and any(qname == ns_name(tld, n).rstrip(".") for tld in TLDS for n in (1, 2)):
            for tld in TLDS:
                for n in (1, 2):
                    if qname == ns_name(tld, n).rstrip("."):
                        corrupt = self._is_corrupt(tld, "glue")
                        reply.add_answer(
                            RR(fqdn(qname), QTYPE.A, rdata=A(glue_ip(tld, n, corrupt)), ttl=300)
                        )
                        return self._add_opt(request, reply)
            reply.header.rcode = 3
        elif qtype == "A" and qname.endswith(".example.test"):
            # 热点域名 d<rank>.example.test；冷域名追加随机后缀以绕过缓存：
            # d<rank>-<nonce>.example.test，用于制造可观测的上游根流量。
            head = qname.split(".")[0]
            match = re.fullmatch(r"d(\d+)(?:-[a-z0-9]+)?", head)
            if match:
                reply.add_answer(
                    RR(fqdn(qname), QTYPE.A, rdata=A(hotspot_ip(int(match.group(1)))), ttl=300)
                )
            else:
                reply.header.rcode = 3
        elif qtype == "A" and qname in ("a.root-servers.mock", "b.root-servers.mock"):
            ip = self.root.ip if qname.startswith("a.") else "127.0.0.11"
            reply.add_answer(RR(fqdn(qname), QTYPE.A, rdata=A(ip), ttl=300))
        elif qtype == "SOA" and qname in TLDS:
            # TLD SOA 不在标准集合内，返回 NXDOMAIN 让探针明确区分
            reply.header.rcode = 3
        else:
            reply.header.rcode = 3

        return self._add_opt(request, reply)

    @staticmethod
    def _add_opt(request: DNSRecord, reply: DNSRecord) -> DNSRecord:
        try:
            if request.ar and any(rr.rtype == QTYPE.OPT for rr in request.ar):
                reply.add_ar(RR(".", QTYPE.OPT, rdata=EDNS0(udp_len=1232), ttl=0))
        except Exception:
            pass
        return reply

    async def _stats_loop(self) -> None:
        while True:
            await asyncio.sleep(2.0)
            self.logger.log(
                "stats",
                root=self.root.key,
                qps=self.state.qps,
                qps_peak=self.state.qps_peak,
                served=self.state.served,
                dropped=self.state.dropped,
                servfail=self.state.servfail,
                serial=self.state.serial,
                serial_mode=self.state.serial_mode,
                cpu=self.state.cpu_load,
                bandwidth=self.state.bandwidth_load,
            )


async def _run(args) -> None:
    config = get_config(args.profile)
    registry = Registry(config)
    root = registry.root(args.root)
    server = MockRootServer(root, config)
    await server.start()
    tune_gc()

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 模拟根服务器")
    parser.add_argument("--root", required=True, choices=["public", "self", "union", "intl"])
    parser.add_argument("--profile", default=None)
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
