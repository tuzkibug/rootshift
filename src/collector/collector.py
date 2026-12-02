"""DNS 采集进程：优先 eBPF，失败自动回退到 AF_PACKET。

eBPF 程序只负责内核态抓取 DNS 五元组事件；请求/响应配对与统计在
用户态完成，因此 eBPF 与回退路径的指标口径完全一致。采集进程同时
轮询 rec-agent 的应用层快照，供看板展示“eBPF 与应用计数误差”。
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import os
import signal
import time
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI

from src.common.clock import now_ms
from src.common.config import get_config
from src.common.http_api import ApiServer
from src.common.logging import get_logger
from src.common.nodes import Registry
from src.common.runtime import tune_gc

from .userspace_fallback import MetricsStore, UserspaceCapture

C_SOURCE = Path(__file__).with_name("dns_metrics.c")


class DnsEvent(ctypes.Structure):
    _fields_ = [
        ("ts_ns", ctypes.c_uint64),
        ("saddr", ctypes.c_uint32),
        ("daddr", ctypes.c_uint32),
        ("sport", ctypes.c_uint16),
        ("dport", ctypes.c_uint16),
        ("dns_id", ctypes.c_uint16),
        ("qr", ctypes.c_uint8),
        ("rcode", ctypes.c_uint8),
        ("is_outgoing", ctypes.c_uint8),
        ("pad", ctypes.c_uint8),
    ]


class EbpfCapture:
    """BCC 编译并挂载 socket filter；失败时抛异常由上层回退。"""

    def __init__(self, store: MetricsStore, iface: str = "lo"):
        self.store = store
        self.iface = iface
        self.bpf = None
        self.fn = None
        self.raw_socket = None
        self.thread = None
        self.stop_event = None
        self.error = ""

    def start(self) -> None:
        import threading

        from bcc import BPF

        source = C_SOURCE.read_text(encoding="utf-8")
        self.bpf = BPF(text=source)
        self.fn = self.bpf.load_func("dns_capture", BPF.SOCKET_FILTER)
        self.raw_socket = BPF.attach_raw_socket(self.fn, self.iface)
        self.bpf["events"].open_perf_buffer(self._on_event, page_cnt=64)
        self.stop_event = threading.Event()

        def _poll() -> None:
            while not self.stop_event.is_set():
                try:
                    self.bpf.perf_buffer_poll(timeout=100)
                except Exception as exc:  # pragma: no cover - 内核相关
                    self.error = repr(exc)
                    return

        self.thread = threading.Thread(target=_poll, name="dns-ebpf-poll", daemon=True)
        self.thread.start()

    def _on_event(self, cpu, data, size) -> None:
        try:
            event = self.bpf["events"].event(data)
            if event.is_outgoing:
                return
            src_ip = ".".join(
                str((int(event.saddr) >> shift) & 0xFF) for shift in (0, 8, 16, 24)
            )
            dst_ip = ".".join(
                str((int(event.daddr) >> shift) & 0xFF) for shift in (0, 8, 16, 24)
            )
            ts = float(event.ts_ns) / 1e9
            # bpf_ktime_get_ns 与 time.monotonic 同为单调时钟，Linux 上基数一致
            self.store.on_event(
                ts,
                src_ip,
                dst_ip,
                int(event.sport),
                int(event.dport),
                int(event.dns_id),
                int(event.qr),
                int(event.rcode),
            )
        except Exception:
            return

    def stop(self) -> None:
        if self.stop_event is not None:
            self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None
        if self.raw_socket is not None:
            try:
                import socket as _socket

                _socket.close(self.raw_socket)
            except OSError:
                pass
            self.raw_socket = None
        self.fn = None
        self.bpf = None


class Collector:
    def __init__(self, config: Any):
        self.config = config
        self.registry = Registry(config)
        self.logger = get_logger("collector")
        self.iface = str(config.get_path("collector.iface", "lo"))
        self.window_s = float(config.get_path("collector.window_s", 10.0))
        self.prefer_ebpf = bool(config.get_path("collector.prefer_ebpf", True)) and not os.environ.get(
            "DNSMAS_NO_EBPF"
        )
        self.reference_url = str(
            config.get_path("collector.reference_url", "http://127.0.0.21:18020/snapshot")
        )
        self.refresh_s = float(config.get_path("collector.reference_poll_s", 1.0))
        self.store = MetricsStore(
            {root.key: root.ip for root in self.registry.roots.values()},
            timeout_s=float(config.get_path("collector.pair_timeout_s", 3.0)),
        )
        self.capture: EbpfCapture | UserspaceCapture | None = None
        self.mode = "unavailable"
        self.capture_error = ""
        self.reference: dict | None = None
        self.reference_error = ""
        self.reference_ms = 0.0
        self.api: ApiServer | None = None
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self._started_ms = now_ms()

    async def start(self) -> None:
        await asyncio.to_thread(self._start_capture)
        self._tasks = [
            asyncio.create_task(self._reference_loop(), name="collector-reference")
        ]
        api_cfg = self.config.get_path("collector", {}) or {}
        self.api = ApiServer(
            create_app(self),
            str(api_cfg.get("ip", "127.0.0.21")),
            int(api_cfg.get("http_port", 18060)),
            name="collector",
        )
        await self.api.start()
        self.logger.log(
            "started",
            mode=self.mode,
            iface=self.iface,
            error=self.capture_error,
            reference_url=self.reference_url,
        )

    def _start_capture(self) -> None:
        if self.prefer_ebpf:
            try:
                capture = EbpfCapture(self.store, self.iface)
                capture.start()
                self.capture = capture
                self.mode = "ebpf"
                return
            except Exception as exc:
                self.capture_error = repr(exc)
                self.logger.log("ebpf_unavailable", error=self.capture_error)
        try:
            capture = UserspaceCapture(self.store, self.iface)
            capture.start()
            self.capture = capture
            self.mode = "userspace"
        except Exception as exc:
            self.capture_error = repr(exc)
            self.mode = "reference"
            self.logger.log("userspace_capture_unavailable", error=self.capture_error)

    async def _reference_loop(self) -> None:
        client = httpx.AsyncClient(timeout=httpx.Timeout(1.0))
        try:
            while not self._stop.is_set():
                started = time.monotonic()
                try:
                    response = await client.get(self.reference_url)
                    response.raise_for_status()
                    self.reference = response.json()
                    self.reference_ms = (time.monotonic() - started) * 1000.0
                    self.reference_error = ""
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.reference_error = repr(exc)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=self.refresh_s)
                except asyncio.TimeoutError:
                    pass
        finally:
            await client.aclose()

    def snapshot(self) -> dict:
        data = self.store.snapshot()
        data["mode"] = self.mode
        data["iface"] = self.iface
        data["capture_error"] = self.capture_error
        data["reference_error"] = self.reference_error
        data["reference_ms"] = round(self.reference_ms, 2)
        data["reference"] = self.reference
        data["comparison"] = self._comparison(data)
        data["started_ms"] = self._started_ms
        return data

    def _comparison(self, data: dict) -> dict | None:
        if not self.reference:
            return None
        passive = self.reference.get("passive") or {}
        ref_avail = passive.get("success")
        ref_p95 = passive.get("p95_ms")
        overall = data.get("overall") or {}
        attempts = int(overall.get("window_attempts", 0))
        if attempts < 20 or ref_avail is None:
            return None
        avail = float(overall.get("availability", 0.0))
        p95 = float(overall.get("p95_ms", 0.0))
        error = abs(avail - float(ref_avail)) * 100.0
        return {
            "app_availability": round(float(ref_avail), 4),
            "app_p95_ms": round(float(ref_p95 or 0.0), 2),
            "availability_error_pct": round(error, 2),
            "p95_error_pct": (
                round(abs(p95 - float(ref_p95 or 0.0)) / max(1.0, float(ref_p95 or 0.0)) * 100.0, 2)
            ),
        }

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
        if self.capture is not None:
            await asyncio.to_thread(self.capture.stop)
            self.capture = None
        self.logger.log("stopped", mode=self.mode)
        self.logger.close()


def create_app(collector: Collector) -> FastAPI:
    app = FastAPI(title="dns-mas-collector", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True, "mode": collector.mode}

    @app.get("/snapshot")
    async def snapshot() -> dict:
        return collector.snapshot()

    @app.get("/roots")
    async def roots() -> dict:
        data = collector.snapshot()
        return {
            "mode": data["mode"],
            "roots": data["roots"],
            "overall": data["overall"],
            "comparison": data["comparison"],
        }

    return app


async def _run(args) -> None:
    config = get_config(args.profile)
    collector = Collector(config)
    await collector.start()
    tune_gc()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await collector.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS eBPF 指标采集")
    parser.add_argument("--profile", default=None)
    parser.add_argument("--no-ebpf", action="store_true", help="强制使用 AF_PACKET 回退")
    args = parser.parse_args()
    if args.no_ebpf:
        os.environ["DNSMAS_NO_EBPF"] = "1"
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
