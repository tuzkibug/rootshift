"""递归智能体进程入口：

    python -m src.recursive.main
    DNSMAS_PROFILE=standard python -m src.recursive.main
"""

from __future__ import annotations

import argparse
import asyncio
import signal

from src.common.config import get_config
from src.common.crypto import load_control_crypto
from src.common.logging import get_logger
from src.common.nodes import Registry
from src.common.runtime import tune_gc
from src.recursive.agent import RecursiveAgent


async def _run(args) -> None:
    config = get_config(args.profile)
    registry = Registry(config)
    agent = RecursiveAgent(
        recursive=registry.recursive,
        registry=registry,
        config=config,
        crypto=load_control_crypto(config),
        logger=get_logger(registry.recursive.key, also_console=args.console),
    )
    await agent.start()
    tune_gc()

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await agent.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 根服务递归智能体")
    parser.add_argument("--profile", default=None)
    parser.add_argument("--console", action="store_true", help="同时输出到标准错误")
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
