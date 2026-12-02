"""调度器进程入口。

每个进程只承载一个调度器智能体，通过 --scheduler 指定：
    python -m src.scheduler.main --scheduler sched-1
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
from src.scheduler.agent import SchedulerAgent


async def _run(args) -> None:
    config = get_config(args.profile)
    registry = Registry(config)
    try:
        scheduler = registry.scheduler(args.scheduler)
    except KeyError:
        keys = ", ".join(item.key for item in registry.schedulers)
        raise SystemExit(f"未知调度器 {args.scheduler}，可选：{keys}")

    agent = SchedulerAgent(
        scheduler=scheduler,
        registry=registry,
        config=config,
        crypto=load_control_crypto(config),
        logger=get_logger(f"scheduler-{scheduler.key}"),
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
    parser = argparse.ArgumentParser(description="DNS 根服务调度器智能体")
    parser.add_argument("--scheduler", required=True, choices=[f"sched-{i}" for i in range(1, 6)])
    parser.add_argument("--profile", default=None)
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
