"""探针进程入口：9 个探针智能体 + 聚合状态 API。"""

from __future__ import annotations

import os

# 必须在 numpy 首次导入前设置：联邦训练只涉及 62 维小矩阵，
# 单线程 BLAS 更快且可避免 9 个探针进程同时训练时争抢 4 vCPU。
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import argparse
import asyncio
import signal
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from src.common.clock import now_ms
from src.common.config import get_config
from src.common.crypto import load_control_crypto
from src.common.http_api import ApiServer
from src.common.logging import get_logger
from src.common.nodes import Registry
from src.common.runtime import tune_gc
from src.probe.agent import ProbeAgent


class PoisonRequest(BaseModel):
    enabled: bool = True


class TrainRequest(BaseModel):
    force: bool = True


class ForgedAlertRequest(BaseModel):
    target: str = "public"
    level: int = 3
    interval_s: float = 0.5
    duration_s: float = 25.0
    bucket_s: int = 5


class ProbeManager:
    def __init__(self, config: Any):
        self.config = config
        self.registry = Registry(config)
        self.crypto = load_control_crypto(config)
        self.logger = get_logger("probe")
        self.agents: list[ProbeAgent] = [
            ProbeAgent(
                probe=probe,
                registry=self.registry,
                config=config,
                crypto=self.crypto,
                logger=self.logger,
                index=index,
            )
            for index, probe in enumerate(self.registry.probes)
        ]
        self.api: ApiServer | None = None
        self.background: set[asyncio.Task] = set()

    async def start(self) -> None:
        for agent in self.agents:
            await agent.start()
        api_cfg = self.registry.probe_api
        self.api = ApiServer(
            create_app(self),
            api_cfg["ip"],
            api_cfg["http_port"],
            name="probe",
        )
        await self.api.start()
        self.logger.log("manager_started", probes=len(self.agents))

    async def stop(self) -> None:
        if self.api is not None:
            await self.api.stop()
            self.api = None
        for task in list(self.background):
            task.cancel()
        if self.background:
            await asyncio.gather(*self.background, return_exceptions=True)
        self.background.clear()
        for agent in self.agents:
            await agent.stop()
        self.logger.log("manager_stopped")

    def state(self) -> dict:
        return {
            "ts_ms": now_ms(),
            "probe_count": len(self.agents),
            "probes": [agent.state() for agent in self.agents],
        }


def create_app(manager: ProbeManager) -> FastAPI:
    app = FastAPI(title="dns-mas-probe", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True, "probes": len(manager.agents)}

    @app.get("/state")
    async def state() -> dict:
        return manager.state()

    @app.get("/probe/{probe_id}")
    async def probe_state(probe_id: int) -> dict:
        for agent in manager.agents:
            if agent.probe.num_id == probe_id:
                return agent.state()
        raise HTTPException(status_code=404, detail="probe not found")

    def find_agent(probe_id: int):
        for agent in manager.agents:
            if agent.probe.num_id == probe_id:
                return agent
        raise HTTPException(status_code=404, detail="probe not found")

    @app.get("/fed")
    async def fed_state() -> dict:
        items = [agent.fed.state() for agent in manager.agents]
        return {
            "probes": items,
            "poisoned": [item["probe"] for item in items if item["poisoned"]],
        }

    @app.get("/probe/{probe_id}/fed")
    async def probe_fed(probe_id: int) -> dict:
        return find_agent(probe_id).fed.state()

    @app.post("/probe/{probe_id}/fed/poison")
    async def probe_poison(probe_id: int, body: PoisonRequest) -> dict:
        return find_agent(probe_id).set_fed_poisoned(body.enabled)

    @app.post("/probe/{probe_id}/fed/train")
    async def probe_train(probe_id: int, body: TrainRequest) -> dict:
        agent = find_agent(probe_id)
        if agent.fed.running:
            raise HTTPException(status_code=409, detail="training already running")
        task = asyncio.create_task(
            agent.fed.train_and_upload(force=body.force),
            name=f"probe-{probe_id}-fed-manual",
        )
        manager.background.add(task)
        task.add_done_callback(manager.background.discard)
        return {"started": True, "probe": agent.probe.key, "force": body.force}

    @app.post("/probe/{probe_id}/malicious")
    async def probe_forged(probe_id: int, body: ForgedAlertRequest) -> dict:
        agent = find_agent(probe_id)
        try:
            agent.registry.root(body.target)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"unknown root {body.target}")
        return agent.start_forged_alerts(
            target_key=body.target,
            level=body.level,
            interval_s=body.interval_s,
            duration_s=body.duration_s,
            bucket_s=body.bucket_s,
        )

    return app


async def _run(args) -> None:
    config = get_config(args.profile)
    manager = ProbeManager(config)
    await manager.start()
    tune_gc()

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await manager.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 根服务探针集群")
    parser.add_argument("--profile", default=None)
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
