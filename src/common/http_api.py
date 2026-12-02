"""进程内 FastAPI/uvicorn 服务封装。

各组件把控制 API 与主循环放在同一事件循环中，避免额外线程与端口管理。
"""

from __future__ import annotations

import asyncio

import uvicorn


class ApiServer:
    def __init__(self, app, host: str, port: int, name: str = "api"):
        self.app = app
        self.host = host
        self.port = int(port)
        self.name = name
        self.server: uvicorn.Server | None = None
        self.task: asyncio.Task | None = None

    async def start(self) -> None:
        config = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="warning",
            access_log=False,
            loop="asyncio",
            lifespan="on",
        )
        self.server = uvicorn.Server(config)
        self.task = asyncio.create_task(self.server.serve(), name=f"{self.name}-api")
        for _ in range(200):
            if self.server.started:
                return
            if self.task.done():
                exc = self.task.exception()
                raise RuntimeError(f"{self.name} API 启动失败：{exc!r}")
            await asyncio.sleep(0.025)
        raise RuntimeError(f"{self.name} API 启动超时：{self.host}:{self.port}")

    async def stop(self) -> None:
        if self.server is not None:
            self.server.should_exit = True
        if self.task is not None:
            try:
                await asyncio.wait_for(self.task, timeout=5.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self.task.cancel()
            self.task = None
