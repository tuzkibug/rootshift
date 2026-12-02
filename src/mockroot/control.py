"""模拟根控制 API：故障注入、恢复、状态查询。

仅监听 127.0.0.x，使用 Demo token 做简单鉴权；生产应使用 mTLS。
"""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from src.common.health import clamp

from .zones import TLDS


class DropBody(BaseModel):
    prob: float = 0.0
    src_ips: list[str] = Field(default_factory=list)


class DelayBody(BaseModel):
    ms: int = 0
    src_ips: list[str] = Field(default_factory=list)


class ServfailBody(BaseModel):
    prob: float = 0.0
    src_ips: list[str] = Field(default_factory=list)


class CorruptBody(BaseModel):
    tlds: list[str] = Field(default_factory=list)
    records: list[str] = Field(default_factory=list)


class SerialBody(BaseModel):
    serial: int | None = None
    advance: int | None = None
    stall: bool | None = None
    auto: bool | None = None


class LoadBody(BaseModel):
    cpu: float | None = None
    bandwidth: float | None = None


def create_app(server: Any) -> FastAPI:
    app = FastAPI(title=f"mockroot-{server.root.key}", docs_url=None, redoc_url=None)

    def require_token(x_demo_token: str = Header(default="")) -> None:
        if server.token and x_demo_token != server.token:
            raise HTTPException(status_code=403, detail="invalid demo token")

    @app.get("/health")
    async def health() -> dict:
        return {"ok": True, "root": server.root.key, "qps": server.state.qps}

    @app.get("/state")
    async def state() -> dict:
        return {
            "root": server.root.key,
            "name": server.root.name,
            "ip": server.root.ip,
            "type": server.root.type,
            "cred": server.root.cred,
            "faults": server.state.snapshot(),
        }

    @app.post("/fault/drop", dependencies=[Depends(require_token)])
    async def fault_drop(body: DropBody) -> dict:
        server.state.drop_prob = clamp(body.prob)
        server.state.drop_src = set(body.src_ips)
        server.logger.log(
            "fault_drop",
            root=server.root.key,
            prob=server.state.drop_prob,
            src_ips=sorted(server.state.drop_src),
        )
        return {"ok": True, "drop_prob": server.state.drop_prob}

    @app.post("/fault/delay", dependencies=[Depends(require_token)])
    async def fault_delay(body: DelayBody) -> dict:
        ms = max(0, int(body.ms))
        if body.src_ips:
            server.state.delay_by_src = {ip: ms for ip in body.src_ips}
            server.state.delay_ms = 0
        else:
            server.state.delay_by_src.clear()
            server.state.delay_ms = ms
        server.logger.log(
            "fault_delay",
            root=server.root.key,
            ms=ms,
            src_ips=sorted(body.src_ips),
        )
        return {"ok": True, "delay_ms": ms, "src_ips": body.src_ips}

    @app.post("/fault/servfail", dependencies=[Depends(require_token)])
    async def fault_servfail(body: ServfailBody) -> dict:
        server.state.servfail_prob = clamp(body.prob)
        server.state.servfail_src = set(body.src_ips)
        server.logger.log(
            "fault_servfail",
            root=server.root.key,
            prob=server.state.servfail_prob,
            src_ips=sorted(server.state.servfail_src),
        )
        return {"ok": True, "servfail_prob": server.state.servfail_prob}

    @app.post("/fault/corrupt", dependencies=[Depends(require_token)])
    async def fault_corrupt(body: CorruptBody) -> dict:
        tlds = {t.lower().strip(".") for t in body.tlds if t}
        invalid = tlds - set(TLDS)
        if invalid:
            raise HTTPException(status_code=400, detail=f"unknown tlds: {sorted(invalid)}")
        server.state.corrupt_tlds = tlds
        server.state.corrupt_records = {r.lower() for r in body.records}
        server.logger.log(
            "fault_corrupt",
            root=server.root.key,
            tlds=sorted(tlds),
            records=sorted(server.state.corrupt_records),
        )
        return {"ok": True, "tlds": sorted(tlds), "records": sorted(server.state.corrupt_records)}

    @app.post("/fault/serial", dependencies=[Depends(require_token)])
    async def fault_serial(body: SerialBody) -> dict:
        if body.serial is not None:
            server.state.serial = max(1, int(body.serial))
            server.state.serial_mode = "fixed"
        elif body.advance is not None:
            # 在“当前版本”上推进，供场景模拟标准根发布新序列号。
            server.state.serial = max(1, server.state.serial + int(body.advance))
            server.state.serial_mode = "fixed"
        elif body.stall:
            server.state.serial_mode = "stall"
        elif body.auto:
            server.state.serial_mode = "auto"
        server.logger.log(
            "fault_serial",
            root=server.root.key,
            serial=server.state.serial,
            mode=server.state.serial_mode,
        )
        return {"ok": True, "serial": server.state.serial, "mode": server.state.serial_mode}

    @app.post("/fault/load", dependencies=[Depends(require_token)])
    async def fault_load(body: LoadBody) -> dict:
        if body.cpu is not None:
            server.state.cpu_load = clamp(body.cpu)
        if body.bandwidth is not None:
            server.state.bandwidth_load = clamp(body.bandwidth)
        server.logger.log(
            "fault_load",
            root=server.root.key,
            cpu=server.state.cpu_load,
            bandwidth=server.state.bandwidth_load,
        )
        return {
            "ok": True,
            "cpu": server.state.cpu_load,
            "bandwidth": server.state.bandwidth_load,
        }

    @app.post("/recover", dependencies=[Depends(require_token)])
    async def recover() -> dict:
        server.state.clear()
        server.logger.log("recovered", root=server.root.key)
        return {"ok": True, "state": server.state.snapshot()}

    return app
