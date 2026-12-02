"""递归智能体 HTTP API（看板与演示脚本使用）。"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from src.common.clock import now_ms


class SwitchRequest(BaseModel):
    target: str
    reason: str = "manual"
    event_id: int = 0


class DecisionRequest(BaseModel):
    level: int = 3
    event_id: int = 0


def create_app(agent) -> FastAPI:
    app = FastAPI(title="dns-mas-recursive", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {
            "ok": True,
            "node": agent.recursive.key,
            "current_root": agent.switch.current_root,
            "switch_state": agent.switch.state,
            "uptime_s": round((now_ms() - agent._started_ms) / 1000.0, 1),
        }

    @app.get("/state")
    async def state() -> dict:
        return agent.state()

    @app.get("/snapshot")
    async def snapshot() -> dict:
        return {
            "ts_ms": now_ms(),
            "current_root": agent.switch.current_root,
            "switch": agent.switch.state_dict(),
            "judge": agent._last_judge,
            "passive": agent.forwarder.passive.snapshot(),
            "cache": agent.forwarder.cache.stats(),
        }

    @app.get("/switch")
    async def switch_state() -> dict:
        return agent.switch.state_dict()

    @app.post("/switch")
    async def switch_start(body: SwitchRequest) -> dict:
        if body.target not in agent.registry.roots:
            raise HTTPException(status_code=404, detail=f"未知根：{body.target}")
        started = agent.switch.start_switch(
            target_key=body.target,
            reason=body.reason,
            event_id=int(body.event_id),
        )
        if not started:
            raise HTTPException(
                status_code=409,
                detail={
                    "started": False,
                    "state": agent.switch.state_name(),
                    "current_root": agent.switch.current_root,
                    "cooldown_remaining_s": agent.switch.state_dict()[
                        "cooldown_remaining_s"
                    ],
                },
            )
        agent.evidence.record(
            "switch_manual",
            target=body.target,
            reason=body.reason,
            event_id=int(body.event_id),
        )
        return {
            "started": True,
            "target": body.target,
            "state": agent.switch.state_name(),
            "duration_s": agent.switch.duration_s,
        }

    @app.get("/decision")
    async def decision_state() -> dict:
        return {
            "last": agent.decision_client.last,
            "state": agent.decision_client.state(),
        }

    @app.post("/decision")
    async def decision_run(body: DecisionRequest) -> dict:
        current_root = agent.registry.root(agent.switch.current_root)
        decision = await agent.decision_client.decide(
            current_root=current_root,
            level=int(body.level),
            event_id=int(body.event_id),
        )
        agent.evidence.record(
            "decision_manual",
            target=decision["target"],
            source=decision["source"],
            level=decision["level"],
            event_id=decision["event_id"],
        )
        return decision

    @app.get("/preheat")
    async def preheat_state() -> dict:
        return agent.preheat.state()

    @app.post("/preheat/run")
    async def preheat_run() -> dict:
        if agent.preheat.running:
            raise HTTPException(status_code=409, detail="预热周期正在执行")
        state = agent.preheat.state()
        names = agent.preheat.names[: min(5, len(agent.preheat.names))]
        cache_stats = agent.forwarder.cache.stats()

        async def _run() -> None:
            try:
                await agent.preheat.run_cycle(force=True)
            except Exception as exc:
                agent.logger.log("preheat_manual_error", error=repr(exc))

        agent.create_background_task(_run())
        return {
            "started": True,
            "top_n": agent.preheat.top_n,
            "qps": agent.preheat.qps,
            "readiness": state["readiness"],
            "sample_names": names,
            "cache": cache_stats,
        }

    @app.get("/evidence")
    async def evidence_state() -> dict:
        return agent.evidence.state()

    @app.post("/evidence/tamper")
    async def evidence_tamper() -> dict:
        try:
            return agent.evidence.tamper()
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=repr(exc))

    @app.get("/evidence/verify")
    async def evidence_verify(path: str | None = None) -> dict:
        root = Path(agent.config.evidence_dir()).resolve()
        if path is None:
            target = agent.evidence.last_path
        else:
            target = Path(path)
        if target is None:
            raise HTTPException(status_code=404, detail="尚无证据文件")
        target = target.resolve()
        if not target.is_relative_to(root):
            raise HTTPException(status_code=403, detail="只允许校验证据目录内的文件")
        if not target.exists():
            raise HTTPException(status_code=404, detail="证据文件不存在")
        return agent.evidence.verify_file(target)

    @app.get("/verify")
    async def verify_state() -> dict:
        return agent.verifier.state()

    @app.get("/cache")
    async def cache_state() -> dict:
        return agent.forwarder.stats()

    @app.get("/schedulers")
    async def schedulers_state() -> dict:
        return agent.scheduler_client.state()

    @app.get("/config")
    async def config_state() -> dict:
        return {
            "profile": agent.config.profile,
            "initial_root": agent.switch.initial_root,
            "switch": agent.switch.state_dict(),
            "preheat": agent.preheat.state(),
            "judge_interval_s": agent.judge_interval_s,
            "attempt_interval_s": agent.attempt_interval_ms / 1000.0,
            "decision_timeout_ms": int(
                agent.decision_client.timeout_s * 1000
            ),
            "scheduler_poll_s": agent.scheduler_client.poll_s,
        }

    return app
