"""演示看板：状态聚合、SSE 推送与控制代理。

看板每 1s 并发拉取 4 个模拟根、9 个探针、5 个调度器、递归侧、采集器
与负载生成器的状态，聚合成一份前端快照，并通过 SSE 推送。上游单点
故障不会阻塞整屏刷新，只会在对应区域显示离线。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from src.common.clock import now_ms
from src.common.config import CONFIG_DIR, get_config
from src.common.http_api import ApiServer
from src.common.logging import get_logger
from src.common.nodes import Registry
from src.common.runtime import tune_gc

STATIC_DIR = Path(__file__).with_name("static")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
THIRD_PARTY_DIR = PROJECT_ROOT / "third_party"


class Dashboard:
    def __init__(self, config: Any):
        self.config = config
        self.registry = Registry(config)
        self.logger = get_logger("dashboard")
        self.refresh_s = max(0.5, float(config.get_path("dashboard.refresh_s", 1.0)))
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(0.8))
        self.history: deque[dict] = deque(
            maxlen=int(config.get_path("dashboard.history_points", 1800))
        )
        self.latest: dict | None = None
        self.actions: deque[dict] = deque(maxlen=40)
        self.poll_count = 0
        self.poll_ms = 0.0
        self.last_error = ""
        token = config.get_path("mockroot.control_token")
        if not token:
            raise ValueError("缺少 mockroot.control_token；请运行 scripts/gen_demo_keys.py")
        self.token = str(token)
        self.probe_url = f"http://{self.registry.probe_api['ip']}:{self.registry.probe_api['http_port']}"
        self.rec_url = self.registry.recursive.http_url
        self.collector_url = self.registry.collector.http_url
        self.loadgen_url = self.registry.loadgen.http_url
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self.api: ApiServer | None = None

    # ------------------------------------------------------------- 生命周期
    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="dashboard-poll")
        host = str(self.config.get_path("dashboard.host", "0.0.0.0"))
        port = int(self.config.get_path("dashboard.port", 8080) or 8080)
        self.api = ApiServer(create_app(self), host, port, name="dashboard")
        await self.api.start()
        self.logger.log("started", host=host, port=port, refresh_s=self.refresh_s)

    async def stop(self) -> None:
        self._stop.set()
        if self.api is not None:
            await self.api.stop()
            self.api = None
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        await self.client.aclose()
        self.logger.log("stopped")
        self.logger.close()

    async def _loop(self) -> None:
        while not self._stop.is_set():
            started = now_ms()
            try:
                snapshot = await self.poll()
                self.latest = snapshot
                self.history.append(self._history_point(snapshot))
                self.poll_count += 1
                self.last_error = ""
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_error = repr(exc)
                self.logger.log("poll_error", error=self.last_error)
            self.poll_ms = round(float(now_ms() - started), 1)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.refresh_s)
            except asyncio.TimeoutError:
                pass

    # ------------------------------------------------------------- 聚合
    async def _get(self, url: str, timeout: float = 0.8) -> Any:
        response = await self.client.get(url, timeout=timeout)
        response.raise_for_status()
        return response.json()

    async def _safe(self, url: str, default: Any = None, timeout: float = 0.8) -> Any:
        try:
            return await self._get(url, timeout)
        except Exception:
            return default

    async def poll(self) -> dict:
        root_urls = [f"{root.control_url}/state" for root in self.registry.roots.values()]
        sched_urls = [f"{item.http_url}/state" for item in self.registry.schedulers]
        tasks = [
            self._safe(f"{self.rec_url}/state", {}, 0.9),
            self._safe(f"{self.collector_url}/snapshot", {}, 0.9),
            self._safe(f"{self.loadgen_url}/state", {}, 0.9),
            self._safe(f"{self.probe_url}/state", {}, 0.9),
            self._safe(f"{self.probe_url}/fed", {}, 0.9),
            asyncio.gather(*(self._safe(url, None, 0.8) for url in root_urls)),
            asyncio.gather(*(self._safe(url, None, 0.8) for url in sched_urls)),
            self._safe(f"{self.rec_url}/evidence", {}, 0.9),
        ]
        (
            rec,
            collector,
            loadgen,
            probes,
            fed_probes,
            roots_raw,
            sched_raw,
            rec_evidence,
        ) = await asyncio.gather(*tasks)

        rec = rec or {}
        roots_faults = {
            root.key: (item or {}).get("faults", {})
            for root, item in zip(self.registry.roots.values(), roots_raw)
        }
        sched_states = [
            (scheduler, state)
            for scheduler, state in zip(self.registry.schedulers, sched_raw)
            if isinstance(state, dict)
        ]
        primary_sched, primary_state = (None, {})
        if sched_states:
            primary_sched, primary_state = max(
                sched_states, key=lambda pair: int(pair[1].get("ts_ms", 0))
            )
        root_views = {
            item.get("key"): item for item in primary_state.get("roots", []) or []
        }

        current_root = (rec.get("current_root") or {}).get("key", "public")
        switch = rec.get("switch") or {}
        judge = rec.get("judge") or {}
        passive = rec.get("passive") or {}
        cache = rec.get("cache") or {}
        decision = rec.get("last_decision") or rec.get("decision") or {}
        roots = []
        for root in self.registry.roots.values():
            view = root_views.get(root.key) or {}
            faults = roots_faults.get(root.key) or {}
            roots.append(
                {
                    "key": root.key,
                    "num_id": root.num_id,
                    "name": root.name,
                    "type": root.type,
                    "cred": root.cred,
                    "ip": root.ip,
                    "health": view.get("health"),
                    "avail": view.get("avail"),
                    "correct": view.get("correct"),
                    "p95_ms": view.get("p95_ms"),
                    "delay_pub_s": view.get("delay_pub_s"),
                    "load": max(
                        float(faults.get("cpu_load", 0.0)),
                        float(faults.get("bandwidth_load", 0.0)),
                    ),
                    "level": int(view.get("level", 0) or 0),
                    "fault_type": int(view.get("fault_type", 0) or 0),
                    "probes": int(view.get("probes", 0) or 0),
                    "regions": int(view.get("regions", 0) or 0),
                    "event_id": int(view.get("event_id", 0) or 0),
                    "updated_ms": int(view.get("updated_ms", 0) or 0),
                    "active": root.key == current_root,
                    "target": root.key == switch.get("target_root"),
                    "faults": faults,
                }
            )

        sched_alive = sum(1 for _, state in sched_states)
        status = self._status(judge, switch, current_root)
        fed = primary_state.get("fed") or {}
        evidence = primary_state.get("evidence") or rec_evidence or {}
        reputation = primary_state.get("reputation") or {}
        events = primary_state.get("events") or []
        probe_states = probes.get("probes", []) if isinstance(probes, dict) else []
        probe_topology = [
            {
                # 探针 /state 的 probe 字段是字符串 key；兼容对象形态时取 key 字段。
                "key": _probe_key(item),
                "region": _probe_field(item, "region"),
                "roots": len(item.get("roots", []) or item.get("root_views", []) or []),
            }
            for item in probe_states
        ][:12]
        snapshot = {
            "ts_ms": now_ms(),
            "profile": self.config.profile,
            "status": status,
            "roots": roots,
            "recursive": {
                "online": bool(rec),
                "current_root": current_root,
                "node": rec.get("node") or {},
                "switch": switch,
                "judge": judge,
                "passive": passive,
                "cache": cache,
                "decision": decision,
                "preheat": rec.get("preheat") or {},
                "verifier": rec.get("verifier") or {},
                "model": rec.get("model") or {},
                "stats": rec.get("stats") or {},
                "upstream": rec.get("upstream") or [],
            },
            "collector": {
                "online": bool(collector),
                "mode": collector.get("mode", "unavailable"),
                "overall": collector.get("overall") or {},
                "roots": collector.get("roots") or [],
                "comparison": collector.get("comparison"),
                "reference_ms": collector.get("reference_ms"),
                "pending": collector.get("pending", 0),
                "events": collector.get("events", 0),
                "capture_error": collector.get("capture_error", ""),
            },
            "loadgen": {
                "online": bool(loadgen),
                "running": loadgen.get("running"),
                "qps": loadgen.get("qps_actual"),
                "qps_target": loadgen.get("qps_target"),
                "availability": loadgen.get("availability"),
                "hot_availability": loadgen.get("hot_availability"),
                "cold_availability": loadgen.get("cold_availability"),
                "p95_ms": loadgen.get("p95_ms"),
                "timeouts": loadgen.get("timeouts"),
                "uptime_s": loadgen.get("uptime_s"),
                "trend": (loadgen.get("trend") or [])[-30:],
            },
            "probes": {
                "count": len(probe_states),
                "regions": sorted(
                    {item.get("region") for item in probe_topology if item.get("region")}
                ),
                "items": probe_topology,
                "fed": fed_probes,
            },
            "schedulers": {
                "alive": sched_alive,
                "total": len(self.registry.schedulers),
                "primary": primary_sched.key if primary_sched else None,
                "items": [
                    {
                        "key": item.key,
                        "alive": isinstance(state, dict),
                        "http_port": item.http_port,
                        "peers": len((state or {}).get("peers", [])),
                        "probes": (state or {}).get("probes_reporting", 0),
                    }
                    for item, state in zip(self.registry.schedulers, sched_raw)
                ],
            },
            "fed": {
                "round": fed.get("round", 0),
                "participants": fed.get("participant_count", 0),
                "accuracy": fed.get("accuracy"),
                "validation": fed.get("validation"),
                "items": fed.get("participants", []),
                "pending": fed.get("pending_uploads", []),
            },
            "trusted": primary_state.get("trusted") or {},
            "evidence": {
                "count": evidence.get("count", 0),
                "last": evidence.get("last"),
                "frozen": evidence.get("frozen", []),
                "frozen_count": evidence.get("frozen_count", 0),
                "recursive": {
                    "cycles": (rec_evidence or {}).get("cycle", 0),
                    "total_records": (rec_evidence or {}).get("total_records", 0),
                    "last": (rec_evidence or {}).get("last"),
                },
            },
            "reputation": reputation,
            "events": events[-12:],
            "actions": list(self.actions)[:20],
            "health": {
                "dashboard_polls": self.poll_count,
                "poll_ms": self.poll_ms,
                "last_error": self.last_error,
                "recursive": bool(rec),
                "collector": bool(collector),
                "loadgen": bool(loadgen),
                "probes": bool(probes),
                "schedulers": sched_alive,
            },
        }
        return snapshot

    def _note_action(
        self, kind: str, title: str, detail: str = "", level: int = 0
    ) -> None:
        self.actions.appendleft(
            {
                "ts_ms": now_ms(),
                "kind": kind,
                "title": title,
                "detail": detail,
                "level": int(level),
            }
        )

    @staticmethod
    def _status(judge: dict, switch: dict, current_root: str) -> dict:
        state = int(switch.get("state", 0) or 0)
        level = int(judge.get("level", 0) or 0)
        names = {
            0: "正常",
            1: "Ⅰ级-关注",
            2: "Ⅱ级-警告",
            3: "Ⅲ级-高危",
        }
        label = names.get(level, "未知")
        if state == 2:
            label = "切换中"
        elif state == 3:
            label = "已切换"
        elif state == 4:
            label = "已回滚"
        elif state == 5:
            label = "冷却中"
        return {
            "level": level,
            "label": label,
            "switch_state": state,
            "switch_state_name": switch.get("state_name", "NORMAL"),
            "current_root": current_root,
            "fault_type": judge.get("fault_type", 0),
            "fault_name": judge.get("fault_name", ""),
            "health": judge.get("fused_health"),
            "baseline": judge.get("baseline"),
            "event_id": judge.get("event_id", 0),
        }

    def _history_point(self, snapshot: dict) -> dict:
        rec = snapshot["recursive"]
        judge = rec["judge"]
        switch = rec["switch"]
        loadgen = snapshot["loadgen"]
        collector = snapshot["collector"]
        point = {
            "ts_ms": snapshot["ts_ms"],
            "health": judge.get("fused_health"),
            "baseline": judge.get("baseline"),
            "sigma": judge.get("sigma"),
            "level": judge.get("level", 0),
            "rule_level": judge.get("rule_level", 0),
            "switch_state": switch.get("state", 0),
            "current_root": rec.get("current_root"),
            "weight_target": (switch.get("weights") or {}).get("target", 0.0),
            "weight_original": (switch.get("weights") or {}).get("original", 1.0),
            "cache_hit": (rec.get("cache") or {}).get("recent_hit_rate"),
            "loadgen_availability": loadgen.get("availability"),
            "loadgen_p95_ms": loadgen.get("p95_ms"),
            "collector_availability": (collector.get("overall") or {}).get("availability"),
            "collector_mode": collector.get("mode"),
            "roots": {
                item["key"]: {
                    "health": item.get("health"),
                    "avail": item.get("avail"),
                }
                for item in snapshot["roots"]
            },
        }
        return point

    # ------------------------------------------------------------- 控制代理
    async def proxy(
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: dict | None = None,
        timeout: float = 4.0,
    ) -> Any:
        try:
            response = await self.client.request(
                method,
                url,
                json=body,
                headers=headers,
                timeout=httpx.Timeout(timeout),
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"上游不可达：{url} ({exc!r})")
        try:
            data = response.json()
        except Exception:
            data = {"text": response.text}
        if response.status_code >= 400:
            return JSONResponse(
                status_code=response.status_code,
                content={"upstream": url, "detail": data},
            )
        return data

    def root_control_url(self, root_key: str) -> str:
        root = self.registry.roots.get(root_key)
        if root is None:
            raise HTTPException(status_code=404, detail=f"未知根：{root_key}")
        return root.control_url

    def probe_control_url(self, probe_id: int) -> str:
        return f"{self.probe_url}/probe/{probe_id}"


def _probe_ref(item: dict) -> dict:
    """探针条目里的 probe 可能是字符串 key，也可能是对象；统一成对象。"""
    probe = item.get("probe")
    return probe if isinstance(probe, dict) else {}


def _probe_key(item: dict) -> str | None:
    return _probe_ref(item).get("key") or item.get("probe") or item.get("key")


def _probe_field(item: dict, name: str) -> Any:
    value = _probe_ref(item).get(name)
    return value if value is not None else item.get(name)


def _load_yaml(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def create_app(dashboard: Dashboard) -> FastAPI:
    app = FastAPI(title="dns-mas-dashboard", docs_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {
            "ok": True,
            "history": len(dashboard.history),
            "latest_ms": (dashboard.latest or {}).get("ts_ms", 0),
        }

    @app.get("/api/state")
    async def state() -> dict:
        return dashboard.latest or {"ts_ms": now_ms(), "status": {"label": "启动中"}}

    @app.get("/api/history")
    async def history(limit: int = 1800) -> dict:
        items = list(dashboard.history)[-max(1, min(1800, int(limit))):]
        return {"points": items}

    @app.get("/api/params")
    async def params() -> dict:
        demo = _load_yaml(CONFIG_DIR / "demo.yaml")
        standard = _load_yaml(CONFIG_DIR / "standard.yaml")

        def pick(data: dict) -> dict:
            switch = data.get("switch", {}) or {}
            probe = data.get("probe", {}) or {}
            fed = data.get("federated", {}) or {}
            preheat = switch.get("preheat", {}) or {}
            return {
                "probe_interval_s": probe.get("interval_s"),
                "window_s": probe.get("window_s"),
                "sigma_cycles": probe.get("sigma_cycles"),
                "switch_duration_s": switch.get("duration_s"),
                "switch_t0_s": switch.get("t0_s"),
                "switch_k": switch.get("k"),
                "min_samples_per_second": switch.get("min_samples_per_second"),
                "recovery_hold_s": switch.get("recovery_hold_s"),
                "cooldown_s": switch.get("cooldown_s"),
                "preheat_top_n": preheat.get("top_n"),
                "preheat_qps": preheat.get("qps"),
                "federated_round_s": fed.get("round_s"),
            }

        return {"demo": pick(demo), "standard": pick(standard)}

    @app.get("/api/stream")
    async def stream() -> StreamingResponse:
        async def generator():
            while True:
                payload = dashboard.latest
                if payload is None:
                    payload = {"ts_ms": now_ms(), "status": {"label": "启动中"}}
                yield f"data: {json.dumps(payload, ensure_ascii=False, default=str)}\n\n"
                await asyncio.sleep(dashboard.refresh_s)

        return StreamingResponse(
            generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    # ------------------------------------------------------------- 控制
    @app.post("/api/control/root/{root_key}/fault/{kind}")
    async def root_fault(root_key: str, kind: str, request: Request) -> Any:
        if kind not in {"drop", "delay", "servfail", "corrupt", "serial", "load"}:
            raise HTTPException(status_code=400, detail="未知故障类型")
        body = await request.json()
        url = f"{dashboard.root_control_url(root_key)}/fault/{kind}"
        result = await dashboard.proxy(
            "POST", url, body, headers={"x-demo-token": dashboard.token}
        )
        if isinstance(result, dict):
            dashboard._note_action("fault", "注入故障", f"{root_key} · {kind}", 3)
        return result

    @app.post("/api/control/root/{root_key}/recover")
    async def root_recover(root_key: str) -> Any:
        url = f"{dashboard.root_control_url(root_key)}/recover"
        result = await dashboard.proxy(
            "POST", url, {}, headers={"x-demo-token": dashboard.token}
        )
        if isinstance(result, dict):
            dashboard._note_action("recover", "恢复根服务", root_key, 0)
        return result

    @app.post("/api/control/switch")
    async def control_switch(request: Request) -> Any:
        body = await request.json()
        result = await dashboard.proxy(
            "POST", f"{dashboard.rec_url}/switch", body, timeout=6.0
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "switch", "手动切换", f"目标根 {body.get('target', '?')}", 2
            )
        return result

    @app.post("/api/control/decision")
    async def control_decision(request: Request) -> Any:
        body = await request.json()
        result = await dashboard.proxy("POST", f"{dashboard.rec_url}/decision", body)
        if isinstance(result, dict):
            dashboard._note_action(
                "decision",
                "决策请求",
                f"目标 {result.get('target')} · 来源 {result.get('source')}",
                1,
            )
        return result

    @app.post("/api/control/preheat")
    async def control_preheat() -> Any:
        result = await dashboard.proxy(
            "POST", f"{dashboard.rec_url}/preheat/run", None, timeout=3.0
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "preheat", "执行预热", f"Top {result.get('top_n', '?')}", 0
            )
        return result

    @app.post("/api/control/evidence/tamper")
    async def control_tamper() -> Any:
        result = await dashboard.proxy(
            "POST", f"{dashboard.rec_url}/evidence/tamper", None
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "tamper", "篡改存证", f"周期 {result.get('cycle', '?')}", 3
            )
        return result

    @app.post("/api/control/probe/{probe_id}/poison")
    async def control_poison(probe_id: int, request: Request) -> Any:
        body = await request.json()
        result = await dashboard.proxy(
            "POST", f"{dashboard.probe_control_url(probe_id)}/fed/poison", body
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "poison",
                "联邦投毒开关",
                f"probe-{probe_id} · {'开启' if body.get('enabled', True) else '关闭'}",
                2,
            )
        return result

    @app.post("/api/control/probe/{probe_id}/malicious")
    async def control_malicious(probe_id: int, request: Request) -> Any:
        body = await request.json()
        result = await dashboard.proxy(
            "POST", f"{dashboard.probe_control_url(probe_id)}/malicious", body
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "malicious",
                "伪造告警",
                f"probe-{probe_id} → {body.get('target', '?')}",
                3,
            )
        return result

    @app.post("/api/control/loadgen/{action}")
    async def control_loadgen(action: str) -> Any:
        if action not in {"start", "stop"}:
            raise HTTPException(status_code=400, detail="action 必须为 start/stop")
        result = await dashboard.proxy(
            "POST", f"{dashboard.loadgen_url}/{action}", {}, timeout=4.0
        )
        if isinstance(result, dict):
            dashboard._note_action(
                "loadgen", "暂停负载" if action == "stop" else "恢复负载", "", 0
            )
        return result

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    if THIRD_PARTY_DIR.is_dir():
        app.mount(
            "/third_party",
            StaticFiles(directory=str(THIRD_PARTY_DIR)),
            name="third_party",
        )
    return app


async def _run(args) -> None:
    config = get_config(args.profile)
    dashboard = Dashboard(config)
    await dashboard.start()
    tune_gc()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    await stop.wait()
    await dashboard.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 多智能体演示看板")
    parser.add_argument("--profile", default=None)
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
