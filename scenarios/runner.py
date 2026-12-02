"""S0～S10 场景运行器。

设计目标：
- YAML 描述场景，步骤可读、可复用、可断言；
- 所有断言都通过真实 HTTP 状态获取，避免“脚本自说自话”；
- 失败时保留最后观测值、步骤耗时与报告，便于定位；
- 每个场景默认先执行 reset，保证从同一基线开始。

用法（在 VM 的 /opt/dns-mas-demo 下）：
    .venv/bin/python -m scenarios.runner scenarios/s1_outage_switch.yaml
    .venv/bin/python -m scenarios.runner --all
    .venv/bin/python -m scenarios.runner --list

支持的动作：
    wait / wait_until / assert / assert_history / assert_reduction
    inject / recover / switch / decision / preheat / loadgen
    poison / malicious / tamper / capture / call / note
    kill / start / sleep / report

断言路径支持列表选择器，例如：
    roots[key=public].health
    fed.participants[probe_id=19].weight_ratio
    recursive.switch.per_second[-1].availability
"""

from __future__ import annotations

import argparse
import asyncio
import html
import json
import os
import re
import subprocess
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import yaml

from src.common.clock import now_ms
from src.common.config import PROJECT_ROOT, get_config
from src.common.nodes import Registry

MISSING = object()


class RunnerError(RuntimeError):
    """运行器自身的错误（配置、HTTP、步骤参数等）。"""


class StepFailed(RunnerError):
    """步骤执行失败，携带可展示的上下文。"""


class PathResolveError(RunnerError):
    """断言路径不存在。"""


# ---------------------------------------------------------------------------
# 路径解析与比较
# ---------------------------------------------------------------------------

_SEGMENT_RE = re.compile(r"^([^\[\]]*)((?:\[[^\]]*\])*)$")
_SELECTOR_RE = re.compile(r"\[([^\]]*)\]")


def _coerce_value(value: str) -> Any:
    """把选择器里的字符串转成 int/float/bool，便于和 JSON 数值比较。"""
    text = value.strip()
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if text.lower() in ("null", "none"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _match_selector(item: Any, selector: str) -> bool:
    """判断列表元素是否命中 [key=value] 或 [probe=probe-9] 选择器。"""
    if not isinstance(item, dict):
        return False
    if "=" not in selector:
        return False
    field_name, expected = selector.split("=", 1)
    field_name = field_name.strip()
    expected = _coerce_value(expected)
    actual = item.get(field_name, MISSING)
    if actual is MISSING:
        # 兼容 probe-9 这类 key 写法：probe=probe-9 也可用 key=probe-9
        actual = item.get("key", MISSING)
    if actual is MISSING:
        return False
    if isinstance(actual, bool) or isinstance(expected, bool):
        return bool(actual) == bool(expected)
    if isinstance(actual, (int, float)) or isinstance(expected, (int, float)):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            pass
    return str(actual) == str(expected)


def _apply_selector(value: Any, selector: str) -> Any:
    selector = selector.strip()
    if selector == "":
        raise PathResolveError("空选择器")
    if isinstance(value, list):
        if selector.lstrip("-").isdigit():
            index = int(selector)
            try:
                return value[index]
            except IndexError as exc:
                raise PathResolveError(f"列表下标越界：{selector}") from exc
        for item in value:
            if _match_selector(item, selector):
                return item
        raise PathResolveError(f"列表中找不到选择器 [{selector}]")
    if isinstance(value, dict):
        if selector in value:
            return value[selector]
        coerced = _coerce_value(selector)
        if coerced in value:
            return value[coerced]
        # 探针 /probe/{id} 的 roots 是 {key: {...}} 字典，
        # 允许 roots[root=public] 这类按字段选择。
        if "=" in selector:
            for item in value.values():
                if _match_selector(item, selector):
                    return item
        raise PathResolveError(f"字典中找不到键：{selector}")
    raise PathResolveError(f"无法对 {type(value).__name__} 应用选择器 [{selector}]")


def resolve_path(obj: Any, path: str) -> Any:
    """解析点号路径与方括号选择器。"""
    if not path:
        return obj
    value = obj
    for segment in path.split("."):
        if segment == "":
            continue
        match = _SEGMENT_RE.match(segment)
        if match is None:
            raise PathResolveError(f"无法解析路径片段：{segment}")
        name, selector_text = match.group(1), match.group(2)
        if name:
            if isinstance(value, dict):
                if name in value:
                    value = value[name]
                else:
                    coerced = _coerce_value(name)
                    if coerced in value:
                        value = value[coerced]
                    else:
                        raise PathResolveError(
                            f"字典中找不到键 {name}；可用键：{sorted(map(str, value.keys()))[:12]}"
                        )
            elif isinstance(value, list):
                if name.lstrip("-").isdigit():
                    try:
                        value = value[int(name)]
                    except IndexError as exc:
                        raise PathResolveError(f"列表下标越界：{name}") from exc
                else:
                    raise PathResolveError(f"列表不能用字段名 {name} 直接访问")
            else:
                raise PathResolveError(f"路径 {path} 在 {type(value).__name__} 处中断")
        for selector in _SELECTOR_RE.findall(selector_text):
            value = _apply_selector(value, selector)
    return value


def _numbers_pair(actual: Any, expected: Any) -> tuple[float, float] | None:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return None
    try:
        return float(actual), float(expected)
    except (TypeError, ValueError):
        return None


def compare(actual: Any, op: str, expected: Any, tolerance: float | None = None) -> bool:
    """断言比较器；数值比较自动转 float，避免 JSON 整数/浮点差异。"""
    op = (op or "eq").strip().lower()
    if op in ("eq", "==", "equals"):
        pair = _numbers_pair(actual, expected)
        if pair is not None:
            return pair[0] == pair[1]
        if isinstance(actual, bool) or isinstance(expected, bool):
            return bool(actual) == bool(expected)
        return actual == expected
    if op in ("ne", "!="):
        return not compare(actual, "eq", expected, tolerance)
    if op in ("lt", "<"):
        pair = _numbers_pair(actual, expected)
        return pair is not None and pair[0] < pair[1]
    if op in ("le", "<="):
        pair = _numbers_pair(actual, expected)
        return pair is not None and pair[0] <= pair[1]
    if op in ("gt", ">"):
        pair = _numbers_pair(actual, expected)
        return pair is not None and pair[0] > pair[1]
    if op in ("ge", ">="):
        pair = _numbers_pair(actual, expected)
        return pair is not None and pair[0] >= pair[1]
    if op == "approx":
        pair = _numbers_pair(actual, expected)
        tol = 1e-6 if tolerance is None else float(tolerance)
        return pair is not None and abs(pair[0] - pair[1]) <= tol
    if op == "between":
        if not isinstance(expected, (list, tuple)) or len(expected) != 2:
            return False
        pair = _numbers_pair(actual, expected[0])
        pair_hi = _numbers_pair(actual, expected[1])
        return pair is not None and pair_hi is not None and pair[0] >= pair[1] and pair_hi[0] <= pair_hi[1]
    if op in ("in", "not_in"):
        if isinstance(expected, str):
            hit = actual in expected if isinstance(actual, str) else str(actual) in expected
        elif isinstance(expected, (list, tuple, set)):
            hit = any(compare(actual, "eq", item, tolerance) for item in expected)
        else:
            hit = compare(actual, "eq", expected, tolerance)
        return hit if op == "in" else not hit
    if op == "contains":
        if isinstance(actual, dict):
            return expected in actual
        if isinstance(actual, (list, tuple, set)):
            return any(compare(item, "eq", expected, tolerance) for item in actual)
        return str(expected) in str(actual)
    if op in ("truthy", "true"):
        return bool(actual)
    if op in ("falsey", "false"):
        return not bool(actual)
    if op == "matches":
        try:
            return re.search(str(expected), str(actual)) is not None
        except re.error:
            return False
    raise RunnerError(f"未知比较操作符：{op}")


def _short(value: Any, limit: int = 240) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# 结果模型
# ---------------------------------------------------------------------------


@dataclass
class StepResult:
    index: int
    action: str
    name: str
    status: str
    started_ms: int
    ended_ms: int
    duration_ms: int
    detail: str = ""
    error: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScenarioResult:
    scenario_id: str
    name: str
    profile: str
    dashboard: str
    started_ms: int
    ended_ms: int
    duration_ms: int
    status: str
    error: str
    steps: list[StepResult]
    captures: dict[str, Any]
    variables: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "profile": self.profile,
            "dashboard": self.dashboard,
            "started_ms": self.started_ms,
            "ended_ms": self.ended_ms,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error": self.error,
            "steps": [item.to_dict() for item in self.steps],
            "captures": self.captures,
            "variables": self.variables,
        }


# ---------------------------------------------------------------------------
# 场景运行器
# ---------------------------------------------------------------------------


class ScenarioRunner:
    def __init__(
        self,
        scenario_path: Path,
        profile: str,
        dashboard_url: str,
        report_dir: Path,
        *,
        reset: bool = True,
        verbose: bool = False,
        no_html: bool = False,
        wait_dashboard_s: float = 60.0,
    ):
        self.path = scenario_path
        self.scenario = self._load_scenario(scenario_path)
        self.scenario_id = str(self.scenario.get("id") or scenario_path.stem)
        self.name = str(self.scenario.get("name") or self.scenario_id)
        self.profile = profile
        self.config = get_config(profile)
        self.registry = Registry(self.config)
        self.dashboard_url = dashboard_url.rstrip("/")
        self.report_dir = report_dir
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.reset_enabled = reset
        self.verbose = verbose
        self.no_html = no_html
        self.wait_dashboard_s = wait_dashboard_s
        self.client: httpx.AsyncClient | None = None
        self.vars: dict[str, Any] = {}
        self.captures: dict[str, Any] = {}
        self.steps: list[StepResult] = []
        self._step_index = 0
        self._abort = False

        self.rec_url = self.registry.recursive.http_url
        self.collector_url = self.registry.collector.http_url
        self.loadgen_url = self.registry.loadgen.http_url
        self.probe_url = (
            f"http://{self.registry.probe_api['ip']}:{self.registry.probe_api['http_port']}"
        )
        self.scheduler_urls = {
            item.key: item.http_url for item in self.registry.schedulers
        }
        self.root_urls = {
            key: root.control_url for key, root in self.registry.roots.items()
        }

    # ------------------------------------------------------------- 配置
    @staticmethod
    def _load_scenario(path: Path) -> dict[str, Any]:
        if not path.exists():
            raise RunnerError(f"场景文件不存在：{path}")
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        if not isinstance(data, dict):
            raise RunnerError(f"场景文件顶层必须是映射：{path}")
        if not data.get("id"):
            data["id"] = path.stem
        return data

    def _scenario_timeout_s(self) -> float:
        return float(self.scenario.get("timeout_s", 180.0))

    def _step_timeout_s(self, step: dict[str, Any]) -> float:
        return float(step.get("timeout_s", 8.0))

    def _log(self, text: str) -> None:
        if self.verbose:
            print(text, flush=True)

    # ------------------------------------------------------------- HTTP
    async def _http(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 8.0,
    ) -> tuple[int, Any]:
        assert self.client is not None
        try:
            response = await self.client.request(
                method,
                url,
                json=json_body,
                content=content,
                headers=headers,
                timeout=httpx.Timeout(timeout),
            )
        except Exception as exc:
            raise RunnerError(f"HTTP 请求失败：{method} {url} ({exc!r})") from exc
        try:
            payload = response.json()
        except Exception:
            payload = response.text
        return int(response.status_code), payload

    async def _get(self, url: str, timeout: float = 8.0) -> Any:
        status, payload = await self._http("GET", url, timeout=timeout)
        if status >= 400:
            raise RunnerError(f"GET {url} 返回 {status}：{_short(payload)}")
        return payload

    async def fetch(self, source: str | None = None) -> Any:
        """按数据源读取状态；source 缺省为 dashboard。"""
        source = (source or "dashboard").strip()
        if source.startswith("var:"):
            name = source[4:]
            if name not in self.vars:
                raise RunnerError(f"变量不存在：{name}")
            return self.vars[name]
        if source == "dashboard":
            return await self._get(f"{self.dashboard_url}/api/state")
        if source == "history":
            return await self._get(f"{self.dashboard_url}/api/history?limit=1800")
        if source == "params":
            return await self._get(f"{self.dashboard_url}/api/params")
        if source == "recursive":
            return await self._get(f"{self.rec_url}/state")
        if source == "recursive_evidence":
            return await self._get(f"{self.rec_url}/evidence")
        if source == "recursive_verify":
            return await self._get(f"{self.rec_url}/verify")
        if source == "probe":
            return await self._get(f"{self.probe_url}/state")
        if source == "probe_fed":
            return await self._get(f"{self.probe_url}/fed")
        if source.startswith("probe:"):
            # 支持 probe:19 与 probe:probe-1 两种写法；后者按节点 key 查 num_id。
            ref = source.split(":", 1)[1]
            if ref.isdigit():
                probe_id = int(ref)
            else:
                probe = next(
                    (item for item in self.registry.probes if item.key == ref), None
                )
                if probe is None:
                    raise RunnerError(f"未知探针：{ref}")
                probe_id = probe.num_id
            return await self._get(f"{self.probe_url}/probe/{probe_id}")
        if source == "collector":
            return await self._get(f"{self.collector_url}/snapshot")
        if source == "loadgen":
            return await self._get(f"{self.loadgen_url}/state")
        if source == "scheduler":
            return await self._fetch_first_scheduler()
        if source.startswith("scheduler:"):
            key = source.split(":", 1)[1]
            if key not in self.scheduler_urls:
                raise RunnerError(f"未知调度器：{key}")
            return await self._get(f"{self.scheduler_urls[key]}/state")
        if source.startswith("mockroot:"):
            key = source.split(":", 1)[1]
            if key not in self.root_urls:
                raise RunnerError(f"未知根：{key}")
            return await self._get(f"{self.root_urls[key]}/state")
        raise RunnerError(f"未知数据源：{source}")

    async def _fetch_first_scheduler(self) -> Any:
        last_error: Exception | None = None
        for url in self.scheduler_urls.values():
            try:
                return await self._get(f"{url}/state", timeout=3.0)
            except Exception as exc:  # noqa: BLE001 - 逐个尝试是预期行为
                last_error = exc
        raise RunnerError(f"所有调度器均不可达：{last_error}")

    # ------------------------------------------------------------- 断言轮询
    async def _poll_condition(
        self,
        source: str,
        path: str,
        op: str,
        expected: Any,
        timeout_s: float,
        interval_s: float,
        tolerance: float | None = None,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.1, timeout_s)
        attempts = 0
        last_actual: Any = MISSING
        last_error = ""
        started = time.monotonic()
        while True:
            attempts += 1
            try:
                snapshot = await self.fetch(source)
                actual = resolve_path(snapshot, path)
                last_actual = actual
                if compare(actual, op, expected, tolerance):
                    return {
                        "passed": True,
                        "actual": actual,
                        "attempts": attempts,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "source": source,
                        "path": path,
                    }
            except PathResolveError as exc:
                last_error = str(exc)
                last_actual = MISSING
            except Exception as exc:  # noqa: BLE001 - 轮询期间上游可能短暂不可达
                last_error = repr(exc)
                last_actual = MISSING
            if time.monotonic() >= deadline:
                return {
                    "passed": False,
                    "actual": None if last_actual is MISSING else last_actual,
                    "attempts": attempts,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "source": source,
                    "path": path,
                    "expected": expected,
                    "op": op,
                    "error": last_error or "条件未满足",
                }
            await asyncio.sleep(max(0.05, interval_s))

    async def _assert_conditions(self, step: dict[str, Any]) -> dict[str, Any]:
        top_source = step.get("source", "dashboard")
        top_path = step.get("path", "")
        top_op = step.get("op", "eq")
        top_value = step.get("value", None)
        top_tolerance = step.get("tolerance")
        timeout_s = self._step_timeout_s(step)
        interval_s = float(step.get("interval_s", 0.25))
        mode = str(step.get("mode", "all")).lower()
        conditions = step.get("conditions")
        if conditions is None:
            if not top_path:
                raise RunnerError("assert 步骤缺少 path 或 conditions")
            condition = {
                "source": top_source,
                "path": top_path,
                "op": top_op,
                "value": top_value,
                "tolerance": top_tolerance,
            }
            # 顶层写法的 value_from / value_path 需要下沉到单条件里，
            # 否则断言会退化为与 null 比较。
            if "value_from" in step:
                condition["value_from"] = step["value_from"]
            if "value_path" in step:
                condition["value_path"] = step["value_path"]
            conditions = [condition]
        if not isinstance(conditions, list) or not conditions:
            raise RunnerError("conditions 必须是非空列表")

        results: list[dict[str, Any]] = []
        started = time.monotonic()
        deadline = started + max(0.1, timeout_s)
        while True:
            results = []
            for condition in conditions:
                if not isinstance(condition, dict):
                    raise RunnerError("condition 必须是映射")
                source = condition.get("source", top_source)
                path = condition.get("path", top_path)
                op = condition.get("op", top_op)
                if "value_from" in condition:
                    var_name = str(condition["value_from"])
                    if var_name not in self.vars:
                        raise RunnerError(f"value_from 变量不存在：{var_name}")
                    expected = self.vars[var_name]
                else:
                    expected = condition.get("value", top_value)
                tolerance = condition.get("tolerance", top_tolerance)
                if not path:
                    raise RunnerError("condition 缺少 path")
                try:
                    snapshot = await self.fetch(source)
                    actual = resolve_path(snapshot, path)
                    if "value_path" in condition:
                        # 跨字段比较：expected 来自同一快照的另一个路径，
                        # 例如全局准确率 >= 等权平均准确率。
                        expected = resolve_path(
                            snapshot, str(condition["value_path"])
                        )
                except PathResolveError as exc:
                    results.append(
                        {
                            "passed": False,
                            "source": source,
                            "path": path,
                            "op": op,
                            "expected": expected,
                            "error": str(exc),
                        }
                    )
                    continue
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        {
                            "passed": False,
                            "source": source,
                            "path": path,
                            "op": op,
                            "expected": expected,
                            "error": repr(exc),
                        }
                    )
                    continue
                passed = compare(actual, op, expected, tolerance)
                results.append(
                    {
                        "passed": passed,
                        "source": source,
                        "path": path,
                        "op": op,
                        "expected": expected,
                        "actual": actual,
                    }
                )
            if mode == "any":
                passed = any(item.get("passed") for item in results)
            else:
                passed = all(item.get("passed") for item in results)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            if passed:
                max_duration_ms = step.get("max_duration_ms")
                if max_duration_ms is not None and elapsed_ms > int(max_duration_ms):
                    return {
                        "passed": False,
                        "conditions": results,
                        "elapsed_ms": elapsed_ms,
                        "error": (
                            f"条件满足但耗时 {elapsed_ms}ms 超过上限 "
                            f"{int(max_duration_ms)}ms"
                        ),
                    }
                return {
                    "passed": True,
                    "conditions": results,
                    "elapsed_ms": elapsed_ms,
                }
            if time.monotonic() >= deadline:
                return {
                    "passed": False,
                    "conditions": results,
                    "elapsed_ms": elapsed_ms,
                }
            await asyncio.sleep(interval_s)

    async def _assert_history(self, step: dict[str, Any]) -> dict[str, Any]:
        source = step.get("source", "history")
        path = step.get("path", "")
        if not path:
            raise RunnerError("assert_history 缺少 path")
        window_s = float(step.get("window_s", 60.0))
        min_points = int(step.get("min_points", 10))
        aggregate = str(step.get("aggregate", "max")).lower()
        op = step.get("op", "eq")
        expected = step.get("value")
        if "value_from" in step:
            expected = self.vars.get(str(step["value_from"]), MISSING)
            if expected is MISSING:
                raise RunnerError(f"value_from 变量不存在：{step['value_from']}")
        timeout_s = self._step_timeout_s(step)
        interval_s = float(step.get("interval_s", 0.5))
        deadline = time.monotonic() + max(0.1, timeout_s)
        started = time.monotonic()
        last: dict[str, Any] = {}
        while True:
            payload = await self.fetch(source)
            points = payload.get("points", []) if isinstance(payload, dict) else []
            cutoff = now_ms() - int(window_s * 1000)
            window = [item for item in points if int(item.get("ts_ms", 0)) >= cutoff]
            values: list[Any] = []
            errors: list[str] = []
            for point in window:
                try:
                    values.append(resolve_path(point, path))
                except PathResolveError as exc:
                    errors.append(str(exc))
            numeric = [item for item in values if isinstance(item, (int, float)) and not isinstance(item, bool)]
            if len(numeric) >= min_points:
                if aggregate == "max":
                    actual = max(numeric)
                elif aggregate == "min":
                    actual = min(numeric)
                elif aggregate in ("avg", "mean"):
                    actual = sum(numeric) / len(numeric)
                elif aggregate == "last":
                    actual = numeric[-1]
                elif aggregate == "first":
                    actual = numeric[0]
                elif aggregate == "sum":
                    actual = sum(numeric)
                elif aggregate == "count":
                    actual = len(numeric)
                else:
                    raise RunnerError(f"未知聚合方式：{aggregate}")
                last = {
                    "passed": compare(actual, op, expected),
                    "actual": actual,
                    "aggregate": aggregate,
                    "points": len(numeric),
                    "window_s": window_s,
                    "path": path,
                    "expected": expected,
                    "op": op,
                }
            else:
                last = {
                    "passed": False,
                    "actual": None,
                    "aggregate": aggregate,
                    "points": len(numeric),
                    "window_s": window_s,
                    "path": path,
                    "expected": expected,
                    "op": op,
                    "error": f"窗口内有效点不足：{len(numeric)}/{min_points}"
                    + (f"；{errors[-1]}" if errors else ""),
                }
            if last.get("passed") or time.monotonic() >= deadline:
                last["elapsed_ms"] = int((time.monotonic() - started) * 1000)
                return last
            await asyncio.sleep(interval_s)

    # ------------------------------------------------------------- 步骤实现
    async def run_step(self, step: dict[str, Any]) -> StepResult:
        action = str(step.get("action", "")).strip()
        name = str(step.get("name") or action or f"step-{self._step_index + 1}")
        started_ms = now_ms()
        started_mono = time.monotonic()
        index = self._step_index
        self._step_index += 1
        result = StepResult(
            index=index,
            action=action,
            name=name,
            status="running",
            started_ms=started_ms,
            ended_ms=started_ms,
            duration_ms=0,
        )
        self.steps.append(result)
        self._log(f"[RUN ] {index:02d} {action:<18} {name}")
        try:
            if action in ("wait_until", "assert"):
                data = await self._assert_conditions(step)
            elif action == "assert_history":
                data = await self._assert_history(step)
            elif action == "assert_reduction":
                data = await self._assert_reduction(step)
            elif action == "wait":
                data = await self._wait(step)
            elif action in ("inject", "fault"):
                data = await self._inject(step)
            elif action == "recover":
                data = await self._recover(step)
            elif action == "switch":
                data = await self._switch(step)
            elif action == "decision":
                data = await self._decision(step)
            elif action == "preheat":
                data = await self._preheat(step)
            elif action == "loadgen":
                data = await self._loadgen(step)
            elif action == "poison":
                data = await self._poison(step)
            elif action == "malicious":
                data = await self._malicious(step)
            elif action == "tamper":
                data = await self._tamper(step)
            elif action == "capture":
                data = await self._capture(step)
            elif action == "call":
                data = await self._call(step)
            elif action == "kill":
                data = await self._component_action(step, "stop")
            elif action == "start":
                data = await self._component_action(step, "start")
            elif action == "sleep":
                seconds = float(step.get("seconds", 1.0))
                await asyncio.sleep(max(0.0, seconds))
                data = {"seconds": seconds}
            elif action == "note":
                data = {"text": str(step.get("text", ""))}
            elif action == "report":
                data = {"marker": str(step.get("text", "报告标记"))}
            elif action in ("", None):
                raise RunnerError("步骤缺少 action")
            else:
                raise RunnerError(f"未知动作：{action}")

            if data.get("passed") is False:
                raise StepFailed(
                    data.get("error")
                    or f"断言未通过：{_short(data.get('conditions') or data)}"
                )
            result.status = "passed"
            result.detail = str(
                step.get("success_text")
                or data.get("detail")
                or (f"实际值 {_short(data.get('actual'))}" if "actual" in data else "完成")
            )
            result.data = data
            self._log(f"[PASS] {index:02d} {action:<18} {result.duration_ms}ms {result.detail}")
        except Exception as exc:  # noqa: BLE001 - 单步失败要进入报告
            result.status = "failed"
            result.error = f"{type(exc).__name__}: {exc}"
            result.detail = result.error
            if not isinstance(exc, StepFailed):
                result.data = {"traceback": traceback.format_exc(limit=3)}
            self._log(f"[FAIL] {index:02d} {action:<18} {result.error}")
        finally:
            result.ended_ms = now_ms()
            result.duration_ms = int((time.monotonic() - started_mono) * 1000)
        return result

    async def _wait(self, step: dict[str, Any]) -> dict[str, Any]:
        if step.get("conditions") or step.get("path"):
            return await self._assert_conditions({**step, "action": "assert"})
        seconds = float(step.get("seconds", 1.0))
        await asyncio.sleep(max(0.0, seconds))
        return {"seconds": seconds, "detail": f"等待 {seconds:.1f}s"}

    async def _inject(self, step: dict[str, Any]) -> dict[str, Any]:
        faults = step.get("faults")
        if faults is None:
            faults = [
                {
                    "root": step.get("root"),
                    "kind": step.get("kind"),
                    "params": step.get("params") or {},
                }
            ]
        if not isinstance(faults, list) or not faults:
            raise RunnerError("inject 需要 faults 列表或 root/kind")
        applied: list[dict[str, Any]] = []
        for fault in faults:
            root = str(fault.get("root") or step.get("root") or "")
            kind = str(fault.get("kind") or step.get("kind") or "")
            if not root or kind not in {
                "drop",
                "delay",
                "servfail",
                "corrupt",
                "serial",
                "load",
            }:
                raise RunnerError(f"inject 参数不完整：root={root!r} kind={kind!r}")
            body = dict(fault.get("params") or step.get("params") or {})
            status, payload = await self._http(
                "POST",
                f"{self.dashboard_url}/api/control/root/{root}/fault/{kind}",
                json_body=body,
            )
            if status >= 400:
                raise StepFailed(
                    f"注入 {root}/{kind} 失败（HTTP {status}）：{_short(payload)}"
                )
            applied.append(
                {"root": root, "kind": kind, "params": body, "response": payload}
            )
        return {
            "faults": applied,
            "detail": "；".join(
                f"{item['root']}/{item['kind']} {_short(item['params'], 80)}"
                for item in applied
            ),
        }

    async def _recover(self, step: dict[str, Any]) -> dict[str, Any]:
        roots = step.get("roots")
        if roots is None:
            roots = [step.get("root")] if step.get("root") else []
        if not roots:
            raise RunnerError("recover 缺少 root 或 roots")
        responses: list[dict[str, Any]] = []
        for root in roots:
            status, payload = await self._http(
                "POST",
                f"{self.dashboard_url}/api/control/root/{root}/recover",
                json_body={},
            )
            if status >= 400:
                raise StepFailed(
                    f"恢复 {root} 失败（HTTP {status}）：{_short(payload)}"
                )
            responses.append({"root": root, "response": payload})
        return {"roots": responses, "detail": f"已恢复：{', '.join(map(str, roots))}"}

    async def _switch(self, step: dict[str, Any]) -> dict[str, Any]:
        target = str(step.get("target", ""))
        if not target:
            raise RunnerError("switch 缺少 target")
        body = {
            "target": target,
            "reason": str(step.get("reason", "manual_demo")),
            "event_id": int(step.get("event_id", 0)),
        }
        status, payload = await self._http(
            "POST", f"{self.dashboard_url}/api/control/switch", json_body=body
        )
        expect_status = step.get("expect_status", 200)
        if isinstance(expect_status, int):
            expect_status = [expect_status]
        expect_status = [int(item) for item in expect_status]
        if status not in expect_status:
            raise StepFailed(
                f"切换请求返回 HTTP {status}（期望 {expect_status}）：{_short(payload)}"
            )
        if "expect_started" in step and isinstance(payload, dict):
            expected = bool(step["expect_started"])
            if bool(payload.get("started")) != expected:
                raise StepFailed(
                    f"switch started={payload.get('started')}，期望 {expected}：{_short(payload)}"
                )
        if step.get("save_as"):
            self.vars[str(step["save_as"])] = payload
        return {
            "request": body,
            "http_status": status,
            "response": payload,
            "detail": f"请求切换至 {target}，HTTP {status}",
        }

    async def _decision(self, step: dict[str, Any]) -> dict[str, Any]:
        body = {
            "level": int(step.get("level", 3)),
            "event_id": int(step.get("event_id", 0)),
        }
        status, payload = await self._http(
            "POST", f"{self.dashboard_url}/api/control/decision", json_body=body
        )
        if status >= 400:
            raise StepFailed(f"决策请求失败（HTTP {status}）：{_short(payload)}")
        name = str(step.get("save_as", "decision"))
        self.vars[name] = payload
        return {
            "request": body,
            "response": payload,
            "detail": f"决策 target={payload.get('target')} source={payload.get('source')}",
        }

    async def _preheat(self, step: dict[str, Any]) -> dict[str, Any]:
        status, payload = await self._http(
            "POST", f"{self.dashboard_url}/api/control/preheat", json_body=None
        )
        if status >= 400:
            raise StepFailed(f"预热请求失败（HTTP {status}）：{_short(payload)}")
        return {
            "response": payload,
            "detail": f"预热 Top {payload.get('top_n')} @ {payload.get('qps')} QPS",
        }

    async def _loadgen(self, step: dict[str, Any]) -> dict[str, Any]:
        action = str(step.get("operation") or step.get("op") or step.get("state") or "start")
        if action not in ("start", "stop"):
            raise RunnerError(f"loadgen operation 必须是 start/stop：{action}")
        status, payload = await self._http(
            "POST",
            f"{self.dashboard_url}/api/control/loadgen/{action}",
            json_body={},
        )
        if status >= 400:
            raise StepFailed(f"负载 {action} 失败（HTTP {status}）：{_short(payload)}")
        return {"operation": action, "response": payload, "detail": f"负载 {action}"}

    async def _poison(self, step: dict[str, Any]) -> dict[str, Any]:
        probe_id = int(step.get("probe_id", 19))
        enabled = bool(step.get("enabled", True))
        status, payload = await self._http(
            "POST",
            f"{self.dashboard_url}/api/control/probe/{probe_id}/poison",
            json_body={"enabled": enabled},
        )
        if status >= 400:
            raise StepFailed(f"投毒开关失败（HTTP {status}）：{_short(payload)}")
        return {
            "probe_id": probe_id,
            "enabled": enabled,
            "response": payload,
            "detail": f"probe-{probe_id} 投毒={'开启' if enabled else '关闭'}",
        }

    async def _malicious(self, step: dict[str, Any]) -> dict[str, Any]:
        probe_id = int(step.get("probe_id", 19))
        body = {
            "target": str(step.get("target", "public")),
            "level": int(step.get("level", 3)),
            "interval_s": float(step.get("interval_s", 0.5)),
            "duration_s": float(step.get("duration_s", 20.0)),
            "bucket_s": int(step.get("bucket_s", 5)),
        }
        status, payload = await self._http(
            "POST",
            f"{self.dashboard_url}/api/control/probe/{probe_id}/malicious",
            json_body=body,
        )
        if status >= 400:
            raise StepFailed(f"伪造告警失败（HTTP {status}）：{_short(payload)}")
        return {
            "probe_id": probe_id,
            "request": body,
            "response": payload,
            "detail": f"probe-{probe_id} 伪造 {body['target']} 告警 {body['duration_s']}s",
        }

    async def _tamper(self, step: dict[str, Any]) -> dict[str, Any]:
        status, payload = await self._http(
            "POST", f"{self.dashboard_url}/api/control/evidence/tamper", json_body=None
        )
        if status >= 400:
            raise StepFailed(f"存证篡改失败（HTTP {status}）：{_short(payload)}")
        name = str(step.get("save_as", "tamper"))
        self.vars[name] = payload
        return {
            "response": payload,
            "detail": f"篡改周期 {payload.get('cycle')}，新根 {str(payload.get('new_root'))[:16]}…",
        }

    async def _capture(self, step: dict[str, Any]) -> dict[str, Any]:
        source = str(step.get("source", "dashboard"))
        payload = await self.fetch(source)
        name = str(step.get("name") or step.get("save_as") or f"capture-{len(self.captures) + 1}")
        data: Any = payload
        path = step.get("path")
        if path:
            data = resolve_path(payload, str(path))
        if step.get("save_as"):
            self.vars[str(step["save_as"])] = data
        self.captures[name] = {
            "source": source,
            "path": path,
            "ts_ms": now_ms(),
            "value": data,
        }
        return {
            "capture": name,
            "value": data,
            "detail": f"采集 {name} = {_short(data)}",
        }

    async def _call(self, step: dict[str, Any]) -> dict[str, Any]:
        target = str(step.get("target", "dashboard"))
        path = str(step.get("path", ""))
        base = self._target_base(target)
        url = f"{base}{path}"
        method = str(step.get("method", "GET")).upper()
        status, payload = await self._http(
            method,
            url,
            json_body=step.get("body"),
            timeout=float(step.get("http_timeout_s", 8.0)),
        )
        expect_status = step.get("expect_status", 200)
        if isinstance(expect_status, int):
            expect_status = [expect_status]
        expect_status = [int(item) for item in expect_status]
        if status not in expect_status:
            raise StepFailed(
                f"{method} {url} 返回 HTTP {status}（期望 {expect_status}）：{_short(payload)}"
            )
        if step.get("save_as"):
            self.vars[str(step["save_as"])] = payload
        return {
            "request": {"method": method, "url": url, "body": step.get("body")},
            "http_status": status,
            "response": payload,
            "detail": f"{method} {path} → HTTP {status}",
        }

    def _target_base(self, target: str) -> str:
        if target == "dashboard":
            return self.dashboard_url
        if target == "recursive":
            return self.rec_url
        if target == "collector":
            return self.collector_url
        if target == "loadgen":
            return self.loadgen_url
        if target == "probe":
            return self.probe_url
        if target.startswith("probe:"):
            return self.probe_url
        if target == "scheduler":
            return next(iter(self.scheduler_urls.values()))
        if target.startswith("scheduler:"):
            key = target.split(":", 1)[1]
            if key not in self.scheduler_urls:
                raise RunnerError(f"未知调度器：{key}")
            return self.scheduler_urls[key]
        if target.startswith("mockroot:"):
            key = target.split(":", 1)[1]
            if key not in self.root_urls:
                raise RunnerError(f"未知根：{key}")
            return self.root_urls[key]
        raise RunnerError(f"未知 target：{target}")

    async def _component_action(self, step: dict[str, Any], action: str) -> dict[str, Any]:
        component = str(step.get("component", "")).strip()
        if not component:
            raise RunnerError(f"{action} 缺少 component")
        command = [
            sys.executable,
            "-m",
            "src.orchestrator",
            action,
            "--only",
            component,
            "--profile",
            self.profile,
        ]
        env = {
            **os.environ,
            "PYTHONPATH": str(PROJECT_ROOT),
            "DNSMAS_PROFILE": self.profile,
        }
        completed = subprocess.run(
            command,
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=float(step.get("process_timeout_s", 40.0)),
        )
        output = (completed.stdout or "").strip()
        error = (completed.stderr or "").strip()
        if completed.returncode != 0:
            raise StepFailed(
                f"组件 {component} {action} 失败（exit={completed.returncode}）："
                f"{_short(output or error, 300)}"
            )
        return {
            "component": component,
            "action": action,
            "output": output,
            "detail": f"{component} {action} 完成",
        }

    async def _assert_reduction(self, step: dict[str, Any]) -> dict[str, Any]:
        source = str(step.get("source", "dashboard"))
        path = str(step.get("path", ""))
        baseline_var = str(step.get("baseline_var", ""))
        if not path or baseline_var not in self.vars:
            raise RunnerError(
                f"assert_reduction 需要 path 与已存在的 baseline_var：{baseline_var!r}"
            )
        baseline = self.vars[baseline_var]
        try:
            baseline_value = float(baseline)
        except (TypeError, ValueError) as exc:
            raise RunnerError(f"baseline_var 不是数值：{baseline!r}") from exc
        if abs(baseline_value) < 1e-12:
            raise RunnerError("baseline 为 0，无法计算下降比例")
        min_reduction = float(step.get("min_reduction_pct", 80.0))
        timeout_s = self._step_timeout_s(step)
        interval_s = float(step.get("interval_s", 0.5))
        deadline = time.monotonic() + max(0.1, timeout_s)
        started = time.monotonic()
        last: dict[str, Any] = {}
        while True:
            payload = await self.fetch(source)
            try:
                current = float(resolve_path(payload, path))
                reduction = (baseline_value - current) / abs(baseline_value) * 100.0
                last = {
                    "passed": reduction + 1e-9 >= min_reduction,
                    "baseline": baseline_value,
                    "actual": current,
                    "reduction_pct": round(reduction, 2),
                    "min_reduction_pct": min_reduction,
                    "path": path,
                    "source": source,
                }
            except PathResolveError as exc:
                last = {
                    "passed": False,
                    "baseline": baseline_value,
                    "actual": None,
                    "error": str(exc),
                    "path": path,
                    "source": source,
                }
            if last.get("passed") or time.monotonic() >= deadline:
                last["elapsed_ms"] = int((time.monotonic() - started) * 1000)
                return last
            await asyncio.sleep(interval_s)

    # ------------------------------------------------------------- 生命周期
    async def reset_demo(self) -> None:
        script = PROJECT_ROOT / "scripts" / "reset_demo.sh"
        if not script.exists():
            raise RunnerError(f"重置脚本不存在：{script}")
        completed = subprocess.run(
            ["bash", str(script)],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            # 启动约 20 个进程并等待 9 探针/5 调度器就绪，90s 在 4 vCPU VM 上偏紧。
            timeout=180.0,
        )
        if completed.returncode != 0:
            raise RunnerError(
                "reset_demo.sh 执行失败："
                + _short((completed.stdout or "") + (completed.stderr or ""), 600)
            )

    async def wait_dashboard(self) -> None:
        deadline = time.monotonic() + self.wait_dashboard_s
        last_error = ""
        while time.monotonic() < deadline:
            try:
                assert self.client is not None
                response = await self.client.get(f"{self.dashboard_url}/health", timeout=3.0)
                if response.status_code == 200:
                    payload = response.json()
                    if int(payload.get("latest_ms", 0) or 0) > 0:
                        return
            except Exception as exc:  # noqa: BLE001
                last_error = repr(exc)
            await asyncio.sleep(0.5)
        raise RunnerError(f"看板未就绪：{last_error}")

    async def run(self) -> ScenarioResult:
        started_ms = now_ms()
        started_mono = time.monotonic()
        status = "passed"
        error = ""
        self.client = httpx.AsyncClient(
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10)
        )
        try:
            if self.reset_enabled:
                self._log("[....] 执行 reset_demo.sh")
                await self.reset_demo()
            await self.wait_dashboard()
            setup = self.scenario.get("setup") or []
            steps = self.scenario.get("steps") or []
            if not isinstance(setup, list) or not isinstance(steps, list):
                raise RunnerError("setup/steps 必须是列表")
            for step in setup:
                if not isinstance(step, dict):
                    raise RunnerError("setup 中的步骤必须是映射")
                result = await self.run_step(step)
                if result.status != "passed":
                    raise StepFailed(f"前置步骤失败：{result.name}")
            for step in steps:
                if not isinstance(step, dict):
                    raise RunnerError("steps 中的步骤必须是映射")
                if time.monotonic() - started_mono >= self._scenario_timeout_s():
                    raise RunnerError(
                        f"场景超时：{self._scenario_timeout_s():.0f}s"
                    )
                result = await self.run_step(step)
                if result.status != "passed" and not self.scenario.get("continue_on_fail", False):
                    raise StepFailed(f"步骤失败：{result.name}")
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"
            self._log(f"[FAIL] 场景 {self.scenario_id}：{error}")
        finally:
            teardown = self.scenario.get("teardown") or []
            if isinstance(teardown, list):
                for step in teardown:
                    if not isinstance(step, dict):
                        continue
                    try:
                        result = await self.run_step(step)
                        if result.status != "passed":
                            status = "failed"
                            error = (error + "；" if error else "") + (
                                f"清理步骤失败：{result.name}"
                            )
                    except Exception as exc:  # noqa: BLE001
                        status = "failed"
                        error = (error + "；" if error else "") + f"清理异常：{exc!r}"
            if self.client is not None:
                await self.client.aclose()
                self.client = None
        result = ScenarioResult(
            scenario_id=self.scenario_id,
            name=self.name,
            profile=self.profile,
            dashboard=self.dashboard_url,
            started_ms=started_ms,
            ended_ms=now_ms(),
            duration_ms=int((time.monotonic() - started_mono) * 1000),
            status=status,
            error=error,
            steps=self.steps,
            captures=self.captures,
            variables=self._serializable_vars(),
        )
        return result

    def _serializable_vars(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for name, value in self.vars.items():
            try:
                json.dumps(value, ensure_ascii=False, default=str)
                result[name] = value
            except Exception:  # noqa: BLE001
                result[name] = repr(value)
        return result

    # ------------------------------------------------------------- 报告
    def write_report(self, result: ScenarioResult) -> tuple[Path, Path | None]:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        base = f"{self.scenario_id.lower()}-{stamp}"
        json_path = self.report_dir / f"{base}.json"
        report = result.to_dict()
        report["scenario_file"] = str(self.path)
        report["generated_at"] = datetime.now().isoformat(timespec="seconds")
        report["params"] = self._params_snapshot()
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        html_path: Path | None = None
        if not self.no_html:
            html_path = self.report_dir / f"{base}.html"
            html_path.write_text(render_html(report), encoding="utf-8")
        return json_path, html_path

    def _params_snapshot(self) -> dict[str, Any]:
        switch = self.config.get_path("switch", {}) or {}
        probe = self.config.get_path("probe", {}) or {}
        fed = self.config.get_path("federated", {}) or {}
        return {
            "profile": self.profile,
            "probe_interval_s": probe.get("interval_s"),
            "window_s": probe.get("window_s"),
            "sigma_cycles": probe.get("sigma_cycles"),
            "switch_duration_s": switch.get("duration_s"),
            "switch_t0_s": switch.get("t0_s"),
            "switch_k": switch.get("k"),
            "success_threshold": switch.get("success_threshold"),
            "min_samples_per_second": switch.get("min_samples_per_second"),
            "recovery_hold_s": switch.get("recovery_hold_s"),
            "cooldown_s": switch.get("cooldown_s"),
            "federated_round_s": fed.get("round_s"),
        }


# ---------------------------------------------------------------------------
# HTML 报告（无外部依赖，便于离线分发）
# ---------------------------------------------------------------------------


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def render_html(report: dict[str, Any]) -> str:
    status = report.get("status", "unknown")
    status_text = {"passed": "通过", "failed": "失败"}.get(status, status)
    status_class = "ok" if status == "passed" else "bad"
    rows = []
    for step in report.get("steps", []):
        cls = "ok" if step.get("status") == "passed" else "bad"
        label = "通过" if step.get("status") == "passed" else "失败"
        detail = step.get("detail") or step.get("error") or ""
        rows.append(
            "<tr>"
            f"<td>{step.get('index', '')}</td>"
            f"<td>{_e(step.get('action'))}</td>"
            f"<td>{_e(step.get('name'))}</td>"
            f'<td class="{cls}">{label}</td>'
            f"<td class=\"num\">{step.get('duration_ms', 0)}</td>"
            f"<td><code>{_e(detail[:800])}</code></td>"
            "</tr>"
        )
    captures = []
    for name, item in (report.get("captures") or {}).items():
        captures.append(
            "<tr>"
            f"<td>{_e(name)}</td>"
            f"<td>{_e(item.get('source'))}</td>"
            f"<td>{_e(item.get('path') or '—')}</td>"
            f"<td><code>{_e(_short(item.get('value'), 500))}</code></td>"
            "</tr>"
        )
    params = report.get("params") or {}
    param_rows = "".join(
        f"<tr><td>{_e(key)}</td><td>{_e(value)}</td></tr>"
        for key, value in params.items()
    )
    error_block = (
        f'<div class="error"><strong>失败原因：</strong><code>{_e(report.get("error"))}</code></div>'
        if report.get("error")
        else ""
    )
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(report.get('scenario_id'))} · {_e(report.get('name'))} · 场景报告</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ margin: 0; background: #f5f6f8; color: #1c1c1e;
         font: 14px/1.55 -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 28px 24px 56px; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  h2 {{ font-size: 17px; margin: 30px 0 10px; }}
  .meta {{ color: #666; font-size: 13px; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px;
            color: #fff; font-weight: 600; font-size: 12px; }}
  .badge.ok {{ background: #157f3b; }}
  .badge.bad {{ background: #b42318; }}
  .card {{ background: #fff; border: 1px solid #e3e5e8; border-radius: 10px;
           padding: 16px 18px; margin-top: 14px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #eceef1;
            vertical-align: top; }}
  th {{ background: #fafbfc; font-weight: 600; font-size: 12px; color: #555; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  td.ok {{ color: #157f3b; font-weight: 600; }}
  td.bad {{ color: #b42318; font-weight: 600; }}
  code {{ font: 12px/1.45 ui-monospace, SFMono-Regular, Consolas, monospace;
          white-space: pre-wrap; word-break: break-all; }}
  .error {{ margin-top: 14px; border-left: 4px solid #b42318; background: #fff1f0;
            padding: 10px 14px; border-radius: 4px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
           gap: 10px; }}
  .kpi {{ background: #fff; border: 1px solid #e3e5e8; border-radius: 10px; padding: 12px 14px; }}
  .kpi b {{ display: block; font-size: 20px; font-variant-numeric: tabular-nums; }}
  .kpi span {{ color: #666; font-size: 12px; }}
</style>
</head>
<body>
<main>
  <h1>{_e(report.get('scenario_id'))} · {_e(report.get('name'))}</h1>
  <div class="meta">
    配置档 {_e(report.get('profile'))} · 看板 {_e(report.get('dashboard'))} ·
    开始 {_e(datetime.fromtimestamp(report.get('started_ms', 0) / 1000).strftime('%Y-%m-%d %H:%M:%S'))} ·
    耗时 {(report.get('duration_ms', 0) / 1000):.1f}s
  </div>
  <div class="card">
    <span class="badge {status_class}">{status_text}</span>
    <span style="margin-left:10px">共 {len(report.get('steps', []))} 个步骤</span>
    {error_block}
  </div>

  <h2>关键参数</h2>
  <div class="grid">
    <div class="kpi"><b>{_e(params.get('switch_duration_s'))}s</b><span>切换时长</span></div>
    <div class="kpi"><b>{_e(params.get('recovery_hold_s'))}s</b><span>回切保持</span></div>
    <div class="kpi"><b>{_e(params.get('cooldown_s'))}s</b><span>冷却期</span></div>
    <div class="kpi"><b>{_e(params.get('probe_interval_s'))}s</b><span>探测间隔</span></div>
    <div class="kpi"><b>{_e(params.get('success_threshold'))}</b><span>成功率阈值</span></div>
    <div class="kpi"><b>{_e(params.get('federated_round_s'))}s</b><span>联邦轮次</span></div>
  </div>

  <h2>步骤</h2>
  <table>
    <thead><tr><th>#</th><th>动作</th><th>名称</th><th>结果</th><th>耗时(ms)</th><th>观测/错误</th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan="6">无步骤</td></tr>'}</tbody>
  </table>

  <h2>采集</h2>
  <table>
    <thead><tr><th>名称</th><th>数据源</th><th>路径</th><th>值</th></tr></thead>
    <tbody>{''.join(captures) or '<tr><td colspan="4">无采集</td></tr>'}</tbody>
  </table>

  <h2>参数对照</h2>
  <table><tbody>{param_rows}</tbody></table>

  <p class="meta">报告由 scenarios/runner.py 生成；完整机器可读结果见同名 JSON 文件。</p>
</main>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _load_scenario_meta(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except Exception:  # noqa: BLE001
        return {"id": path.stem, "name": path.stem, "path": str(path)}
    return {
        "id": data.get("id", path.stem),
        "name": data.get("name", path.stem),
        "description": data.get("description", ""),
        "timeout_s": data.get("timeout_s", 180),
        "path": str(path),
    }


def discover_scenarios(scenarios_dir: Path) -> list[Path]:
    return sorted(scenarios_dir.glob("*.yaml"))


async def run_one(
    path: Path,
    args: argparse.Namespace,
    report_dir: Path,
) -> ScenarioResult:
    runner = ScenarioRunner(
        path,
        profile=args.profile,
        dashboard_url=args.dashboard,
        report_dir=report_dir,
        reset=args.reset,
        verbose=args.verbose,
        no_html=args.no_html,
        wait_dashboard_s=args.wait_dashboard_s,
    )
    try:
        result = await runner.run()
    finally:
        if runner.client is not None:
            await runner.client.aclose()
            runner.client = None
    json_path, html_path = runner.write_report(result)
    print()
    print(f"场景 {result.scenario_id} · {result.name}：{result.status}")
    print(f"  耗时 {result.duration_ms / 1000:.1f}s，步骤 {len(result.steps)} 个")
    if result.error:
        print(f"  错误：{result.error}")
    print(f"  JSON 报告：{json_path}")
    if html_path:
        print(f"  HTML 报告：{html_path}")
    return result


async def async_main(args: argparse.Namespace) -> int:
    scenarios_dir = Path(args.scenarios_dir).resolve()
    if args.list:
        for path in discover_scenarios(scenarios_dir):
            meta = _load_scenario_meta(path)
            print(f"{meta['id']:<4} {meta['name']}  ({path.name})")
            if meta.get("description"):
                print(f"     {meta['description']}")
        return 0

    paths: list[Path] = []
    if args.all:
        paths = discover_scenarios(scenarios_dir)
    else:
        for item in args.scenario:
            candidate = Path(item)
            if not candidate.exists():
                candidate = scenarios_dir / item
            if not candidate.exists():
                print(f"场景不存在：{item}", file=sys.stderr)
                return 2
            paths.append(candidate.resolve())
    if args.only:
        allowed = {item.strip().upper() for item in args.only.split(",") if item.strip()}
        filtered = []
        for path in paths:
            meta = _load_scenario_meta(path)
            if str(meta["id"]).upper() in allowed:
                filtered.append(path)
        paths = filtered
    if not paths:
        print("没有可运行的场景（可用 --all 或指定 YAML）", file=sys.stderr)
        return 2

    report_dir = Path(args.report_dir).resolve()
    if args.reset and not args.no_reset_note:
        print("每个场景开始前执行 reset_demo.sh，确保基线一致。")
    results: list[ScenarioResult] = []
    for path in paths:
        print()
        print("=" * 78)
        print(f"运行场景：{path}")
        print("=" * 78)
        try:
            result = await run_one(path, args, report_dir)
        except Exception as exc:  # noqa: BLE001 - 单个场景崩溃不应阻断其余场景
            print(f"场景运行异常：{type(exc).__name__}: {exc}", file=sys.stderr)
            traceback.print_exc()
            result = None
        if result is not None:
            results.append(result)
        if result is not None and result.status != "passed" and args.fail_fast:
            break

    print()
    print("=" * 78)
    print("汇总")
    print("=" * 78)
    for result in results:
        print(
            f"{result.scenario_id:<4} {result.status:<7} {result.duration_ms / 1000:6.1f}s  {result.name}"
        )
    failed = [item for item in results if item.status != "passed"]
    return 1 if failed or len(results) != len(paths) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DNS 多智能体 Demo 场景运行器")
    parser.add_argument("scenario", nargs="*", help="场景 YAML 文件或文件名")
    parser.add_argument("--all", action="store_true", help="运行 scenarios 目录下全部 YAML")
    parser.add_argument("--list", action="store_true", help="列出场景")
    parser.add_argument("--only", default="", help="只运行指定场景 ID，逗号分隔")
    parser.add_argument("--profile", default=os.environ.get("DNSMAS_PROFILE", "demo"))
    parser.add_argument(
        "--dashboard", default="http://127.0.0.1:8080", help="看板基础 URL"
    )
    parser.add_argument(
        "--report-dir",
        default=str(PROJECT_ROOT / "var" / "reports"),
        help="报告输出目录",
    )
    parser.add_argument(
        "--scenarios-dir",
        default=str(PROJECT_ROOT / "scenarios"),
        help="场景目录",
    )
    parser.add_argument(
        "--reset",
        dest="reset",
        action="store_true",
        default=True,
        help="每个场景前执行 reset_demo.sh（默认开启）",
    )
    parser.add_argument(
        "--no-reset",
        dest="reset",
        action="store_false",
        help="不执行 reset，保留当前状态",
    )
    parser.add_argument(
        "--wait-dashboard-s", type=float, default=60.0, help="等待看板就绪的秒数"
    )
    parser.add_argument("--verbose", action="store_true", help="逐步打印执行日志")
    parser.add_argument("--no-html", action="store_true", help="只输出 JSON 报告")
    parser.add_argument("--fail-fast", action="store_true", help="首个场景失败即停止")
    parser.add_argument("--no-reset-note", action="store_true", help=argparse.SUPPRESS)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        code = asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        code = 130
    raise SystemExit(code)


if __name__ == "__main__":
    main()
