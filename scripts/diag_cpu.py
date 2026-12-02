"""诊断脚本：按进程类别采样 CPU 时间与负载超时跳变。

用途：确认负载超时批次是否与联邦学习同步训练（多进程瞬时抢占 CPU）相关。
只读取 /proc 与本地状态接口。
"""

from __future__ import annotations

import json
import os
import time
import urllib.request

LOADGEN = "http://127.0.0.51:18070/state"
DURATION_S = float(os.environ.get("DIAG_SECONDS", "90"))
INTERVAL_S = 0.2


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _category(cmdline: str) -> str | None:
    if "src.recursive.main" in cmdline:
        return "recursive"
    if "src.loadgen.client" in cmdline:
        return "loadgen"
    if "src.probe.main" in cmdline:
        probe = cmdline.split("--probe")[-1].strip("\x00 ") if "--probe" in cmdline else ""
        return f"probe{probe or '?'}"
    if "src.scheduler.main" in cmdline:
        sched = cmdline.split("--scheduler")[-1].strip("\x00 ") if "--scheduler" in cmdline else ""
        return f"sched{sched or '?'}"
    if "src.mockroot.server" in cmdline:
        return "mockroot"
    if "src.collector.collector" in cmdline:
        return "collector"
    if "src.dashboard.app" in cmdline:
        return "dashboard"
    return None


def _scan_pids() -> dict[int, str]:
    result: dict[int, str] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as fh:
                cmd = fh.read().decode("utf-8", "replace").replace("\x00", " ")
        except OSError:
            continue
        cat = _category(cmd)
        if cat:
            result[int(name)] = cat
    return result


def _ticks(pid: int) -> int:
    try:
        fields = _read(f"/proc/{pid}/stat").split()
        return int(fields[13]) + int(fields[14])
    except (FileNotFoundError, IndexError, ValueError):
        return 0


def _loadgen_read() -> dict | None:
    try:
        with urllib.request.urlopen(LOADGEN, timeout=0.3) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def main() -> None:
    pids = _scan_pids()
    groups: dict[str, int] = {}
    for pid, cat in pids.items():
        group = "probe" if cat.startswith("probe") else cat
        groups[group] = groups.get(group, 0) + _ticks(pid)
    print("# groups:", {k: v for k, v in sorted(groups.items())})
    prev = groups
    prev_wall = time.monotonic()
    started = prev_wall
    prev_timeouts = None
    history: list[tuple[float, dict[str, float], int]] = []
    while time.monotonic() - started < DURATION_S:
        time.sleep(INTERVAL_S)
        now = time.monotonic()
        lg = _loadgen_read()
        agg: dict[str, int] = {}
        for pid, cat in pids.items():
            group = "probe" if cat.startswith("probe") else cat
            agg[group] = agg.get(group, 0) + _ticks(pid)
        wall = now - prev_wall
        cpu = {
            group: 100.0 * (agg.get(group, 0) - prev.get(group, 0)) / (wall * os.cpu_count())
            for group in agg
        }
        timeouts = int(lg.get("timeouts")) if lg else (prev_timeouts or 0)
        jump = 0 if prev_timeouts is None else timeouts - prev_timeouts
        history.append((now - started, cpu, jump))
        if jump >= 40:
            print(f"--- 超时跳变 +{jump} @ {now - started:.1f}s (total={timeouts})")
            for t, c, _ in history[-12:-1]:
                parts = " ".join(f"{k}={v:.0f}" for k, v in sorted(c.items(), key=lambda kv: -kv[1])[:6])
                print(f"    {t:6.1f}s {parts}")
        prev = agg
        prev_timeouts = timeouts
        prev_wall = now


if __name__ == "__main__":
    main()
