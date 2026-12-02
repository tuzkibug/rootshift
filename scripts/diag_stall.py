"""诊断脚本：高分辨率采样负载超时与宿主 CPU 指标。

用途：定位演示负载可用率周期性低谷时的真实瓶颈（CPU 饱和、宿主抢占、
进程停顿）。只读取 /proc 与本地 HTTP 快照，不修改任何状态。
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

LOADGEN = "http://127.0.0.51:18070/state"
DURATION_S = float(sys.argv[1]) if len(sys.argv) > 1 else 120.0
INTERVAL_S = 0.5


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _cpu_times() -> dict[str, int]:
    parts = _read("/proc/stat").splitlines()[0].split()[1:]
    names = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]
    return {name: int(value) for name, value in zip(names, parts)}


def _proc_time(pid: int) -> int:
    try:
        fields = _read(f"/proc/{pid}/stat").split()
        return int(fields[13]) + int(fields[14])
    except (FileNotFoundError, IndexError, ValueError):
        return 0


def _find_pid(needle: str) -> int:
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as fh:
                cmd = fh.read().decode("utf-8", "replace")
        except OSError:
            continue
        if needle in cmd:
            return int(name)
    return 0


def _loadgen() -> dict | None:
    try:
        with urllib.request.urlopen(LOADGEN, timeout=0.4) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def main() -> None:
    rec_pid = _find_pid("src.recursive.main")
    lg_pid = _find_pid("src.loadgen.client")
    print(f"# rec_pid={rec_pid} lg_pid={lg_pid}")
    print("t,avail,pending,timeouts,received,cpu_user,cpu_sys,cpu_steal,cpu_iowait,load1,rec_ticks,lg_ticks")
    prev = _cpu_times()
    prev_rec = _proc_time(rec_pid)
    prev_lg = _proc_time(lg_pid)
    prev_wall = time.monotonic()
    started = time.monotonic()
    last = None
    while time.monotonic() - started < DURATION_S:
        time.sleep(INTERVAL_S)
        now = time.monotonic()
        cur = _cpu_times()
        rec_ticks = _proc_time(rec_pid)
        lg_ticks = _proc_time(lg_pid)
        delta = {k: cur[k] - prev.get(k, 0) for k in cur}
        total = max(1, sum(delta.values()))
        wall = max(1e-6, now - prev_wall)
        load1 = _read("/proc/loadavg").split()[0]
        lg = _loadgen() if int(now * 2) % 4 == 0 or last is None else last
        if lg is not None:
            last = lg
            avail = lg.get("availability")
            pending = lg.get("pending")
            timeouts = lg.get("timeouts")
            received = lg.get("received")
            print(
                f"{now - started:.1f},{avail},{pending},{timeouts},{received},"
                f"{100 * delta['user'] / total:.0f},{100 * delta['system'] / total:.0f},"
                f"{100 * delta['steal'] / total:.0f},{100 * delta['iowait'] / total:.0f},"
                f"{load1},{100 * (rec_ticks - prev_rec) / (wall * 100):.0f},"
                f"{100 * (lg_ticks - prev_lg) / (wall * 100):.0f}"
            )
        prev = cur
        prev_rec = rec_ticks
        prev_lg = lg_ticks
        prev_wall = now


if __name__ == "__main__":
    main()
