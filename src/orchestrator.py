"""Demo 进程编排：一键启动/停止/重启/状态与单组件操作。

所有进程监听 127.0.0.x 的回环地址，用多进程模拟分布式部署。
PID 与标准输出保存在 var/run、var/log，便于场景运行器与排障。
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from src.common.config import PROJECT_ROOT, get_config
from src.common.nodes import Registry


@dataclass
class Component:
    name: str
    args: list[str]
    health_host: str = ""
    health_port: int = 0
    optional: bool = False


class ProcessManager:
    def __init__(self, profile: str | None = None):
        self.config = get_config(profile)
        self.registry = Registry(self.config)
        self.profile = self.config.profile
        self.root = Path(PROJECT_ROOT)
        self.run_dir = self.config.var_dir / "run"
        self.log_dir = self.config.log_dir()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.python = self._python()
        self.env = {
            **os.environ,
            "PYTHONPATH": str(self.root),
            "PYTHONUNBUFFERED": "1",
            "DNSMAS_PROFILE": self.profile,
        }

    def _python(self) -> str:
        venv = self.root / ".venv" / "bin" / "python"
        return str(venv) if venv.exists() else sys.executable

    def components(self) -> list[Component]:
        items: list[Component] = []
        for root in self.registry.roots.values():
            items.append(
                Component(
                    f"mockroot-{root.key}",
                    ["-m", "src.mockroot.server", "--root", root.key, "--profile", self.profile],
                    root.ip,
                    root.control_port,
                )
            )
        for scheduler in self.registry.schedulers:
            items.append(
                Component(
                    f"scheduler-{scheduler.key}",
                    ["-m", "src.scheduler.main", "--scheduler", scheduler.key, "--profile", self.profile],
                    scheduler.ip,
                    scheduler.http_port,
                )
            )
        items.append(
            Component(
                "probe",
                ["-m", "src.probe.main", "--profile", self.profile],
                self.registry.probe_api["ip"],
                int(self.registry.probe_api["http_port"]),
            )
        )
        items.append(
            Component(
                "recursive",
                ["-m", "src.recursive.main", "--profile", self.profile],
                self.registry.recursive.ip,
                self.registry.recursive.http_port,
            )
        )
        items.append(
            Component(
                "collector",
                ["-m", "src.collector.collector", "--profile", self.profile],
                self.registry.collector.ip,
                self.registry.collector.http_port,
            )
        )
        items.append(
            Component(
                "loadgen",
                ["-m", "src.loadgen.client", "--profile", self.profile],
                self.registry.loadgen.ip,
                self.registry.loadgen.http_port,
            )
        )
        items.append(
            Component(
                "dashboard",
                ["-m", "src.dashboard.app", "--profile", self.profile],
                "127.0.0.1",
                int(self.registry.dashboard["port"]),
            )
        )
        if shutil_which("unbound"):
            items.append(
                Component(
                    "unbound",
                    [],
                    "127.0.0.22",
                    53,
                    optional=True,
                )
            )
        return items

    # ------------------------------------------------------------- PID
    def pid_path(self, name: str) -> Path:
        return self.run_dir / f"{name}.pid"

    def log_path(self, name: str) -> Path:
        return self.log_dir / f"{name}.out"

    def read_pid(self, name: str) -> int | None:
        path = self.pid_path(name)
        if not path.exists():
            return None
        try:
            pid = int(path.read_text().strip())
        except (ValueError, OSError):
            return None
        if pid <= 0:
            return None
        try:
            os.kill(pid, 0)
        except OSError:
            return None
        return pid

    def is_running(self, name: str) -> bool:
        return self.read_pid(name) is not None

    # ------------------------------------------------------------- 启动/停止
    def start_component(self, component: Component) -> bool:
        if self.is_running(component.name):
            print(f"[skip] {component.name} 已在运行 (pid={self.read_pid(component.name)})")
            return True
        if component.name == "unbound":
            config = self.root / "config" / "unbound.conf"
            if not config.exists():
                if component.optional:
                    print(f"[skip] {component.name} 缺少 {config}")
                    return True
                print(f"[fail] {component.name} 缺少 {config}")
                return False
            cmd = ["unbound", "-d", "-c", str(config)]
        else:
            cmd = [self.python, *component.args]
        log = self.log_path(component.name).open("ab")
        try:
            process = subprocess.Popen(
                cmd,
                cwd=str(self.root),
                env=self.env,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception as exc:
            log.close()
            print(f"[fail] {component.name}: {exc!r}")
            return False
        self.pid_path(component.name).write_text(str(process.pid))
        print(f"[start] {component.name} pid={process.pid}")
        if component.health_port:
            ok = self.wait_port(component.health_host, component.health_port, 12.0)
            if not ok:
                print(
                    f"[warn] {component.name} 端口 {component.health_host}:{component.health_port} 未就绪，"
                    f"日志：{self.log_path(component.name)}"
                )
        return True

    def stop_component(self, name: str, timeout_s: float = 8.0) -> bool:
        pid = self.read_pid(name)
        if pid is None:
            self.pid_path(name).unlink(missing_ok=True)
            return False
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.1)
        else:
            try:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        self.pid_path(name).unlink(missing_ok=True)
        print(f"[stop] {name} (pid={pid})")
        return True

    def start(self, only: Iterable[str] | None = None) -> int:
        names = set(only or [])
        for component in self.components():
            if names and component.name not in names:
                continue
            self.start_component(component)
        return 0

    def stop(self, only: Iterable[str] | None = None) -> int:
        names = set(only or [])
        running = [
            item.name
            for item in reversed(self.components())
            if self.is_running(item.name) and (not names or item.name in names)
        ]
        # 清理不在当前清单里的旧 PID
        for path in self.run_dir.glob("*.pid"):
            name = path.stem
            if names and name not in names:
                continue
            if name not in running and self.is_running(name):
                running.append(name)
        for name in running:
            self.stop_component(name)
        return 0

    def restart(self, only: Iterable[str] | None = None) -> int:
        # 与 start/stop 保持一致，支持 --only 只重启指定组件；
        # 原先无条件重启全部组件，会让 `--only` 参数被静默忽略。
        self.stop(only)
        time.sleep(0.5)
        return self.start(only)

    def status(self) -> int:
        rows = []
        for component in self.components():
            pid = self.read_pid(component.name)
            rows.append((component.name, pid))
        width = max((len(name) for name, _ in rows), default=10)
        alive = 0
        for name, pid in rows:
            state = f"running pid={pid}" if pid else "stopped"
            if pid:
                alive += 1
            print(f"{name:<{width}}  {state}")
        print(f"\n{alive}/{len(rows)} 个组件运行中，profile={self.profile}")
        return 0 if alive == len(rows) else 1

    @staticmethod
    def wait_port(host: str, port: int, timeout_s: float) -> bool:
        import socket

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, int(port)), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.2)
        return False


def shutil_which(name: str) -> str | None:
    import shutil

    return shutil.which(name)


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS 多智能体 Demo 进程编排")
    parser.add_argument("command", choices=["start", "stop", "restart", "status"])
    parser.add_argument("--profile", default=None)
    parser.add_argument(
        "--only",
        default="",
        help="只操作指定组件，逗号分隔；支持 mockroot-public、scheduler-sched-1、probe 等",
    )
    args = parser.parse_args()
    manager = ProcessManager(args.profile)
    only = [item.strip() for item in args.only.split(",") if item.strip()]
    if args.command == "start":
        raise SystemExit(manager.start(only or None))
    if args.command == "stop":
        raise SystemExit(manager.stop(only or None))
    if args.command == "restart":
        raise SystemExit(manager.restart(only or None))
    raise SystemExit(manager.status())


if __name__ == "__main__":
    main()
