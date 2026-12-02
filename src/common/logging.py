"""JSONL 日志：所有组件统一字段，便于看板与证据模块消费。

字段约定：ts、ts_ms、component、event、root、level、metrics、detail。
日志只记录事件与聚合指标，不记录用户查询内容或密钥。
"""

from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .clock import now_ms
from .config import get_config


class JsonlLogger:
    """线程安全的追加式 JSONL 日志；单文件超过 100MB 时轮转。"""

    def __init__(
        self,
        component: str,
        log_dir: str | Path | None = None,
        also_console: bool = False,
        max_bytes: int = 100 * 1024 * 1024,
    ):
        self.component = component
        self.max_bytes = max_bytes
        self.also_console = also_console
        if log_dir is None:
            log_dir = get_config().log_dir()
        self.path = Path(log_dir) / f"{component}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open("a", encoding="utf-8", buffering=1)

    def _rotate_if_needed(self) -> None:
        try:
            if self._fh.tell() < self.max_bytes:
                return
        except OSError:
            return
        self._fh.close()
        rotated = self.path.with_suffix(self.path.suffix + ".1")
        try:
            if rotated.exists():
                rotated.unlink()
            self.path.rename(rotated)
        except OSError:
            pass
        self._fh = self.path.open("a", encoding="utf-8", buffering=1)

    def log(self, event: str, **fields: Any) -> None:
        ts_ms = now_ms()
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "ts_ms": ts_ms,
            "component": self.component,
            "event": event,
        }
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._lock:
            self._rotate_if_needed()
            self._fh.write(line + "\n")
            self._fh.flush()
            if self.also_console:
                print(f"[{self.component}] {event} {fields}", file=sys.stderr, flush=True)

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.close()
            except OSError:
                pass


def console(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _safe_name(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in value)


def get_logger(component: str, also_console: bool = False) -> JsonlLogger:
    return JsonlLogger(_safe_name(component), also_console=also_console)


def append_evidence(config, node: str, cycle: int, record: dict[str, Any]) -> None:
    """将一条规范记录追加到证据文件（供 Merkle 存证使用）。"""
    path = Path(config.evidence_dir()) / _safe_name(node) / f"cycle-{cycle:08d}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_evidence(config, node: str, cycle: int) -> list[str]:
    path = Path(config.evidence_dir()) / _safe_name(node) / f"cycle-{cycle:08d}.jsonl"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


__all__ = [
    "JsonlLogger",
    "get_logger",
    "console",
    "append_evidence",
    "read_evidence",
]
