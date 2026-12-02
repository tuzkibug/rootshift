"""递归侧 Merkle 存证。

每 evidence.cycle_s 秒把研判、决策、切换、健康快照写入
var/evidence/rec-agent/cycle-N.jsonl，计算 Merkle 根并广播给全部调度器。
演示接口可直接篡改最新周期文件并重发同一周期的证据根，用于验证
调度器对同一 (node_id, cycle) 根哈希变化的冻结逻辑。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Callable

from src.common.clock import now_ms
from src.common.logging import JsonlLogger
from src.common.merkle import canonical_json, merkle_root
from src.common.nodes import RecursiveNode


class RecEvidence:
    def __init__(
        self,
        recursive: RecursiveNode,
        config: Any,
        logger: JsonlLogger,
        send_evidence: Callable[[int, int, int, bytes, int, int], None],
    ):
        self.recursive = recursive
        self.config = config
        self.logger = logger
        self.send_evidence = send_evidence
        self.cycle_s = max(1.0, float(config.get_path("evidence.cycle_s", 10.0)))
        self.max_records = max(1, int(config.get_path("evidence.max_records_per_cycle", 5000)))
        self.dir = Path(config.evidence_dir()) / recursive.key
        self.dir.mkdir(parents=True, exist_ok=True)

        self.buffer: list[dict] = []
        self.cycle = 0
        self.total_records = 0
        self.dropped = 0
        self.last_evidence: dict | None = None
        self.last_path: Path | None = None
        self.tampers: list[dict] = []

        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    def record(self, kind: str, **fields) -> None:
        item = {
            "ts_ms": now_ms(),
            "node": self.recursive.key,
            "node_id": self.recursive.num_id,
            "kind": kind,
        }
        item.update(fields)
        self.buffer.append(item)
        if len(self.buffer) > self.max_records:
            overflow = len(self.buffer) - self.max_records
            del self.buffer[:overflow]
            self.dropped += overflow

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="rec-evidence")

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.cycle_s)
                return
            except asyncio.TimeoutError:
                pass
            try:
                self.flush()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.logger.log("evidence_error", error=repr(exc))

    def flush(self) -> dict | None:
        if not self.buffer:
            return None
        records = self.buffer
        self.buffer = []
        self.cycle += 1
        cycle = self.cycle
        lines = [canonical_json(record) for record in records]
        root_hash = merkle_root(lines)
        path = self.dir / f"cycle-{cycle:08d}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
        ts_ms = now_ms()
        self._broadcast(cycle, root_hash, len(lines), ts_ms)
        self.total_records += len(lines)
        self.last_path = path
        self.last_evidence = {
            "cycle": cycle,
            "root_hash": root_hash.hex(),
            "record_count": len(lines),
            "ts_ms": ts_ms,
            "path": str(path),
            "tampered": False,
        }
        self.logger.log(
            "evidence_cycle",
            cycle=cycle,
            records=len(lines),
            root_hash=root_hash.hex()[:16],
        )
        return self.last_evidence

    def _broadcast(
        self, cycle: int, root_hash: bytes, record_count: int, ts_ms: int
    ) -> None:
        try:
            self.send_evidence(
                self.recursive.num_id,
                3,
                int(cycle),
                root_hash,
                int(record_count),
                int(ts_ms),
            )
        except Exception as exc:
            self.logger.log("evidence_send_error", cycle=cycle, error=repr(exc))

    def tamper(self) -> dict:
        """篡改最新周期文件的首条记录，并重发同周期不同 Merkle 根。"""
        if self.last_path is None or not self.last_path.exists():
            raise RuntimeError("尚无可篡改的证据周期，请等待首次 flush")
        lines = self.last_path.read_text(encoding="utf-8").splitlines()
        if lines:
            record = json.loads(lines[0])
        else:
            record = {"node": self.recursive.key, "kind": "tamper"}
        record["tampered"] = True
        record["tamper_ts_ms"] = now_ms()
        lines[0] = canonical_json(record)
        self.last_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        new_root = merkle_root(lines)
        old_root = self.last_evidence["root_hash"] if self.last_evidence else ""
        cycle = int(self.last_evidence["cycle"]) if self.last_evidence else self.cycle
        ts_ms = now_ms()
        self._broadcast(cycle, new_root, len(lines), ts_ms)
        item = {
            "cycle": cycle,
            "path": str(self.last_path),
            "old_root": old_root,
            "new_root": new_root.hex(),
            "record_count": len(lines),
            "ts_ms": ts_ms,
        }
        self.tampers.append(item)
        if len(self.tampers) > 20:
            del self.tampers[:-20]
        if self.last_evidence is not None:
            self.last_evidence = {
                **self.last_evidence,
                "tampered": True,
                "tampered_root_hash": new_root.hex(),
                "tampered_ts_ms": ts_ms,
            }
        self.logger.log(
            "evidence_tampered",
            cycle=cycle,
            old_root=old_root[:16],
            new_root=new_root.hex()[:16],
        )
        return item

    def verify_file(self, path: str | Path) -> dict:
        target = Path(path)
        if not target.exists():
            # 先判断存在性，避免直接 read_text 抛出 FileNotFoundError。
            return {
                "path": str(target),
                "exists": False,
                "records": 0,
                "root_hash": "",
                "matches_last_evidence": False,
            }
        lines = target.read_text(encoding="utf-8").splitlines()
        root = merkle_root(lines).hex()
        match = bool(
            self.last_evidence
            and int(self.last_evidence["cycle"])
            == int(target.stem.split("-")[-1])
            and self.last_evidence.get("root_hash") == root
        )
        return {
            "path": str(target),
            "exists": target.exists(),
            "records": len(lines),
            "root_hash": root,
            "matches_last_evidence": match,
        }

    def state(self) -> dict:
        return {
            "cycle_s": self.cycle_s,
            "cycle": self.cycle,
            "dir": str(self.dir),
            "buffered": len(self.buffer),
            "total_records": self.total_records,
            "dropped": self.dropped,
            "max_records_per_cycle": self.max_records,
            "last": self.last_evidence,
            "tampers": self.tampers[-10:],
        }

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        try:
            self.flush()
        except Exception:
            pass
