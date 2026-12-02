"""探针侧联邦学习客户端：本地训练 + HTTP 上传。

每轮用本地真实观测样本 + 合成平衡样本训练 4 类逻辑回归，
上传到全部调度器的 /fed/upload。演示开关 poisoned=True 会翻转标签，
用于 S10 联邦投毒与信誉加权对比。
"""

from __future__ import annotations

import asyncio
from collections import deque
from typing import Any, Callable

import httpx
import numpy as np

from src.common.clock import now_ms
from src.common.logging import JsonlLogger
from src.common.nodes import ProbeNode, Registry

from .data import cached_validation_set, make_dataset
from .features import CLASSES, FEATURE_DIM, build_features
from .model import SoftmaxRegression


class FederatedLearner:
    def __init__(
        self,
        probe: ProbeNode,
        registry: Registry,
        config: Any,
        logger: JsonlLogger,
        get_score: Callable[[], float] | None = None,
        stagger_index: int = 0,
    ):
        self.probe = probe
        self.registry = registry
        self.config = config
        self.logger = logger
        self.get_score = get_score or (lambda: 0.5)
        self.feature_dim = int(config.get_path("federated.feature_dim", FEATURE_DIM))
        self.classes = int(config.get_path("federated.classes", CLASSES))
        self.round_s = float(config.get_path("federated.round_s", 15.0))
        self.local_samples = int(config.get_path("federated.local_samples", 200))
        self.epochs = int(config.get_path("federated.epochs", 50))
        self.learning_rate = float(config.get_path("federated.learning_rate", 0.05))
        self.l2 = float(config.get_path("federated.l2", 0.001))
        self.min_samples = int(config.get_path("federated.min_samples", 20))
        self.initial_delay_s = float(config.get_path("federated.initial_delay_s", 8.0))
        # 各探针按序号错开训练起始时刻：9 个进程若在同一时刻训练，
        # 会瞬时占满 4 vCPU，使递归与负载的事件循环停顿并成批丢包。
        self.stagger_s = float(config.get_path("federated.stagger_s", 0.0))
        self.initial_delay_s += max(0, stagger_index) * self.stagger_s
        self.http_timeout_s = float(
            config.get_path("federated.upload_timeout_s", 1.5)
        )
        if self.feature_dim != FEATURE_DIM or self.classes != CLASSES:
            raise ValueError("联邦学习维度必须为 62 维 4 类")

        self.model = SoftmaxRegression(FEATURE_DIM, CLASSES)
        self.poisoned = False
        self.round = 0
        self.observations: deque[tuple[np.ndarray, int]] = deque(maxlen=400)
        self.local_accuracy = 0.0
        self.last_upload: dict | None = None
        self.history: list[dict] = []
        self.uploads_ok = 0
        self.uploads_fail = 0
        self.last_error = ""
        self._client: httpx.AsyncClient | None = None
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self._stop = asyncio.Event()

    @property
    def running(self) -> bool:
        return self._lock.locked()

    async def start(self) -> None:
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.http_timeout_s))
        self._task = asyncio.create_task(self._loop(), name=f"probe-{self.probe.key}-fed")

    def observe(self, metrics: dict, label: int, root_type: str) -> None:
        features = build_features(
            metrics, root_type=root_type, node_type=1, ts_ms=now_ms()
        )
        self.observations.append((features, int(label)))

    async def _loop(self) -> None:
        loop = asyncio.get_running_loop()
        # 以单调时钟为锚，为每个探针固定绝对训练相位（initial_delay + k*round_s）。
        # 若只在“上次训练结束后再 sleep(round_s)”，一次 CPU 饥饿会使所有探针的
        # 定时器同时到期，之后它们永久同相，错峰就此失效并形成周期性训练突发。
        # 绝对相位保证即使某轮被饿晚，后续轮次仍按各自偏移错开。
        epoch = loop.time()
        slot = 0
        while not self._stop.is_set():
            due = epoch + self.initial_delay_s + slot * self.round_s
            delay = due - loop.time()
            if delay > 0:
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=delay)
                    return
                except asyncio.TimeoutError:
                    pass
            try:
                await self.train_and_upload()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.last_error = repr(exc)
                self.logger.log("fed_train_error", probe=self.probe.key, error=self.last_error)
            # 跳过训练期间已错过的槽位，避免补偿性连续训练。
            now = loop.time()
            slot = max(
                slot + 1,
                int((now - epoch - self.initial_delay_s) // self.round_s) + 1,
            )

    async def train_and_upload(self, force: bool = False) -> dict:
        if self._lock.locked():
            return {"ok": False, "reason": "training_running"}
        async with self._lock:
            if len(self.observations) < self.min_samples and not force:
                return {
                    "ok": False,
                    "reason": "insufficient_samples",
                    "observations": len(self.observations),
                    "min_samples": self.min_samples,
                }
            round_no = self.round + 1
            synthetic_X, synthetic_y, _ = make_dataset(
                self.local_samples,
                seed=self.probe.num_id * 1000 + round_no,
                poisoned=self.poisoned,
            )
            parts_X = [synthetic_X]
            parts_y = [synthetic_y]
            if self.observations:
                obs_X = np.stack([item[0] for item in self.observations], axis=0)
                obs_y = np.asarray([item[1] for item in self.observations], dtype=np.int64)
                if self.poisoned:
                    obs_y = 3 - obs_y
                parts_X.append(obs_X)
                parts_y.append(obs_y)
            X = np.concatenate(parts_X, axis=0)
            y = np.concatenate(parts_y, axis=0)
            self.model = SoftmaxRegression(self.feature_dim, self.classes)
            X_val, y_val, _ = cached_validation_set()

            def _fit() -> tuple[list[float], float]:
                losses = self.model.fit(
                    X,
                    y,
                    epochs=self.epochs,
                    learning_rate=self.learning_rate,
                    l2=self.l2,
                )
                return losses, self.model.accuracy(X_val, y_val)

            # 9 个探针共享同一进程与事件循环，而 numpy 训练是同步 CPU 密集调用。
            # 若在事件循环内直接训练，会冻结其余探针的定时器：积压的到期任务
            # 在解冻瞬间一起触发，错峰被破坏，进而每轮形成 9 探针训练/上传突发，
            # 瞬时占满 4 vCPU 并造成递归查询成批超时。放到线程执行以保持循环响应。
            losses, accuracy = await asyncio.to_thread(_fit)
            self.local_accuracy = accuracy
            model = self.model.to_proto(
                probe_id=self.probe.num_id,
                round_no=round_no,
                samples=len(X),
                score=float(self.get_score()),
                accuracy=accuracy,
                poisoned=self.poisoned,
            )
            payload = model.SerializeToString(deterministic=True)
            ok, fail, errors = await self._upload(payload)
            self.round = round_no
            self.uploads_ok += ok
            self.uploads_fail += fail
            self.last_upload = {
                "round": round_no,
                "ts_ms": now_ms(),
                "samples": len(X),
                "observations": len(self.observations),
                "synthetic": self.local_samples,
                "poisoned": self.poisoned,
                "local_accuracy": round(accuracy, 4),
                "loss": round(losses[-1], 6) if losses else None,
                "schedulers_ok": ok,
                "schedulers_fail": fail,
                "errors": errors[:3],
            }
            self.history.append(self.last_upload)
            if len(self.history) > 20:
                del self.history[:-20]
            self.logger.log(
                "fed_upload",
                probe=self.probe.key,
                round=round_no,
                samples=len(X),
                accuracy=round(accuracy, 4),
                poisoned=self.poisoned,
                schedulers_ok=ok,
                schedulers_fail=fail,
            )
            return {"ok": True, **self.last_upload}

    async def _upload(self, payload: bytes) -> tuple[int, int, list[str]]:
        if self._client is None:
            return 0, len(self.registry.schedulers), ["client_not_started"]

        async def _post(url: str) -> str | None:
            try:
                response = await self._client.post(
                    f"{url}/fed/upload",
                    content=payload,
                    headers={"content-type": "application/x-protobuf"},
                )
                if response.status_code >= 400:
                    return f"{url}: HTTP {response.status_code}"
                return None
            except Exception as exc:
                return f"{url}: {exc!r}"

        results = await asyncio.gather(
            *(_post(item.http_url) for item in self.registry.schedulers)
        )
        errors = [item for item in results if item]
        return len(results) - len(errors), len(errors), errors

    def set_poisoned(self, enabled: bool) -> None:
        self.poisoned = bool(enabled)
        self.logger.log("fed_poison_toggle", probe=self.probe.key, poisoned=self.poisoned)

    def state(self) -> dict:
        return {
            "probe": self.probe.key,
            "probe_id": self.probe.num_id,
            "feature_dim": self.feature_dim,
            "classes": self.classes,
            "round_s": self.round_s,
            "round": self.round,
            "poisoned": self.poisoned,
            "observations": len(self.observations),
            "min_samples": self.min_samples,
            "local_samples": self.local_samples,
            "local_accuracy": round(self.local_accuracy, 4),
            "uploads_ok": self.uploads_ok,
            "uploads_fail": self.uploads_fail,
            "last_upload": self.last_upload,
            "last_error": self.last_error,
            "history": self.history[-10:],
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
        if self._client is not None:
            await self._client.aclose()
            self._client = None
