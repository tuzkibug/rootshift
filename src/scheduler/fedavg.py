"""联邦学习 FedAvg 聚合。

探针通过 HTTP 批量通道上传 FedModel；调度器按 N_i * Score_i * Q_i 加权聚合：
- Score_i 为信誉分，低于不可信阈值的节点直接排除；
- Q_i 为调度器在固定干净验证集上对本地模型独立评估得到的质量因子，
  防止投毒节点通过翻转标签获得与正常节点相同的聚合权重。
控制面 UDP 不承载模型参数。
"""

from __future__ import annotations

from typing import Any

import numpy as np

from src.common.clock import now_ms
from src.common.logging import JsonlLogger
from src.common.reputation import ReputationStore
from src.fedlearn.data import cached_validation_set
from src.fedlearn.model import SoftmaxRegression
from src.proto import agent_pb2


class FedAvgManager:
    def __init__(self, config: Any, reputation: ReputationStore, logger: JsonlLogger):
        self.feature_dim = int(config.get_path("federated.feature_dim", 62))
        self.classes = int(config.get_path("federated.classes", 4))
        self.round_s = float(config.get_path("federated.round_s", 15))
        self.reputation = reputation
        self.logger = logger
        self.uploads: dict[int, agent_pb2.FedModel] = {}
        self.round = 0
        self.last_aggregate_ms = 0
        self.first_upload_ms = 0
        self.global_model: agent_pb2.FedGlobal | None = None
        self.participants: list[dict] = []
        self.validation: dict | None = None
        self.stats = {"uploads": 0, "aggregates": 0, "skipped": 0}

    def on_upload(self, model: agent_pb2.FedModel) -> bool:
        probe_id = int(model.probe_id)
        if probe_id <= 0:
            return False
        if int(model.feature_dim) != self.feature_dim or int(model.classes) != self.classes:
            self.logger.log(
                "fed_upload_reject",
                probe_id=probe_id,
                feature_dim=int(model.feature_dim),
                classes=int(model.classes),
            )
            return False
        expected = self.feature_dim * self.classes
        if len(model.weights) != expected or len(model.bias) != self.classes:
            self.logger.log(
                "fed_upload_reject",
                probe_id=probe_id,
                weights=len(model.weights),
                bias=len(model.bias),
                expected=expected,
            )
            return False
        if not self.uploads:
            self.first_upload_ms = now_ms()
        self.uploads[probe_id] = model
        self.stats["uploads"] += 1
        return True

    def maybe_aggregate(self, force: bool = False) -> agent_pb2.FedGlobal | None:
        if not self.uploads:
            return None
        now = now_ms()
        if force:
            return self._aggregate(now)
        if self.last_aggregate_ms == 0:
            # 首轮：9 个节点到齐立即聚合；否则至少 2 个节点且等待 2s 收齐同批上传
            if len(self.uploads) >= 9:
                return self._aggregate(now)
            if len(self.uploads) < 2:
                return None
            if now - self.first_upload_ms < 2000:
                return None
            return self._aggregate(now)
        elapsed_ms = now - self.last_aggregate_ms
        if len(self.uploads) >= 9 or elapsed_ms >= self.round_s * 1000:
            return self._aggregate(now)
        return None

    def _aggregate(self, now: int) -> agent_pb2.FedGlobal | None:
        weights = np.zeros((self.feature_dim, self.classes), dtype=np.float64)
        bias = np.zeros(self.classes, dtype=np.float64)
        total_weight = 0.0
        local_accuracy_weighted = 0.0
        equal_weights: list[np.ndarray] = []
        equal_biases: list[np.ndarray] = []
        participants: list[dict] = []
        X_val, y_val, _ = cached_validation_set()
        chance = 1.0 / max(1, self.classes)

        for probe_id, model in sorted(self.uploads.items()):
            score = self.reputation.get(probe_id)
            samples = max(0, int(model.samples))
            entry = {
                "probe_id": probe_id,
                "samples": samples,
                "score": round(score, 4),
                "poisoned": bool(model.poisoned),
                "accuracy": round(int(model.accuracy_milli) / 1000.0, 4),
                "included": False,
                "reason": "",
            }
            local_w = np.asarray(model.weights, dtype=np.float64)
            local_b = np.asarray(model.bias, dtype=np.float64)
            if local_w.size != self.feature_dim * self.classes or local_b.size != self.classes:
                entry["reason"] = "shape_mismatch"
                participants.append(entry)
                continue
            matrix = local_w.reshape(self.feature_dim, self.classes)
            if samples > 0:
                equal_weights.append(matrix)
                equal_biases.append(local_b)

            if score < self.reputation.untrusted:
                entry["reason"] = "untrusted"
                participants.append(entry)
                continue
            if samples <= 0:
                entry["reason"] = "no_samples"
                participants.append(entry)
                continue

            # 不信任节点自报的 accuracy，调度器在固定干净验证集上独立评估模型质量。
            # 质量因子下限 0.05 保留极小权重，既避免除零，也让投毒模型自然降权 ≥80%。
            val_accuracy = self._validation_accuracy(matrix, local_b, X_val, y_val)
            quality = max(0.05, min(1.0, (val_accuracy - chance) / max(1e-9, 1.0 - chance)))
            entry["val_accuracy"] = round(val_accuracy, 4)
            entry["quality"] = round(quality, 4)

            weight = float(samples) * score * quality
            weights += weight * matrix
            bias += weight * local_b
            total_weight += weight
            local_accuracy_weighted += weight * (int(model.accuracy_milli) / 1000.0)
            entry["included"] = True
            entry["weight"] = round(weight, 4)
            participants.append(entry)

        self.uploads.clear()
        self.last_aggregate_ms = now
        if total_weight <= 0.0:
            self.stats["skipped"] += 1
            self.participants = participants
            self.logger.log("fed_aggregate_skipped", reason="no_trusted_participants")
            return None

        weights /= total_weight
        bias /= total_weight
        local_accuracy = local_accuracy_weighted / total_weight
        for entry in participants:
            weight = entry.get("weight", 0.0)
            entry["weight_ratio"] = round(weight / total_weight, 4) if weight else 0.0

        global_acc = self._validation_accuracy(weights, bias, X_val, y_val)
        equal_acc = global_acc
        if equal_weights:
            equal_w = np.mean(np.stack(equal_weights, axis=0), axis=0)
            equal_b = np.mean(np.stack(equal_biases, axis=0), axis=0)
            equal_acc = self._validation_accuracy(equal_w, equal_b, X_val, y_val)

        self.round += 1
        model = agent_pb2.FedGlobal(
            round=self.round,
            feature_dim=self.feature_dim,
            classes=self.classes,
            participants=sum(1 for p in participants if p["included"]),
            accuracy_milli=int(round(max(0.0, min(1.0, global_acc)) * 1000)),
        )
        model.weights.extend(float(x) for x in weights.reshape(-1))
        model.bias.extend(float(x) for x in bias)
        self.global_model = model
        self.participants = participants
        self.validation = {
            "accuracy": round(global_acc, 4),
            "equal_weight_accuracy": round(equal_acc, 4),
            "local_accuracy_weighted": round(local_accuracy, 4),
            "validation_samples": int(len(y_val)),
            "updated_ms": now,
        }
        self.stats["aggregates"] += 1
        self.logger.log(
            "fed_aggregate",
            round=self.round,
            participants=model.participants,
            accuracy=round(global_acc, 4),
            equal_weight_accuracy=round(equal_acc, 4),
            local_accuracy=round(local_accuracy, 4),
            global_norm=round(float(np.linalg.norm(weights)), 6),
            excluded=[p["probe_id"] for p in participants if not p["included"]],
        )
        return model

    @staticmethod
    def _validation_accuracy(
        weights: np.ndarray,
        bias: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
    ) -> float:
        model = SoftmaxRegression()
        model.weights = np.asarray(weights, dtype=np.float64)
        model.bias = np.asarray(bias, dtype=np.float64)
        return model.accuracy(X_val, y_val)

    def state(self) -> dict:
        model = self.global_model
        head: list[float] = []
        norm = 0.0
        if model is not None:
            arr = np.asarray(model.weights, dtype=np.float64)
            head = [round(float(x), 5) for x in arr[:8]]
            norm = round(float(np.linalg.norm(arr)), 6)
        return {
            "round": self.round,
            "feature_dim": self.feature_dim,
            "classes": self.classes,
            "round_s": self.round_s,
            "participants": self.participants,
            "participant_count": sum(1 for p in self.participants if p.get("included")),
            "accuracy": round(model.accuracy_milli / 1000.0, 4) if model else None,
            "validation": self.validation,
            "updated_ms": self.last_aggregate_ms,
            "pending_uploads": sorted(self.uploads),
            "global_head": head,
            "global_norm": norm,
            "stats": dict(self.stats),
        }
