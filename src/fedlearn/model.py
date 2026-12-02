"""4 类 Softmax 逻辑回归（numpy 实现）。

权重形状 (62, 4)，偏置 (4,)，与 FedModel/FedGlobal 的行优先序列化一致。
"""

from __future__ import annotations

import numpy as np

from src.proto import agent_pb2

from .features import CLASSES, FEATURE_DIM


class SoftmaxRegression:
    def __init__(self, feature_dim: int = FEATURE_DIM, classes: int = CLASSES):
        self.feature_dim = int(feature_dim)
        self.classes = int(classes)
        self.weights = np.zeros((self.feature_dim, self.classes), dtype=np.float64)
        self.bias = np.zeros(self.classes, dtype=np.float64)

    # ------------------------------------------------------------- 推理
    def logits(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if X.shape[1] != self.feature_dim:
            raise ValueError(f"特征维度不匹配：{X.shape[1]} != {self.feature_dim}")
        return X @ self.weights + self.bias

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        z = self.logits(X)
        z = z - np.max(z, axis=1, keepdims=True)
        exp = np.exp(z)
        return exp / np.sum(exp, axis=1, keepdims=True)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.predict_proba(X), axis=1)

    def predict_level(self, x: np.ndarray) -> tuple[int, float]:
        proba = self.predict_proba(x)[0]
        index = int(np.argmax(proba))
        return index, float(proba[index])

    # ------------------------------------------------------------- 训练
    def fit(
        self,
        X: np.ndarray,
        y: np.ndarray,
        epochs: int = 50,
        learning_rate: float = 0.05,
        l2: float = 0.001,
        sample_weight: np.ndarray | None = None,
    ) -> list[float]:
        X = np.asarray(X, dtype=np.float64)
        y = np.asarray(y, dtype=np.int64)
        if X.ndim != 2 or X.shape[1] != self.feature_dim:
            raise ValueError(f"训练特征形状错误：{X.shape}")
        if len(X) == 0:
            return []
        if sample_weight is None:
            sample_weight = np.ones(len(X), dtype=np.float64)
        else:
            sample_weight = np.asarray(sample_weight, dtype=np.float64)
        sample_weight = sample_weight / max(1e-12, sample_weight.sum())
        one_hot = np.zeros((len(X), self.classes), dtype=np.float64)
        one_hot[np.arange(len(X)), np.clip(y, 0, self.classes - 1)] = 1.0
        losses: list[float] = []
        for _ in range(max(1, int(epochs))):
            proba = self.predict_proba(X)
            diff = (proba - one_hot) * sample_weight[:, None]
            grad_w = X.T @ diff + l2 * self.weights
            grad_b = diff.sum(axis=0)
            self.weights -= learning_rate * grad_w
            self.bias -= learning_rate * grad_b
            eps = 1e-12
            loss = -np.sum(one_hot * np.log(np.clip(proba, eps, 1.0)) * sample_weight[:, None])
            losses.append(float(loss))
        return losses

    def accuracy(self, X: np.ndarray, y: np.ndarray) -> float:
        if len(X) == 0:
            return 0.0
        pred = self.predict(X)
        return float(np.mean(pred == np.asarray(y, dtype=np.int64)))

    # ------------------------------------------------------------- 序列化
    def to_proto(
        self,
        probe_id: int,
        round_no: int,
        samples: int,
        score: float = 0.5,
        accuracy: float = 0.0,
        poisoned: bool = False,
    ) -> agent_pb2.FedModel:
        model = agent_pb2.FedModel(
            probe_id=int(probe_id),
            round=int(round_no),
            samples=int(samples),
            score_milli=int(round(max(0.0, min(1.0, score)) * 1000)),
            feature_dim=self.feature_dim,
            classes=self.classes,
            poisoned=1 if poisoned else 0,
            accuracy_milli=int(round(max(0.0, min(1.0, accuracy)) * 1000)),
        )
        model.weights.extend(float(x) for x in self.weights.reshape(-1))
        model.bias.extend(float(x) for x in self.bias)
        return model

    @classmethod
    def from_proto(
        cls, model: agent_pb2.FedModel | agent_pb2.FedGlobal
    ) -> "SoftmaxRegression":
        instance = cls(int(model.feature_dim), int(model.classes))
        weights = np.asarray(model.weights, dtype=np.float64)
        bias = np.asarray(model.bias, dtype=np.float64)
        if weights.size != instance.feature_dim * instance.classes:
            raise ValueError(f"权重数量错误：{weights.size}")
        if bias.size != instance.classes:
            raise ValueError(f"偏置数量错误：{bias.size}")
        instance.weights = weights.reshape(instance.feature_dim, instance.classes)
        instance.bias = bias
        return instance
