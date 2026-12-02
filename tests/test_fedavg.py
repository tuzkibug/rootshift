"""FedAvg 质量加权：投毒模型必须被独立验证集降权。"""

from __future__ import annotations

import numpy as np
import pytest

from src.common.config import Config
from src.common.reputation import ReputationStore
from src.fedlearn.data import make_dataset
from src.fedlearn.model import SoftmaxRegression
from src.scheduler import fedavg as fedavg_module
from src.scheduler.fedavg import FedAvgManager


@pytest.fixture(scope="module")
def validation():
    X, y, _ = make_dataset(400, seed=99)
    return X, y


@pytest.fixture(scope="module")
def honest_model(validation):
    X_val, y_val = validation
    X, y, _ = make_dataset(200, seed=1)
    model = SoftmaxRegression()
    model.fit(X, y, epochs=150, learning_rate=0.05, l2=0.001)
    accuracy = model.accuracy(X_val, y_val)
    return model, accuracy


@pytest.fixture(scope="module")
def poisoned_model(validation):
    X_val, y_val = validation
    X, y, _ = make_dataset(200, seed=2, poisoned=True)
    model = SoftmaxRegression()
    model.fit(X, y, epochs=150, learning_rate=0.05, l2=0.001)
    return model, model.accuracy(X_val, y_val)


def _manager() -> FedAvgManager:
    config = Config(
        {"federated": {"feature_dim": 62, "classes": 4, "round_s": 15.0}}
    )
    return FedAvgManager(config, ReputationStore(), logger=_NullLogger())


class _NullLogger:
    def log(self, *args, **kwargs) -> None:
        pass


def test_poisoned_model_downweighted(monkeypatch, validation, honest_model, poisoned_model):
    X_val, y_val = validation
    monkeypatch.setattr(
        fedavg_module, "cached_validation_set", lambda: (X_val, y_val, [])
    )
    manager = _manager()
    honest, _ = honest_model
    poisoned, _ = poisoned_model
    assert manager.on_upload(
        honest.to_proto(probe_id=11, round_no=1, samples=200, score=0.5, accuracy=1.0)
    )
    assert manager.on_upload(
        poisoned.to_proto(
            probe_id=12,
            round_no=1,
            samples=200,
            score=0.5,
            accuracy=1.0,
            poisoned=True,
        )
    )
    global_model = manager.maybe_aggregate(force=True)
    assert global_model is not None

    by_id = {item["probe_id"]: item for item in manager.participants}
    assert by_id[11]["included"]
    assert by_id[12]["included"]
    # 投毒模型质量因子触底（0.05），权重被压到正常模型的 1/20 以下
    assert by_id[12]["quality"] <= 0.06
    assert by_id[12]["weight_ratio"] < 0.08
    assert by_id[11]["weight_ratio"] > 0.92
    # 质量加权后的全局模型显著优于等权平均
    assert manager.validation is not None
    assert manager.validation["accuracy"] >= 0.9
    assert (
        manager.validation["accuracy"]
        > manager.validation["equal_weight_accuracy"] + 0.3
    )


def test_untrusted_probe_excluded(monkeypatch, validation, honest_model):
    X_val, y_val = validation
    monkeypatch.setattr(
        fedavg_module, "cached_validation_set", lambda: (X_val, y_val, [])
    )
    reputation = ReputationStore()
    reputation.update(13, fp=5)  # 0.5 - 0.5 = 0.0 < 0.2
    config = Config({"federated": {"feature_dim": 62, "classes": 4, "round_s": 15.0}})
    manager = FedAvgManager(config, reputation, logger=_NullLogger())
    honest, _ = honest_model
    manager.on_upload(
        honest.to_proto(probe_id=13, round_no=1, samples=200, score=0.0)
    )
    manager.on_upload(
        honest.to_proto(probe_id=14, round_no=1, samples=200, score=0.5)
    )
    model = manager.maybe_aggregate(force=True)
    assert model is not None
    by_id = {item["probe_id"]: item for item in manager.participants}
    assert not by_id[13]["included"]
    assert by_id[13]["reason"] == "untrusted"
    assert by_id[14]["included"]


def test_shape_mismatch_rejected():
    manager = _manager()
    from src.proto import agent_pb2

    bad = agent_pb2.FedModel(
        probe_id=15,
        round=1,
        feature_dim=62,
        classes=4,
        samples=10,
    )
    assert not manager.on_upload(bad)
