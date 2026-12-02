"""联邦学习演示数据生成与全局验证集。

节点用合成样本补足本地样本量，使 15 秒一轮的 Demo 也能观察 FedAvg；
真实部署中这些样本应替换为各节点历史监测记录。验证集固定随机种子，
所有节点与调度器共享，用于计算可比较的全局准确率。
"""

from __future__ import annotations

import numpy as np

from .features import FEATURE_DIM, build_features

DEMO_TS_MS = 1762732800000  # 2025-11-10T00:00:00Z，固定时间特征
ROOT_TYPES = ("public", "self", "union", "intl")


def _clip(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return float(max(lo, min(hi, value)))


def _fault_type(avail: float, correct: float, p95_ms: float, delay_s: float) -> int:
    if avail < 0.8:
        return 1
    if correct < 0.95:
        return 2
    if p95_ms > 1000:
        return 3
    if delay_s > 30:
        return 4
    return 5


def make_dataset(
    samples: int,
    seed: int,
    poisoned: bool = False,
    dim: int = FEATURE_DIM,
) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    """生成平衡的 4 类样本；poisoned 时翻转标签（0↔3, 1↔2）。"""
    if dim != FEATURE_DIM:
        raise ValueError(f"仅支持 {FEATURE_DIM} 维特征")
    rng = np.random.default_rng(int(seed))
    X = np.zeros((samples,FEATURE_DIM), dtype=np.float64)
    y = np.zeros(samples, dtype=np.int64)
    meta: list[dict] = []
    for index in range(samples):
        level = index % 4
        baseline = _clip(rng.normal(0.93, 0.025), 0.86, 0.985)
        sigma = float(rng.choice([0.008, 0.012, 0.02, 0.03]))
        if level == 0:
            health = _clip(baseline + rng.normal(0, sigma * 0.2), 0.85, 0.995)
            avail = _clip(rng.normal(0.99, 0.01))
            correct = _clip(rng.normal(0.998, 0.002))
            p95 = float(rng.uniform(8, 45))
            delay = float(rng.uniform(0, 3))
        elif level == 1:
            health = _clip(baseline - sigma * rng.uniform(0.55, 0.85), 0.6, 0.99)
            avail = _clip(rng.normal(0.975, 0.015))
            correct = _clip(rng.normal(0.995, 0.004))
            p95 = float(rng.uniform(30, 120))
            delay = float(rng.uniform(0, 5))
        elif level == 2:
            health = _clip(baseline - sigma * rng.uniform(1.1, 1.6), 0.6, 0.99)
            avail = _clip(rng.normal(0.9, 0.04))
            correct = _clip(rng.normal(0.97, 0.02))
            p95 = float(rng.uniform(100, 400))
            delay = float(rng.uniform(0, 15))
        else:
            health = _clip(min(baseline - sigma * 3.0, 0.59) + rng.normal(0, 0.02), 0.2, 0.62)
            avail = _clip(rng.normal(0.45, 0.18))
            correct = _clip(rng.normal(0.8, 0.12))
            p95 = float(rng.uniform(300, 1800))
            delay = float(rng.uniform(10, 600))
        # 生成参数已保证样本与规则分级一致；这里直接使用目标类别，
        # 以维持四类样本均衡（原三元表达式恒等于 level，属冗余逻辑）。
        label = level
        fault = _fault_type(avail, correct, p95, delay)
        total = 100
        success_count = int(round(avail * total))
        metrics = {
            "health": health,
            "baseline": baseline,
            "sigma": sigma,
            "deviation": health - baseline,
            "ratio": (health - baseline) / sigma if sigma > 0 else 0.0,
            "root_health": health,
            "fused_health": health,
            "avail": avail,
            "correct": correct,
            "p95_ms": p95,
            "mean_rtt_ms": p95 * 0.55,
            "delay_pub_s": delay,
            "success": avail,
            "fail_verify": 1.0 - correct,
            "health_rec": _clip(0.6 * avail + 0.3 * correct + 0.1 * (1 - p95 / 1000)),
            "cache_hit": float(rng.uniform(0.0, 0.2)),
            "qps": total,
            "load": float(rng.uniform(0.1, 0.8)),
            "cred": float(rng.choice([1.0, 0.8, 0.5])),
            "level": label,
            "fault_type": fault,
            "rcodes": {0: success_count, 2: total - success_count},
            "total": total,
            "window_count": total,
            "window_success_count": success_count,
            "verify_checks": 12,
            "switch_total": 0,
            "probes_reporting": int(rng.integers(3, 10)),
            "regions_reporting": int(rng.integers(1, 4)),
            "event_confirmed": int(rng.integers(0, 2)),
            "event_age_s": float(rng.uniform(0, 30)),
            "switch_state": 0,
            "switch_weight_target": 0.0,
        }
        root_type = str(rng.choice(ROOT_TYPES))
        X[index] = build_features(metrics, root_type=root_type, node_type=1, ts_ms=DEMO_TS_MS)
        y[index] = 3 - label if poisoned else label
        meta.append({"true_level": label, "poisoned": poisoned})
    return X, y, meta


def validation_set(samples: int = 400) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    return make_dataset(samples, seed=424242, poisoned=False)


_VALIDATION_CACHE: tuple[np.ndarray, np.ndarray, list[dict]] | None = None


def cached_validation_set() -> tuple[np.ndarray, np.ndarray, list[dict]]:
    global _VALIDATION_CACHE
    if _VALIDATION_CACHE is None:
        _VALIDATION_CACHE = validation_set()
    return _VALIDATION_CACHE
