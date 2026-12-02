"""统一的 62 维特征工程。

探针训练、递归侧推理和调度器全局验证必须使用同一套特征定义，
否则 FedAvg 聚合出的参数无法跨节点复用。

特征块（共 62 维）：
    8  健康/基线/偏差
    8  可用率、正确率、时延
    6  递归健康、缓存、负载、信誉
    4  等级 one-hot
    6  故障类型 one-hot
    4  根类型 one-hot
    8  RCODE 比例
    4  窗口规模
    4  事件/共识
    4  切换状态
    3  时间
    3  趋势/节点类型
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

import numpy as np

FEATURE_DIM = 62
CLASSES = 4

FEATURE_NAMES: tuple[str, ...] = (
    "health",
    "baseline",
    "sigma_norm",
    "deviation",
    "ratio_norm",
    "root_health",
    "fused_health",
    "health_delta",
    "avail",
    "correct",
    "p95_norm",
    "delay_norm",
    "p95_ms_norm",
    "mean_rtt_norm",
    "success",
    "fail_verify",
    "health_rec",
    "cache_hit",
    "qps_norm",
    "load",
    "cred",
    "latency_norm_rec",
    "level_0",
    "level_1",
    "level_2",
    "level_3",
    "fault_none",
    "fault_avail",
    "fault_correct",
    "fault_latency",
    "fault_delay",
    "fault_health",
    "root_public",
    "root_self",
    "root_union",
    "root_intl",
    "rcode_noerror",
    "rcode_servfail",
    "rcode_nxdomain",
    "rcode_refused",
    "rcode_formerr",
    "rcode_notimp",
    "rcode_other",
    "rcode_missing",
    "window_count_norm",
    "window_success_norm",
    "verify_checks_norm",
    "switch_total_norm",
    "probes_norm",
    "regions_norm",
    "event_confirmed",
    "event_age_norm",
    "switching",
    "target_weight",
    "switch_elapsed_norm",
    "rollback",
    "hour_sin",
    "hour_cos",
    "weekday_norm",
    "avail_trend",
    "fail_streak_norm",
    "node_type_norm",
)

ROOT_TYPE_INDEX = {"public": 0, "self": 1, "union": 2, "intl": 3}
# 槽位顺序必须与 FEATURE_NAMES 的 rcode_* 名称一致：
# noerror(0), servfail(2), nxdomain(3), refused(5), formerr(1), notimp(4)。
RCODE_INDEX = {0: 0, 2: 1, 3: 2, 5: 3, 1: 4, 4: 5}


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, float(value)))


def _get(data: dict, key: str, default: float = 0.0) -> float:
    value = data.get(key, default)
    try:
        if value is None:
            return float(default)
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _norm(value: float, scale: float) -> float:
    return _clamp(value / scale) if scale > 0 else 0.0


def _rcode_vector(data: dict) -> list[float]:
    raw = data.get("rcodes") or data.get("rcode_counts") or {}
    counts = [0.0] * 7
    total = 0.0
    for key, value in dict(raw).items():
        try:
            code = int(key)
            count = float(value)
        except (TypeError, ValueError):
            continue
        total += count
        if code in RCODE_INDEX:
            counts[RCODE_INDEX[code]] += count
        else:
            counts[6] += count
    total = float(data.get("total", 0) or 0) or total
    if total <= 0:
        return [0.0] * 7 + [1.0]
    vector = [count / total for count in counts]
    missing = max(0.0, 1.0 - sum(vector))
    return vector + [missing]


def build_features(
    metrics: dict[str, Any],
    root_type: str | None = None,
    node_type: int = 1,
    ts_ms: int | None = None,
) -> np.ndarray:
    """从通用指标字典构造 62 维特征；缺失字段按 0 处理。"""
    vector = np.zeros(FEATURE_DIM, dtype=np.float64)

    health = _get(metrics, "health", 0.9)
    baseline = _get(metrics, "baseline", health)
    sigma = _get(metrics, "sigma", 0.005)
    deviation = _get(metrics, "deviation", health - baseline)
    ratio = _get(metrics, "ratio", deviation / sigma if sigma > 0 else 0.0)
    avail = _get(metrics, "avail", 1.0)
    correct = _get(metrics, "correct", 1.0)
    p95_ms = _get(metrics, "p95_ms", 20.0)
    delay_pub_s = _get(metrics, "delay_pub_s", 0.0)
    success = _get(metrics, "success", avail)
    fail_verify = _get(metrics, "fail_verify", 0.0)
    health_rec = _get(metrics, "health_rec", 0.95)
    cache_hit = _get(metrics, "cache_hit", 0.0)
    load = _get(metrics, "load", 0.3)
    cred = _get(metrics, "cred", 0.5)
    level = int(_get(metrics, "level", 0))
    fault = int(_get(metrics, "fault_type", 0))

    health_delta = health - baseline
    # 0-7
    vector[0] = _clamp(health)
    vector[1] = _clamp(baseline)
    vector[2] = _norm(sigma, 0.1)
    vector[3] = max(-1.0, min(1.0, deviation))
    vector[4] = max(-1.0, min(1.0, ratio / 5.0))
    vector[5] = _clamp(_get(metrics, "root_health", health))
    vector[6] = _clamp(_get(metrics, "fused_health", health))
    vector[7] = max(-1.0, min(1.0, health_delta))
    # 8-15
    vector[8] = _clamp(avail)
    vector[9] = _clamp(correct)
    vector[10] = _clamp(1.0 - _norm(p95_ms, 1000.0))
    vector[11] = _clamp(1.0 - _norm(delay_pub_s, 3600.0))
    vector[12] = _norm(p95_ms, 2000.0)
    vector[13] = _norm(_get(metrics, "mean_rtt_ms", p95_ms), 2000.0)
    vector[14] = _clamp(success)
    vector[15] = _clamp(fail_verify)
    # 16-21
    vector[16] = _clamp(health_rec)
    vector[17] = _clamp(cache_hit)
    vector[18] = _norm(_get(metrics, "qps", 0.0), 2000.0)
    vector[19] = _clamp(load)
    vector[20] = _clamp(cred)
    vector[21] = _clamp(1.0 - _norm(p95_ms, 1000.0))
    # 22-25 等级 one-hot
    if 0 <= level <= 3:
        vector[22 + level] = 1.0
    # 26-31 故障类型 one-hot
    if 0 <= fault <= 5:
        vector[26 + fault] = 1.0
    # 32-35 根类型 one-hot
    idx = ROOT_TYPE_INDEX.get(root_type or str(metrics.get("root_type", "public")), 0)
    vector[32 + idx] = 1.0
    # 36-43 RCODE 比例
    vector[36:44] = _rcode_vector(metrics)
    # 44-47 窗口规模
    vector[44] = _norm(_get(metrics, "window_count", 0.0), 1000.0)
    vector[45] = _norm(_get(metrics, "window_success_count", 0.0), 1000.0)
    vector[46] = _norm(_get(metrics, "verify_checks", 0.0), 100.0)
    vector[47] = _norm(_get(metrics, "switch_total", 0.0), 1000.0)
    # 48-51 事件与共识
    vector[48] = _norm(_get(metrics, "probes_reporting", 0.0), 9.0)
    vector[49] = _norm(_get(metrics, "regions_reporting", 0.0), 3.0)
    vector[50] = 1.0 if _get(metrics, "event_confirmed", 0.0) else 0.0
    vector[51] = _norm(_get(metrics, "event_age_s", 60.0), 60.0)
    # 52-55 切换状态
    vector[52] = 1.0 if int(_get(metrics, "switch_state", 0)) == 2 else 0.0
    vector[53] = _clamp(_get(metrics, "switch_weight_target", 0.0))
    vector[54] = _norm(_get(metrics, "switch_elapsed_s", 0.0), 60.0)
    vector[55] = 1.0 if int(_get(metrics, "switch_state", 0)) == 4 else 0.0
    # 56-58 时间
    moment = datetime.fromtimestamp(
        (ts_ms / 1000.0) if ts_ms is not None else datetime.now(timezone.utc).timestamp(),
        tz=timezone.utc,
    )
    hour_angle = 2.0 * math.pi * (moment.hour + moment.minute / 60.0) / 24.0
    vector[56] = math.sin(hour_angle)
    vector[57] = math.cos(hour_angle)
    vector[58] = moment.weekday() / 6.0
    # 59-61 趋势与节点类型
    vector[59] = max(-1.0, min(1.0, _get(metrics, "avail_trend", 0.0)))
    vector[60] = _norm(_get(metrics, "fail_streak", 0.0), 10.0)
    vector[61] = _clamp(node_type / 3.0)

    return vector
