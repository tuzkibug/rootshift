"""场景 runner 的路径解析与选择器测试。"""

from __future__ import annotations

import pytest

from scenarios.runner import PathResolveError, resolve_path


SNAPSHOT = {
    "recursive": {"switch": {"state": 2, "current_root": "public"}},
    "roots": [
        {"key": "public", "health": 0.97, "level": 0},
        {"key": "self", "health": 0.99, "level": 0},
    ],
    "probes": {
        "count": 9,
        "items": [
            {"key": "probe-1", "health": 0.98},
            {"key": "probe-9", "health": 0.95},
        ],
    },
}


def test_plain_dotted_path():
    assert resolve_path(SNAPSHOT, "recursive.switch.state") == 2


def test_list_selector_by_key():
    assert resolve_path(SNAPSHOT, "roots[key=self].health") == 0.99


def test_list_selector_coerces_numbers():
    assert resolve_path(SNAPSHOT, "roots[key=public].level") == 0
    assert resolve_path(SNAPSHOT, "probes.items[key=probe-9].health") == 0.95


def test_numeric_list_index():
    assert resolve_path(SNAPSHOT, "roots[0].key") == "public"


def test_dict_selection_by_field():
    # 探针 /probe/{id} 的 roots 是 {key: {...}} 字典
    value = {
        "roots": {
            "public": {"health": 0.9},
            "self": {"key": "self", "health": 0.99},
        }
    }
    assert resolve_path(value, "roots[key=self].health") == 0.99


def test_missing_path_raises():
    with pytest.raises(PathResolveError):
        resolve_path(SNAPSHOT, "roots[key=unknown].health")


def test_empty_selector_raises():
    with pytest.raises(PathResolveError):
        resolve_path(SNAPSHOT, "roots[].health")
