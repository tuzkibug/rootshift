"""配置加载：合并 nodes.yaml、<profile>.yaml 与本地密钥文件。

设计原则：
- 所有组件共享同一份配置视图，避免参数漂移；
- profile 可用环境变量 DNSMAS_PROFILE 覆盖，默认 demo；
- 合并顺序：nodes -> profile -> keys，后者覆盖前者；
- 密钥文件默认读取 config/keys.local.yaml，可用 DNSMAS_KEYS_FILE 覆盖；
- 仓库只提交 keys.example.yaml，真实密钥由 scripts/gen_demo_keys.py 本地生成；
- 路径统一以项目根目录为基准，便于 Linux 本机与 VM 运行。
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"
VAR_DIR = PROJECT_ROOT / "var"
KEYS_FILE_ENV = "DNSMAS_KEYS_FILE"
DEFAULT_KEYS_FILE = CONFIG_DIR / "keys.local.yaml"


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"配置文件不存在：{path}")
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"配置文件顶层必须是映射：{path}")
    return data


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """递归合并字典；列表与标量直接覆盖。"""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class Config:
    """轻量配置包装，支持 cfg["a.b.c"] 与 cfg.get_path("a.b", default)。"""

    def __init__(self, data: dict[str, Any]):
        self._data = data

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __contains__(self, key: str) -> bool:
        return key in self._data

    def get_path(self, path: str, default: Any = None) -> Any:
        node: Any = self._data
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)

    @property
    def profile(self) -> str:
        return str(self._data.get("profile", "demo"))

    @property
    def root_dir(self) -> Path:
        return Path(self._data.get("root_dir", PROJECT_ROOT))

    @property
    def var_dir(self) -> Path:
        return Path(self._data.get("var_dir", VAR_DIR))

    def log_dir(self) -> Path:
        return self.var_dir / "log"

    def state_dir(self) -> Path:
        return self.var_dir / "state"

    def evidence_dir(self) -> Path:
        return self.var_dir / "evidence"

    def report_dir(self) -> Path:
        return self.var_dir / "reports"

    def ensure_dirs(self) -> None:
        for path in (self.log_dir(), self.state_dir(), self.evidence_dir(), self.report_dir()):
            path.mkdir(parents=True, exist_ok=True)


def _keys_path() -> Path:
    """返回密钥文件路径；环境变量优先，其次为 config/keys.local.yaml。"""
    override = os.environ.get(KEYS_FILE_ENV)
    return Path(override).expanduser() if override else DEFAULT_KEYS_FILE


def _validate_keys(keys: dict[str, Any], path: Path) -> dict[str, Any]:
    """拒绝示例占位符和明显过短的密钥，避免把模板直接用于运行。"""
    control = keys.get("control") or {}
    mockroot = keys.get("mockroot") or {}
    master_key = str(control.get("master_key") or "")
    control_token = str(mockroot.get("control_token") or "")
    for name, value in (("control.master_key", master_key), ("mockroot.control_token", control_token)):
        if not value:
            raise ValueError(f"密钥文件缺少 {name}：{path}")
        if value.startswith("CHANGE_ME") or len(value) < 16:
            raise ValueError(
                f"密钥文件 {path} 中的 {name} 仍是示例占位符或长度不足；"
                "请运行 python3 scripts/gen_demo_keys.py 生成随机密钥。"
            )
    return keys


def load_config(profile: str | None = None) -> Config:
    """加载并缓存配置。"""
    profile = profile or os.environ.get("DNSMAS_PROFILE", "demo")
    nodes = _read_yaml(CONFIG_DIR / "nodes.yaml")
    params = _read_yaml(CONFIG_DIR / f"{profile}.yaml")
    keys_path = _keys_path()
    if not keys_path.exists():
        raise FileNotFoundError(
            f"未找到本地密钥文件：{keys_path}\n"
            "请先运行：python3 scripts/gen_demo_keys.py\n"
            f"或设置环境变量 {KEYS_FILE_ENV} 指向已有密钥文件。"
        )
    keys = _validate_keys(_read_yaml(keys_path), keys_path)

    data = deep_merge(nodes, params)
    data = deep_merge(data, keys)
    data["profile"] = profile
    data["root_dir"] = str(PROJECT_ROOT)
    data["var_dir"] = str(VAR_DIR)
    cfg = Config(data)
    cfg.ensure_dirs()
    return cfg


_CONFIG_CACHE: dict[str, Config] = {}


def get_config(profile: str | None = None) -> Config:
    """进程内复用同一份配置。"""
    key = profile or os.environ.get("DNSMAS_PROFILE", "demo")
    if key not in _CONFIG_CACHE:
        _CONFIG_CACHE[key] = load_config(key)
    return _CONFIG_CACHE[key]
