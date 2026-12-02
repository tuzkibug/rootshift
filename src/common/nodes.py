"""节点清单与数字 ID 映射。

Protobuf 控制面使用 uint32 数字 ID，配置使用可读 key；
本模块负责双向映射，避免各组件各自硬编码。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

REGION_NAMES = {1: "north", 2: "east", 3: "south"}
OPERATOR_NAMES = {1: "telecom", 2: "unicom", 3: "mobile"}


def _pick(data: dict, keys: tuple[str, ...]) -> dict:
    return {key: data[key] for key in keys if key in data}


@dataclass(frozen=True)
class RootNode:
    key: str
    num_id: int
    name: str
    ip: str
    type: str
    cred: float
    dns_port: int = 53
    control_port: int = 0
    base_latency_ms: int = 20
    base_load: float = 0.2

    @property
    def dns_addr(self) -> tuple[str, int]:
        return (self.ip, self.dns_port)

    @property
    def control_url(self) -> str:
        return f"http://{self.ip}:{self.control_port}"


@dataclass(frozen=True)
class ProbeNode:
    key: str
    num_id: int
    ip: str
    region: str
    region_id: int
    operator: str
    operator_id: int


@dataclass(frozen=True)
class SchedulerNode:
    key: str
    num_id: int
    ip: str
    udp_port: int
    http_port: int

    @property
    def udp_addr(self) -> tuple[str, int]:
        return (self.ip, self.udp_port)

    @property
    def http_url(self) -> str:
        return f"http://{self.ip}:{self.http_port}"


@dataclass(frozen=True)
class RecursiveNode:
    key: str
    num_id: int
    ip: str
    dns_port: int
    control_port: int
    http_port: int

    @property
    def dns_addr(self) -> tuple[str, int]:
        return (self.ip, self.dns_port)

    @property
    def control_addr(self) -> tuple[str, int]:
        return (self.ip, self.control_port)

    @property
    def http_url(self) -> str:
        return f"http://{self.ip}:{self.http_port}"


@dataclass(frozen=True)
class CollectorNode:
    key: str
    num_id: int
    ip: str
    http_port: int

    @property
    def http_url(self) -> str:
        return f"http://{self.ip}:{self.http_port}"


@dataclass(frozen=True)
class EndpointNode:
    key: str
    num_id: int
    ip: str
    dns_port: int = 53
    http_port: int = 0

    @property
    def http_url(self) -> str:
        return f"http://{self.ip}:{self.http_port}"


class Registry:
    """从配置构建的节点注册表。"""

    def __init__(self, cfg: Any):
        self.roots: dict[str, RootNode] = {
            item["key"]: RootNode(**item) for item in cfg["roots"]
        }
        self.roots_by_num: dict[int, RootNode] = {r.num_id: r for r in self.roots.values()}
        self.roots_by_ip: dict[str, RootNode] = {r.ip: r for r in self.roots.values()}
        self.probes: list[ProbeNode] = [ProbeNode(**item) for item in cfg["probes"]]
        self.probes_by_num: dict[int, ProbeNode] = {p.num_id: p for p in self.probes}
        self.schedulers: list[SchedulerNode] = [
            SchedulerNode(**item) for item in cfg["schedulers"]
        ]
        self.schedulers_by_num: dict[int, SchedulerNode] = {s.num_id: s for s in self.schedulers}
        # profile 会向 recursive/collector 段合并运行参数（cache_size、judge_interval_s 等），
        # 节点模型只取身份与地址字段，避免把行为配置误传为构造参数。
        self.recursive = RecursiveNode(
            **_pick(
                cfg["recursive"],
                ("key", "num_id", "ip", "dns_port", "control_port", "http_port"),
            )
        )
        self.collector = CollectorNode(
            **_pick(cfg["collector"], ("key", "num_id", "ip", "http_port"))
        )
        self.probe_api = cfg["probe_api"]
        self.unbound = EndpointNode(
            **_pick(cfg["unbound"], ("key", "num_id", "ip", "dns_port", "http_port"))
        )
        self.loadgen = EndpointNode(
            **_pick(cfg["loadgen"], ("key", "num_id", "ip", "dns_port", "http_port"))
        )
        self.dashboard = cfg["dashboard"]

    @property
    def scheduler_addrs(self) -> list[tuple[str, int]]:
        return [s.udp_addr for s in self.schedulers]

    def root(self, key: str) -> RootNode:
        return self.roots[key]

    def scheduler(self, key: str) -> SchedulerNode:
        for item in self.schedulers:
            if item.key == key:
                return item
        raise KeyError(key)

    def root_by_num(self, num_id: int) -> RootNode | None:
        return self.roots_by_num.get(int(num_id))

    def probe_by_num(self, num_id: int) -> ProbeNode | None:
        return self.probes_by_num.get(int(num_id))

    def scheduler_by_num(self, num_id: int) -> SchedulerNode | None:
        return self.schedulers_by_num.get(int(num_id))

    @property
    def trusted_roots(self) -> list[RootNode]:
        return [r for r in self.roots.values() if r.type in ("self", "union", "intl")]

    @property
    def candidate_roots(self) -> list[RootNode]:
        return self.trusted_roots

    def region_name(self, region_id: int) -> str:
        return REGION_NAMES.get(int(region_id), f"region-{region_id}")

    def operator_name(self, operator_id: int) -> str:
        return OPERATOR_NAMES.get(int(operator_id), f"op-{operator_id}")
