"""探针 18 步查询计划。

步骤构成：
1  根 SOA
6  个 TLD 的 NS（取 ns1 记录）
6  个 TLD 的 ns1 glue A
3  个 TLD 的所有权 TXT
1  根 NS
1  随机热点域名 A
合计 18 步；每步向 4 个根各发 1 个查询。
"""

from __future__ import annotations

from dataclasses import dataclass

from src.mockroot.zones import TLDS, normalize_name, ns_name

STANDARD_TLDS = ("test", "demo", "example")


@dataclass(frozen=True)
class QueryStep:
    index: int
    name: str
    qname: str
    qtype: str
    category: str
    # 该步骤可更新的标准记录键：(规范化名称, 类型)
    standard_keys: tuple[tuple[str, str], ...] = ()


def build_plan(cycle: int = 0, hotspot_top_n: int = 2000) -> list[QueryStep]:
    steps: list[QueryStep] = []
    steps.append(QueryStep(0, "root_soa", ".", "SOA", "soa"))

    for tld in TLDS:
        steps.append(QueryStep(
            len(steps),
            f"tld_ns_{tld}",
            f"{tld}.",
            "NS",
            "ns",
            ((normalize_name(tld), "NS"),),
        ))

    for tld in TLDS:
        name = normalize_name(ns_name(tld, 1))
        steps.append(QueryStep(
            len(steps),
            f"glue_{tld}",
            f"{name}.",
            "A",
            "glue",
            ((name, "A"),),
        ))

    for tld in STANDARD_TLDS:
        steps.append(QueryStep(
            len(steps),
            f"owner_{tld}",
            f"_owner.{tld}.",
            "TXT",
            "owner",
        ))

    steps.append(QueryStep(len(steps), "root_ns", ".", "NS", "root_ns"))

    top_n = max(1, int(hotspot_top_n))
    rank = 1 + (max(0, int(cycle)) * 7919) % top_n
    steps.append(QueryStep(
        len(steps),
        "hotspot",
        f"d{rank}.example.test.",
        "A",
        "hotspot",
    ))
    return steps


def step_count() -> int:
    return 18
