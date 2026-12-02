"""模拟根区数据与标准答案集合 S_std。

Demo 用 6 个 TLD 构造 12 条标准记录：
- 每个 TLD 2 条 NS；
- 每个 TLD 2 条 glue A。
所有权 TXT 与根 SOA/NS 用于发布延迟和完整性校验。
"""

from __future__ import annotations

from typing import Iterable

from dnslib import A, NS, QTYPE, RR, SOA, TXT

TLDS: tuple[str, ...] = ("test", "demo", "example", "lab", "mock", "internal")
TLD_INDEX = {name: idx for idx, name in enumerate(TLDS)}
SERIAL_BASE = 2026111000


def normalize_name(name: str) -> str:
    return name.rstrip(".").lower()


def fqdn(name: str) -> str:
    name = normalize_name(name)
    return f"{name}." if name else "."


def ns_name(tld: str, n: int, corrupt: bool = False) -> str:
    prefix = "ns.corrupt" if corrupt else "ns"
    return f"{prefix}{n}.{tld}."


def glue_ip(tld: str, n: int, corrupt: bool = False) -> str:
    idx = TLD_INDEX[tld]
    if corrupt:
        return f"10.255.{idx}.{n}"
    return f"10.128.{idx}.{n}"


def owner_name(tld: str) -> str:
    return f"_owner.{tld}."


def owner_text(tld: str, serial: int, corrupt: bool = False) -> str:
    if corrupt:
        return f"owner=corrupt-{tld};cred=0.1;serial={serial}"
    idx = TLD_INDEX[tld]
    return f"owner={tld}-registry;cred={idx + 1};serial={serial}"


def standard_records(corrupt_tlds: Iterable[str] = (), corrupt_records: Iterable[str] = ()) -> list[tuple[str, str, str]]:
    """返回 S_std 的 12 条记录 (name, type, value)。

    corrupt_records 可包含 ns / glue，用于故障注入时改变被测根的答案。
    """
    bad_tlds = {normalize_name(x) for x in corrupt_tlds}
    bad_records = set(corrupt_records)
    records: list[tuple[str, str, str]] = []
    # 标准集合共 12 条：6 个 TLD 的 NS 集合（每集合含 2 个 NS 目标）
    # + 6 个 TLD 的 ns1 glue A。
    for tld in TLDS:
        bad = tld in bad_tlds
        bad_ns = bad and "ns" in bad_records
        bad_glue = bad and "glue" in bad_records
        targets = sorted(
            normalize_name(ns_name(tld, n, corrupt=bad_ns)) for n in (1, 2)
        )
        records.append((normalize_name(tld), "NS", ",".join(targets)))
        records.append((normalize_name(ns_name(tld, 1)), "A", glue_ip(tld, 1, corrupt=bad_glue)))
    return records


def hotspot_name(rank: int) -> str:
    return f"d{rank}.example.test."


def hotspot_ip(rank: int) -> str:
    rank = max(1, int(rank))
    return f"10.128.{150 + (rank // 250) % 50}.{rank % 250 + 1}"


def root_soa_rr(serial: int) -> RR:
    return RR(
        ".",
        QTYPE.SOA,
        rdata=SOA(
            "a.root-servers.mock.",
            "hostmaster.root-servers.mock.",
            (int(serial), 3600, 600, 86400, 300),
        ),
        ttl=300,
    )


def root_ns_rrs() -> list[RR]:
    return [
        RR(".", QTYPE.NS, rdata=NS("a.root-servers.mock."), ttl=300),
        RR(".", QTYPE.NS, rdata=NS("b.root-servers.mock."), ttl=300),
    ]


def root_glue_rrs(first_ip: str = "127.0.0.10") -> list[RR]:
    return [
        RR("a.root-servers.mock.", QTYPE.A, rdata=A(first_ip), ttl=300),
        RR("b.root-servers.mock.", QTYPE.A, rdata=A("127.0.0.11"), ttl=300),
    ]


def tld_ns_rrs(tld: str, corrupt: bool = False) -> list[RR]:
    return [
        RR(fqdn(tld), QTYPE.NS, rdata=NS(ns_name(tld, n, corrupt)), ttl=300)
        for n in (1, 2)
    ]


def tld_glue_rrs(tld: str, corrupt: bool = False) -> list[RR]:
    return [
        RR(ns_name(tld, n, corrupt), QTYPE.A, rdata=A(glue_ip(tld, n, corrupt)), ttl=300)
        for n in (1, 2)
    ]


def ownership_txt_rr(tld: str, serial: int, corrupt: bool = False) -> RR:
    return RR(owner_name(tld), QTYPE.TXT, rdata=TXT(owner_text(tld, serial, corrupt)), ttl=60)
