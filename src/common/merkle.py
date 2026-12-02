"""Merkle 存证：叶子哈希、根哈希、包含证明与独立校验。

规范化 JSON 采用：键排序、无空格、UTF-8，保证不同进程生成一致叶子。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

EMPTY_ROOT = hashlib.sha256(b"dns-mas-empty").digest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def leaf_hash(data: bytes | str) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_levels(leaves: Iterable[bytes | str]) -> list[list[bytes]]:
    hashes = [leaf_hash(item) for item in leaves]
    if not hashes:
        return [[EMPTY_ROOT]]
    levels: list[list[bytes]] = [hashes]
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes = hashes + [hashes[-1]]
        hashes = [node_hash(hashes[i], hashes[i + 1]) for i in range(0, len(hashes), 2)]
        levels.append(hashes)
    return levels


def merkle_root(leaves: Iterable[bytes | str]) -> bytes:
    return merkle_levels(leaves)[-1][0]


def merkle_proof(leaves: Iterable[bytes | str], index: int) -> list[dict[str, Any]]:
    """生成包含证明：每层记录兄弟哈希及其相对位置。"""
    levels = merkle_levels(leaves)
    if index < 0 or index >= len(levels[0]):
        raise IndexError("叶子下标越界")
    proof: list[dict[str, Any]] = []
    idx = index
    for level in levels[:-1]:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
        sibling = idx ^ 1
        proof.append({
            "hash": level[sibling].hex(),
            "left": sibling < idx,
        })
        idx //= 2
    return proof


def verify_proof(leaf: bytes | str, proof: list[dict[str, Any]], root_hex: str) -> bool:
    current = leaf_hash(leaf)
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        if step["left"]:
            current = node_hash(sibling, current)
        else:
            current = node_hash(current, sibling)
    return current.hex() == root_hex


def root_hex(leaves: Iterable[bytes | str]) -> str:
    return merkle_root(leaves).hex()
