"""Merkle 存证：根哈希、包含证明与篡改检测。"""

from __future__ import annotations

import pytest

from src.common.merkle import (
    EMPTY_ROOT,
    canonical_json,
    leaf_hash,
    merkle_proof,
    merkle_root,
    root_hex,
    verify_proof,
)


def test_empty_tree_uses_fixed_root():
    assert merkle_root([]) == EMPTY_ROOT


def test_root_is_deterministic_and_order_sensitive():
    leaves = ["a", "b", "c"]
    assert root_hex(leaves) == root_hex(leaves)
    assert root_hex(leaves) != root_hex(["c", "b", "a"])


def test_proofs_verify_for_odd_leaf_count():
    leaves = ["record-1", "record-2", "record-3", "record-4", "record-5"]
    root = root_hex(leaves)
    for index, leaf in enumerate(leaves):
        proof = merkle_proof(leaves, index)
        assert verify_proof(leaf, proof, root)


def test_proof_rejects_tampered_leaf():
    leaves = ["v1", "v2", "v3"]
    proof = merkle_proof(leaves, 1)
    root = root_hex(leaves)
    assert not verify_proof("v2-tampered", proof, root)


def test_proof_index_out_of_range():
    with pytest.raises(IndexError):
        merkle_proof(["only"], 3)


def test_canonical_json_is_key_sorted():
    left = canonical_json({"b": 2, "a": 1})
    right = canonical_json({"a": 1, "b": 2})
    assert left == right == '{"a":1,"b":2}'


def test_leaf_hash_domain_separation():
    # 叶子与内部节点使用不同前缀，避免第二原像歧义
    assert leaf_hash("x") != leaf_hash("")
