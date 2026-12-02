#!/usr/bin/env python3
"""从递归存证周期文件生成可独立验证的 Merkle 证据样例。

用法：
    .venv/bin/python scripts/make_evidence_sample.py \
        var/evidence/rec-agent/cycle-00000001.jsonl \
        --kind switch_feedback --out var/artifacts/switch-evidence-sample.json

输出包含叶子原文、包含证明、Merkle 根与校验结果，可脱离系统用
`src.common.merkle.verify_proof` 重新验证。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 直接执行脚本时 sys.path[0] 是 scripts/，补入仓库根目录以导入 src。
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.common.merkle import merkle_proof, merkle_root, verify_proof  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_file", help="周期 JSONL 文件")
    parser.add_argument(
        "--kind", default="switch_feedback", help="要取证的记录类型（默认切换/回滚反馈）"
    )
    parser.add_argument(
        "--out",
        default="var/artifacts/switch-evidence-sample.json",
        help="输出 JSON 路径",
    )
    args = parser.parse_args()

    path = Path(args.evidence_file)
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise SystemExit("证据文件为空")

    index = None
    for i, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("kind") == args.kind:
            index = i
            break
    if index is None:
        raise SystemExit(f"未找到 kind={args.kind} 的记录")

    leaf = lines[index]
    root = merkle_root(lines).hex()
    proof = merkle_proof(lines, index)
    sample = {
        "source": str(path),
        "record_index": index,
        "record": json.loads(leaf),
        "leaf": leaf,
        "proof": proof,
        "root_hash": root,
        "leaf_count": len(lines),
        "verified": verify_proof(leaf, proof, root),
        "verify_hint": "verify_proof(leaf, proof, root_hash)",
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(sample, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    print(f"证据样例：{out}（verified={sample['verified']}，record={index}）")
    return 0 if sample["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
