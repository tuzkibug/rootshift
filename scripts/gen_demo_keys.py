#!/usr/bin/env python3
"""生成本地演示密钥文件 config/keys.local.yaml。

该文件只用于单机 Demo，不应提交到仓库，也不应复用到任何真实环境。
每次生成都会使用操作系统安全随机源，默认拒绝覆盖已有文件。
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TARGET = PROJECT_ROOT / "config" / "keys.local.yaml"


def _random_secret() -> str:
    # token_urlsafe(32) 约 43 个字符，足够覆盖 Demo 的 HKDF 输入长度。
    return secrets.token_urlsafe(32)


def main() -> int:
    parser = argparse.ArgumentParser(description="生成本地 Demo 密钥文件")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的 keys.local.yaml")
    args = parser.parse_args()

    if TARGET.exists() and not args.force:
        print(f"密钥文件已存在：{TARGET}")
        print("如需重新生成，请使用 --force；重新生成后需要重启全部组件。")
        return 0

    data = {
        "control": {
            "master_key": _random_secret(),
            "evidence_key": _random_secret(),
            "epoch": 1,
            "rotate_hours": 24,
        },
        "mockroot": {
            "control_token": _random_secret(),
        },
    }

    TARGET.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# 由 scripts/gen_demo_keys.py 生成的本地演示密钥。\n"
        "# 仅用于单机 Demo，不得提交、外传或用于任何真实环境。\n"
    )
    TARGET.write_text(
        header + yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    try:
        os.chmod(TARGET, 0o600)
    except OSError:
        # Windows 等平台可能不支持完整 POSIX 权限；不影响 Demo 运行。
        pass

    print(f"已生成：{TARGET}")
    print("该文件已被 .gitignore 忽略；请勿提交到公开仓库。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
