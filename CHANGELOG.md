# 更新日志

本项目遵循语义化版本号。

## 0.1.0 - 2026-12-02

首个公开版本。

- 提供 4 个模拟根、9 个探针、5 个调度器、递归服务、采集器、负载生成与实时看板。
- 实现健康评分、EWMA/σ 分级研判、协同决策、Sigmoid 平滑切换、回滚/回切、Merkle 存证与 FedAvg。
- 提供 S0–S10 场景与 61 个单元测试。
- 公开仓库不包含 SSH 私钥、预共享密钥、密码哈希、运行产物或内部文档。
- 新增 `config/keys.example.yaml` 与 `scripts/gen_demo_keys.py`，首次运行在本机生成 `config/keys.local.yaml`。
- 新增项目图标、看板 favicon 与品牌资源（`assets/`）。
- 新增 4:3 品牌图（`assets/rootshift-4x3.svg`、`rootshift-4x3.png`、`rootshift-4x3-800.png`），用于封面、演示文稿与文档头图。
