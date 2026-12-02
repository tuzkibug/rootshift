<p align="center">
  <img src="assets/rootshift-icon.svg" width="112" alt="RootShift 图标">
</p>

# RootShift

DNS 根服务多智能体监测与自主切换 Demo

RootShift 是一个可运行的教学与研究原型：在单台 Linux 虚拟机上，用多进程与回环地址模拟 4 个根、9 个探针、5 个调度器与递归服务，打通“监测 → 研判 → 决策 → Sigmoid 平滑切换 → 回滚/回切 → 存证 → 联邦学习”全链路。

> 本项目是受控仿真 Demo，不是生产系统。根服务器、网络故障和用户流量均为模拟输入；不要把它直接用于真实 DNS 根服务或生产网络。

## 1. 功能特性

- **多智能体监测**：9 个探针按 18 步查询计划测量 4 个模拟根的 Correct、Avail、P95 与发布延迟。
- **分级研判**：EWMA 基线、σ 阈值、Ⅰ/Ⅱ/Ⅲ级研判、异常期基线冻结。
- **协同决策**：5 个调度器聚合事件、交叉验证探针信誉，递归侧按多属性评分选择可信根。
- **平滑切换**：`W(t)=1/(1+e^{-k(t-t0)})` 逐查询加权切换，支持目标根故障回滚与原根恢复回切。
- **可信存证**：SHA-256 Merkle 树、包含证明、HMAC-SHA256 控制面信封与 128B 消息预算。
- **联邦学习**：本地训练 + FedAvg 聚合，质量因子对投毒节点降权。
- **实时看板**：FastAPI + ECharts 深色看板，1s 刷新、SSE 事件流与控制按钮。

## 2. 系统组成

| 组件 | 目录 | 说明 |
|------|------|------|
| 模拟根 | `src/mockroot/` | 4 个根（public/self/union/intl），支持丢包、时延、SERVFAIL、NS/glue/TXT 篡改、序列号停滞 |
| 探针集群 | `src/probe/` | 9 个探针同进程错峰运行，查询 4 个根并计算 Correct/Avail/P95/Delay |
| 调度器 | `src/scheduler/` | 5 实例，聚合探针报告、事件确认、探针信誉、FedAvg、可信根候选决策 |
| 递归服务 | `src/recursive/` | 用户查询入口，缓存/预热、被动采集、协同研判、Sigmoid 切换、回滚与回切、证据存证 |
| 采集器 | `src/collector/` | eBPF（BCC）无侵入采集，失败时回退用户态计数器 |
| 负载生成 | `src/loadgen/` | Zipf 热点 + 冷域名混合流量，统计用户侧可用率与 P95 |
| 看板 | `src/dashboard/` | FastAPI + ECharts 深色看板，1s 刷新，SSE 事件流与控制按钮 |
| 公共库 | `src/common/` | 配置、健康公式、研判基线、密码学信封、Merkle、信誉、指标 |

调度器/递归/看板均基于 asyncio；控制面 UDP 消息经 HKDF 派生密钥 + HMAC-SHA256 签名并限制 128B 预算。

## 3. 快速开始

### 3.1 环境要求

- Linux（推荐 Ubuntu 24.04），Python 3.12
- 4 vCPU / 16 GB 内存 / 100 GB 磁盘
- `protoc`（protobuf-compiler）
- 可选：BCC/eBPF、Unbound、dnsutils

### 3.2 本机运行

```bash
git clone <repository-url> rootshift
cd rootshift

python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/gen_demo_keys.py   # 生成本地密钥（不提交）
make proto                                  # 生成 src/proto/agent_pb2.py
make demo                                   # 启动并等待看板
```

看板地址：`http://127.0.0.1:8080/`。

### 3.3 在 VirtualBox VM 中运行

1. 创建 Ubuntu 24.04 VM（4 vCPU / 16 GB / 100 GB），配置 NAT 转发 `2222 → 22`、`8080 → 8080`；
2. 在 VM 内安装依赖并初始化环境：

   ```bash
   sudo bash scripts/setup_vm.sh
   ```

3. 从开发机同步源码（使用你自己的 SSH 私钥，仓库不包含私钥）：

   ```bash
   SSH_KEY=~/.ssh/id_ed25519 make sync
   ```

4. 在 VM 内启动：

   ```bash
   make demo
   ```

详细步骤见 [VM 搭建指南](docs/VM搭建指南.md)。

## 4. 验收场景

| 场景 | 名称 | 验收要点 |
|------|------|----------|
| S0 | 正常基线 | 无故障时不误切换，探针/研判/看板正常 |
| S1 | 公共根断服自动切换 | Ⅲ级研判 → 自动决策 R_self → 30s 切换完成 |
| S2 | 根区数据篡改 | Correct 下降 → Ⅲ级 → 切换（全部 6 个 TLD 注入） |
| S3 | 根区发布延迟 | `delay_pub_s>30`、`fault_type=4`，仅告警不误切换 |
| S4 | 所有权异常 | 所有权 TXT 校验失败 → Ⅲ级切换 |
| S5 | 切换目标故障回滚 | 目标根成功率跌破阈值 → 3.5s 内回滚 |
| S6 | 故障恢复自动回切 | 原根恢复 ≥0.9 并保持 → 回切 public |
| S7 | 调度器集群故障降级 | 杀 3/5 仍可决策；全杀后 1s 内 cache/local 降级并完成手动切换 |
| S8 | 恶意探针 | 伪造事件被交叉验证识别，信誉下降且不触发切换 |
| S9 | 存证篡改 | Merkle 根变化可检出，包含证明可独立验证 |
| S10 | 联邦学习投毒 | 质量因子降权 ≥80%，全局模型准确率仍达标 |

运行全部场景：

```bash
make accept
```

单个场景：

```bash
.venv/bin/python -m scenarios.runner scenarios/s01_outage_switch.yaml --verbose
```

场景报告输出到 `var/reports/`（JSON + HTML），文件名时间戳为场景结束时间。

## 5. 核心算法与参数

- 根健康：`Health = 0.4*Correct + 0.3*Avail + 0.15*Norm_Latency + 0.15*Norm_Delay`
- 融合健康：`0.6*root_health + 0.4*rec_health`
- EWMA 基线：`B_t = 0.2*Health_t + 0.8*B_{t-1}`；σ 取最近 10 周期（下限 `sigma_min`）
- 分级：Ⅲ级 `Health<0.6` 或偏差 `<−2σ`；Ⅱ级 `<−1σ`；Ⅰ级 `<−0.5σ`；异常期冻结基线
- 可信根评分：`0.4*Norm_Latency + 0.25*Norm_Load + 0.2*Norm_Avail + 0.15*Cred`
- 切换权重：`W(t)=1/(1+e^{-k(t-t0)})`，端点归一化；Demo `duration=30s, t0=15, k=0.3, tick=0.1s`
- 回滚：目标根逐秒成功桶 + 3s 累计窗口，成功率低于 `0.98` 且样本/权重达标即回滚
- FedAvg：`weight_i = N_i × Score_i × Q_i`，`Q_i=(val_acc−chance)/(1−chance)`，下限 0.05，防投毒

`config/demo.yaml` 为加速演示参数（探针 0.5s、切换 30s），`config/standard.yaml` 为标准时间尺度；看板同时标注演示值与标准值。

## 6. 看板与演示

看板包含根卡片、健康曲线、切换权重与逐秒成功率、决策候选表、联邦学习、拓扑与事件流。演示操作：

1. `make reset` 重置基线，等待看板就绪；
2. 打开看板确认 4 根健康、9 探针、5 调度器在线；
3. 通过控制面板或 `scenarios.runner` 注入故障（S1/S2 等），观察研判等级、决策目标与 Sigmoid 权重曲线；
4. 演示回滚（S5）与恢复回切（S6）；
5. 运行 S7 展示调度器全故障降级与手动切换；
6. 运行 S9/S10 展示存证校验与联邦投毒防护。

详细操作见 [演示操作手册](docs/演示操作手册.md)。

## 7. 测试

```bash
make test
```

当前包含 9 个测试文件、61 个用例，覆盖健康公式、研判分级、滚动指标、Merkle、信誉、控制面密码学、FedAvg、模拟根与场景路径解析。

验收结果与修复记录见 [测试与验收报告](docs/测试与验收报告.md)。

## 8. 目录结构

```text
rootshift/
├── README.md
├── LICENSE
├── Makefile
├── assets/          # 项目图标与品牌资源
├── config/          # nodes.yaml / demo.yaml / standard.yaml / keys.example.yaml / unbound.conf
├── proto/           # agent.proto
├── scenarios/       # S0～S10 场景 YAML 与 runner.py
├── scripts/         # setup/sync/run/reset/stop/collect_report/gen_demo_keys
├── src/             # 源码（common/mockroot/probe/scheduler/recursive/collector/loadgen/fedlearn/dashboard）
├── tests/           # 单元测试
├── third_party/     # 第三方前端库
├── docs/            # 架构、实现边界、操作手册、VM 指南、验收报告
└── var/             # 运行期日志、状态、存证、报告（不提交）
```

## 9. 安全与边界

- 本项目是单机回环仿真，不是生产系统；不要将 53/8080 端口暴露到公网。
- 仓库不包含任何私钥、密码哈希或预共享密钥。首次运行前执行 `python3 scripts/gen_demo_keys.py`，生成的文件 `config/keys.local.yaml` 已被 `.gitignore` 忽略。
- 本地密钥、SSH 私钥、`var/` 运行产物和内部文档不进入公开仓库。
- eBPF 采集需要 root/CAP_BPF；非 root 运行时自动回退用户态采集。
- 详细真实性边界见 [实现真实性与仿真边界](docs/实现真实性与仿真边界.md)。

## 10. 文档

| 文档 | 内容 |
|------|------|
| [架构设计](docs/架构设计.md) | 部署拓扑、模块职责、数据流、安全与容量基线 |
| [实现真实性与仿真边界](docs/实现真实性与仿真边界.md) | 哪些是真实实现、哪些是受控模拟、如何现场自证 |
| [演示操作手册](docs/演示操作手册.md) | 启动、15 分钟演示脚本、看板解读与常见问题 |
| [VM 搭建指南](docs/VM搭建指南.md) | VM 规格、初始化、端口规划与故障处理 |
| [测试与验收报告](docs/测试与验收报告.md) | 单元测试与 S0–S10 场景验收结果 |

## 11. 许可证

本项目采用 [Apache License 2.0](LICENSE)。第三方组件许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 12. 贡献

欢迎提交 Issue 与 Pull Request。提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，并确保不提交任何密钥、运行日志或内部文档。
