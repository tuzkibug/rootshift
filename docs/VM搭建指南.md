# RootShift VM 搭建指南

本文说明如何在本地 VirtualBox 中搭建 RootShift 演示环境。所有命令均在仓库根目录或 VM 的 `/opt/dns-mas-demo` 下执行。

## 1. 环境清单

| 项目 | 建议取值 |
|------|----------|
| 虚拟化平台 | VirtualBox |
| 客户机系统 | Ubuntu Server 24.04 LTS |
| CPU / 内存 / 磁盘 | 4 vCPU / 16 GB / 100 GB |
| 网络 | NAT，SSH 端口转发 `2222 → 22`，看板 `8080 → 8080` |
| 登录用户 | `dnsdemo`（可通过 `DEMO_USER` 覆盖） |
| 项目目录 | `/opt/dns-mas-demo` |
| Python | 系统 Python 3.12 + 项目内 `.venv` |
| 关键系统组件 | BCC/eBPF、Unbound、protobuf-compiler、dnsutils |

> 8 vCPU 配置在本工作负载下曾出现 soft lockup，因此建议固定 4 vCPU。该规格可稳定承载 600 QPS 负载、9 个探针与 5 个调度器。

## 2. 创建虚拟机

1. 在 VirtualBox 中创建 Ubuntu Server 24.04 VM，分配 4 vCPU、16 GB 内存、100 GB 动态磁盘。
2. 安装系统时创建演示用户 `dnsdemo`，勾选 OpenSSH Server。
3. 安装完成后配置 NAT 端口转发：
   - `127.0.0.1:2222 → 客户机:22`
   - `127.0.0.1:8080 → 客户机:8080`
4. 在宿主机生成自己的 SSH 密钥（仓库不提供、也不应保存任何私钥）：

   ```bash
   ssh-keygen -t ed25519 -C "rootshift-demo"
   ssh-copy-id -p 2222 dnsdemo@127.0.0.1
   ```

5. 首次登录后确认资源与系统版本：

   ```bash
   nproc                  # 4
   free -h                # 约 16 GiB
   lsb_release -ds        # Ubuntu 24.04.x LTS
   uname -r
   ```

## 3. 同步源码

在宿主机仓库根目录执行：

```bash
SSH_KEY=~/.ssh/id_ed25519 make sync
```

也可以手动指定参数：

```bash
VM_HOST=127.0.0.1 VM_PORT=2222 VM_USER=dnsdemo \
  SSH_KEY=~/.ssh/id_ed25519 \
  bash scripts/sync_to_vm.sh /opt/dns-mas-demo
```

`sync_to_vm.sh` 使用 `tar | ssh` 传输，自动排除 `.git`、`.venv`、`__pycache__`、`config/keys.local.yaml`、`scripts/vm/`、`var/log|state|evidence|reports` 与 `.pytest_cache`。

## 4. 首次初始化

在 VM 内执行：

```bash
cd /opt/dns-mas-demo
sudo bash scripts/setup_vm.sh
```

脚本共 9 步：

| 步骤 | 内容 |
|------|------|
| 1 | 设置时区 `Asia/Shanghai` |
| 2 | 自动探测 APT 镜像（阿里云 → 清华 → 官方），替换 `ubuntu.sources` 前备份 |
| 3 | `apt-get update` |
| 4 | 安装构建工具、Python、内核头文件、BCC/eBPF、Unbound、DNS 工具、protobuf 等 |
| 5 | 停用系统 `unbound.service`，设置 `net.ipv4.ip_unprivileged_port_start=53` |
| 6 | 向 `/etc/hosts` 写入 `127.0.0.x` 节点名 |
| 7 | 为 `dnsdemo` 配置免密 sudo（仅限隔离的 Demo VM） |
| 8 | 创建 `var/` 运行目录、`venv --system-site-packages`、安装依赖、生成 protobuf 代码 |
| 9 | 环境自检（BTF、bpftool、BCC、Unbound、dig、protoc、venv、非特权 53 端口） |

关键点：

- 第 7 步会写入 `/etc/sudoers.d/90-dnsdemo`，仅适用于一次性演示 VM；不要在共享或生产主机上直接运行。
- venv 使用 `--system-site-packages`，以便复用系统包 `python3-bpfcc`。
- `linux-headers-$(uname -r)` 必须与当前内核完全一致；若安装期间内核升级，先重启再重跑脚本。
- protobuf 代码生成命令：`protoc -I proto --python_out=src/proto proto/agent.proto`，产物 `src/proto/agent_pb2.py` 不提交仓库。

## 5. 生成本地密钥

仓库不包含任何预共享密钥。首次运行前在 VM 内执行：

```bash
make keys
# 等价于 .venv/bin/python scripts/gen_demo_keys.py
```

脚本会生成 `config/keys.local.yaml`，权限尽量设置为 `0600`。该文件已被 `.gitignore` 忽略，不得提交或外传。需要重新生成时使用：

```bash
.venv/bin/python scripts/gen_demo_keys.py --force
```

重新生成后必须重启全部组件，否则新旧进程的密钥不一致。

## 6. 启动与验证

```bash
cd /opt/dns-mas-demo
make demo          # 自动检查密钥/protobuf，启动组件并等待看板就绪
make status        # 查看各组件 PID/端口/健康
make reset         # 停止、清理运行态、重启，等待完整就绪（约 100–120s）
```

就绪判据（`reset_demo.sh` 内置）：递归在线、5 个调度器存活、9 个探针、loadgen 运行中且 `uptime_s ≥ 90`、10s 窗口可用率 ≥ 0.99。

手工验证项：

| 检查 | 命令 | 期望 |
|------|------|------|
| 看板健康 | `curl -s http://127.0.0.1:8080/health` | `latest_ms` 非零 |
| 状态快照 | `curl -s http://127.0.0.1:8080/api/state` | 9 探针、5 调度器、当前根 public |
| 递归解析 | `dig @127.0.0.21 example.com +short` | 返回模拟根应答 |
| 根服务 | `dig @127.0.0.10 . SOA +short` | 有 SOA 应答 |
| 端口监听 | `ss -lunp \| grep -E ':(53\|18030\|18060\|18070)'` | 对应回环地址监听 |
| eBPF | 日志中 collector 模式 | `ebpf` 或回退 `userspace` |

## 7. 网络与端口规划

| 组件 | 地址 | 端口 |
|------|------|------|
| 模拟根 public/self/union/intl | 127.0.0.10–13 | DNS 53；控制 18010–18013 |
| 递归服务 | 127.0.0.21 | DNS 53；HTTP 18020 |
| 采集器 | 127.0.0.21 | HTTP 18060 |
| 探针 API | 127.0.0.31 | HTTP 18030 |
| 探针实例 | 127.0.0.31–39 | 查询源地址（同进程） |
| 调度器 | 127.0.0.41–45 | UDP 19041–19045；HTTP 18081–18085 |
| 负载生成 | 127.0.0.51 | HTTP 18070 |
| 看板 | 0.0.0.0 | 8080（NAT 转发到宿主机） |
| Unbound（可选） | 127.0.0.22 | DNS 53 |

`127.0.0.0/8` 在 Linux 上可直接绑定，无需 `ip addr add`。宿主机只转发 22 与 8080，其余端口仅在 VM 内可见。

## 8. 常见问题

| 现象 | 原因 | 处理 |
|------|------|------|
| 8 vCPU 下出现 soft lockup / 调度抖动 | 高并发定时器与 BLAS 线程在虚拟化环境过度并行 | 固定 4 vCPU；BLAS 单线程；探针错峰 |
| 无法绑定 53 端口 | 非 root 用户默认不能监听 <1024 端口 | `net.ipv4.ip_unprivileged_port_start=53` |
| 53 端口冲突 | 系统 Unbound 服务占用 | `systemctl disable --now unbound.service` |
| `import bcc` 失败 | venv 内 pip 安装 BCC 不可靠 | venv 使用 `--system-site-packages`，依赖系统 `python3-bpfcc` |
| BCC 编译失败 | 内核头文件与运行内核不一致 | 安装 `linux-headers-$(uname -r)`；内核升级后重启再重跑 setup |
| `agent_pb2` 缺失 | 生成文件不提交仓库 | 执行 `make proto` 或重跑 `scripts/setup_vm.sh` |
| 看板 8080 被占用 | 宿主机或 VM 内其他进程 | 释放端口或修改 `config/nodes.yaml` 的 `dashboard.port` |
| 启动报密钥文件缺失 | 未生成本地密钥 | 执行 `make keys`，或设置 `DNSMAS_KEYS_FILE` |

## 9. 安全提醒

- 本项目是受控仿真环境，不要将 VM 的 53/8080 端口暴露到公网。
- 免密 sudo、固定回环地址与演示密钥仅适用于一次性演示 VM。
- `config/keys.local.yaml`、`scripts/vm/`、运行日志与存证不作为源码分发。
