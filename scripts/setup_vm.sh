#!/usr/bin/env bash
# DNS 多智能体根服务监测 Demo —— VM 基础环境初始化脚本
# 适用系统：Ubuntu Server 24.04 LTS
# 用法：sudo bash scripts/setup_vm.sh
# 说明：脚本可重复执行，已完成的步骤会自动跳过。

set -euo pipefail

DEMO_USER="${DEMO_USER:-dnsdemo}"
DEMO_ROOT="${DEMO_ROOT:-/opt/dns-mas-demo}"
APT_MIRROR="${APT_MIRROR:-auto}"   # auto / https://mirrors.aliyun.com/ubuntu / 其他
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }
die()   { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "请使用 sudo 运行：sudo bash scripts/setup_vm.sh"
id "$DEMO_USER" >/dev/null 2>&1 || die "用户 $DEMO_USER 不存在"

info "1/9 设置时区为 Asia/Shanghai"
timedatectl set-timezone Asia/Shanghai

info "2/9 选择并配置 APT 镜像"
if [[ "$APT_MIRROR" == "auto" ]]; then
  for m in "https://mirrors.aliyun.com/ubuntu" \
           "https://mirrors.tuna.tsinghua.edu.cn/ubuntu" \
           "http://archive.ubuntu.com/ubuntu"; do
    if curl -fsI --max-time 6 "${m}/dists/noble/Release" >/dev/null 2>&1; then
      APT_MIRROR="$m"
      break
    fi
  done
fi
[[ "$APT_MIRROR" != "auto" ]] || die "找不到可用的 APT 镜像源"

SOURCES="/etc/apt/sources.list.d/ubuntu.sources"
if [[ -f "$SOURCES" ]]; then
  if ! grep -q "^URIs: ${APT_MIRROR}/$" "$SOURCES"; then
    cp -a "$SOURCES" "${SOURCES}.bak.$(date +%Y%m%d%H%M%S)"
    sed -i -E "s#https?://(archive|security)\.ubuntu\.com/ubuntu/?#${APT_MIRROR}/#g" "$SOURCES"
  fi
else
  warn "未找到 $SOURCES，跳过镜像替换"
fi
ok "APT 镜像：$APT_MIRROR"

info "3/9 更新 APT 索引"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y

info "4/9 安装系统依赖（BCC / eBPF / Unbound / 工具链）"
# linux-headers 必须与当前内核完全一致；若内核刚升级，需要先重启
KERNEL="$(uname -r)"
PACKAGES=(
  build-essential git curl wget jq unzip ca-certificates rsync
  python3 python3-venv python3-pip python3-dev
  "linux-headers-${KERNEL}" libelf-dev libbpf-dev clang llvm bpftool
  bpfcc-tools python3-bpfcc
  unbound unbound-anchor
  dnsutils tcpdump iproute2 nftables psmisc sysstat htop
  protobuf-compiler
)
apt-get install -y --no-install-recommends "${PACKAGES[@]}" || {
  warn "部分软件包安装失败，尝试逐项安装以定位问题"
  for p in "${PACKAGES[@]}"; do
    apt-get install -y --no-install-recommends "$p" || warn "安装失败：$p"
  done
}

info "5/9 关闭系统 Unbound 服务并允许非特权绑定 53 端口"
systemctl disable --now unbound.service >/dev/null 2>&1 || true
systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
cat > /etc/sysctl.d/99-dns-mas-demo.conf <<'EOF'
# Demo 允许 dnsdemo 用户以非 root 身份监听 127.0.0.22:53
net.ipv4.ip_unprivileged_port_start=53
EOF
sysctl --system >/dev/null
ok "unbound.service 已停用；ip_unprivileged_port_start=53"

info "6/9 配置 /etc/hosts（127.0.0.x 节点名）"
HOSTS_MARKER="# dns-mas-demo begin"
if ! grep -qF "$HOSTS_MARKER" /etc/hosts; then
  cat >> /etc/hosts <<'EOF'

# dns-mas-demo begin
127.0.0.10 root-public
127.0.0.11 root-self
127.0.0.12 root-union
127.0.0.13 root-intl
127.0.0.21 rec-agent
127.0.0.22 unbound
127.0.0.31 probe-1
127.0.0.32 probe-2
127.0.0.33 probe-3
127.0.0.34 probe-4
127.0.0.35 probe-5
127.0.0.36 probe-6
127.0.0.37 probe-7
127.0.0.38 probe-8
127.0.0.39 probe-9
127.0.0.41 sched-1
127.0.0.42 sched-2
127.0.0.43 sched-3
127.0.0.44 sched-4
127.0.0.45 sched-5
127.0.0.51 loadgen
# dns-mas-demo end
EOF
  ok "已写入 /etc/hosts"
else
  ok "/etc/hosts 已配置，跳过"
fi

info "7/9 配置 dnsdemo 免密 sudo（仅 Demo VM）"
SUDOERS_FILE="/etc/sudoers.d/90-${DEMO_USER}"
if [[ ! -f "$SUDOERS_FILE" ]]; then
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$DEMO_USER" > "$SUDOERS_FILE"
  chmod 0440 "$SUDOERS_FILE"
  visudo -cf "$SUDOERS_FILE" >/dev/null || die "sudoers 语法校验失败"
fi
ok "免密 sudo 已配置"

info "8/9 创建运行目录与 Python 虚拟环境"
install -d -o "$DEMO_USER" -g "$DEMO_USER" \
  "$DEMO_ROOT" "$DEMO_ROOT/var" "$DEMO_ROOT/var/log" \
  "$DEMO_ROOT/var/state" "$DEMO_ROOT/var/evidence" "$DEMO_ROOT/var/reports" \
  "$DEMO_ROOT/var/unbound"

if [[ ! -x "$DEMO_ROOT/.venv/bin/python" ]]; then
  python3 -m venv --system-site-packages "$DEMO_ROOT/.venv"
  chown -R "$DEMO_USER:$DEMO_USER" "$DEMO_ROOT/.venv"
fi
ok "虚拟环境：$DEMO_ROOT/.venv（已启用 system-site-packages 以复用 BCC）"

# 若仓库已同步，则直接安装 Python 依赖
REQ=""
for candidate in "$DEMO_ROOT/requirements.txt" "$REPO_DIR/requirements.txt"; do
  [[ -f "$candidate" ]] && REQ="$candidate" && break
done
if [[ -n "$REQ" ]]; then
  info "安装 Python 依赖：$REQ"
  "$DEMO_ROOT/.venv/bin/pip" install --upgrade pip
  "$DEMO_ROOT/.venv/bin/pip" install -r "$REQ"
else
  warn "未找到 requirements.txt，跳过 Python 依赖安装（同步代码后重跑本脚本即可）"
fi

# 生成 protobuf Python 代码（代码同步后执行；失败时脚本结束前会给出提示）
if [[ -f "$DEMO_ROOT/proto/agent.proto" ]]; then
  info "生成 protobuf Python 代码"
  (cd "$DEMO_ROOT" && protoc -I proto --python_out=src/proto proto/agent.proto)
  chown "$DEMO_USER:$DEMO_USER" "$DEMO_ROOT/src/proto/agent_pb2.py" 2>/dev/null || true
else
  warn "未找到 proto/agent.proto，跳过 protoc 生成"
fi

info "9/9 环境自检"
fail=0

check() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else warn "$name 未通过"; fail=1; fi
}

check "BTF 文件存在" test -f /sys/kernel/btf/vmlinux
check "bpftool 可用" bpftool version
check "BCC 可导入" python3 -c 'import bcc; print(bcc.__version__)'
check "Unbound 可执行" unbound -V
check "Unbound 配置语法" unbound-checkconf "$DEMO_ROOT/config/unbound.conf"
check "dig 可用" dig -v
check "protoc 可用" protoc --version
check "venv Python 可用" "$DEMO_ROOT/.venv/bin/python" -V
check "非特权 53 端口" bash -c '[[ "$(sysctl -n net.ipv4.ip_unprivileged_port_start)" == "53" ]]'
if [[ -f "$DEMO_ROOT/src/proto/agent_pb2.py" ]]; then
  check "protobuf 模块可导入" bash -c "cd '$DEMO_ROOT' && '$DEMO_ROOT/.venv/bin/python' -c 'from src.proto import agent_pb2'"
fi

echo
info "端口 53 监听情况（应只有 127.0.0.53:53，来自 systemd-resolved）"
ss -lunp 2>/dev/null | grep -E ':53\s' || echo "  （当前无 53 端口监听）"

echo
if [[ $fail -eq 0 ]]; then
  ok "M0 基础环境准备完成"
  echo "下一步：将仓库同步到 $DEMO_ROOT 后，运行 scripts/setup_vm.sh 完成 Python 依赖安装。"
else
  warn "存在未通过的检查项，请查看上方输出。"
  exit 2
fi
