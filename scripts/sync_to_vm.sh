#!/usr/bin/env bash
# 将本地工作区源码同步到 Demo VM（Linux / macOS / Git Bash 均可运行）
# 用法：SSH_KEY=~/.ssh/id_ed25519 bash scripts/sync_to_vm.sh [目标目录]
# 默认：dnsdemo@localhost:2222:/opt/dns-mas-demo
#
# 安全说明：仓库不包含任何 SSH 私钥。SSH_KEY 未设置时使用 ssh-agent
# 或 ~/.ssh/config 中的默认身份；首次连接采用 accept-new 记录主机指纹。

set -euo pipefail

VM_HOST="${VM_HOST:-localhost}"
VM_PORT="${VM_PORT:-2222}"
VM_USER="${VM_USER:-dnsdemo}"
REMOTE_DIR="${1:-/opt/dns-mas-demo}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

SSH_OPTS=(-p "$VM_PORT" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR)
if [[ -n "${SSH_KEY:-}" ]]; then
  [[ -f "$SSH_KEY" ]] || { echo "SSH 私钥不存在：$SSH_KEY" >&2; exit 1; }
  SSH_OPTS+=(-i "$SSH_KEY")
fi

echo "[1/3] 创建远端目录 $REMOTE_DIR"
ssh "${SSH_OPTS[@]}" "${VM_USER}@${VM_HOST}" "mkdir -p '$REMOTE_DIR'"

echo "[2/3] 打包并同步源码"
cd "$REPO_DIR"
tar -czf - \
  --exclude='.git' \
  --exclude='.venv' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='config/keys.*.yaml' \
  --exclude='scripts/vm' \
  --exclude='*.docx' \
  --exclude='approved' \
  --exclude='var/log/*' \
  --exclude='var/state/*' \
  --exclude='var/evidence/*' \
  --exclude='var/reports/*' \
  --exclude='.pytest_cache' \
  . | ssh "${SSH_OPTS[@]}" "${VM_USER}@${VM_HOST}" "tar -xzf - -C '$REMOTE_DIR'"

echo "[3/3] 同步完成"
ssh "${SSH_OPTS[@]}" "${VM_USER}@${VM_HOST}" "cd '$REMOTE_DIR' && find . -maxdepth 2 -type f | wc -l | xargs echo '远端文件数:'"
