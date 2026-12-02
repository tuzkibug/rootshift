#!/usr/bin/env bash
# 收集演示报告与存证：可选先跑全量场景，再把报告、存证与日志打包。
# 用法：
#   bash scripts/collect_report.sh              仅打包当前已有产物
#   bash scripts/collect_report.sh --run-all    先跑 S0～S10，再打包

set -euo pipefail

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DEMO_ROOT"

PY="$DEMO_ROOT/.venv/bin/python"
[[ -x "$PY" ]] || PY="python3"
RUN_ALL=0
if [[ "${1:-}" == "--run-all" ]]; then
  RUN_ALL=1
  shift
fi

if [[ "$RUN_ALL" -eq 1 ]]; then
  echo "[INFO] 运行 S0～S10 全量场景"
  "$PY" -m scenarios.runner --all "$@"
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
ARTIFACT_DIR="$DEMO_ROOT/var/artifacts"
mkdir -p "$ARTIFACT_DIR" var/reports var/evidence var/log
ARCHIVE="$ARTIFACT_DIR/demo-evidence-$STAMP.tar.gz"

echo "[INFO] 打包报告、存证与日志"
tar -czf "$ARCHIVE" -C "$DEMO_ROOT" var/reports var/evidence var/log 2>/dev/null || true

echo "[ OK ] 归档：$ARCHIVE"
if compgen -G "var/reports/*.html" >/dev/null; then
  echo "最新报告：$(ls -t var/reports/*.html | head -n 1)"
fi
