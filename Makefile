# RootShift 快捷入口（默认在 VM 的 /opt/dns-mas-demo 下执行）
SHELL := /bin/bash
PY ?= .venv/bin/python
PROFILE ?= demo
PROTO_PY := src/proto/agent_pb2.py

.PHONY: help setup sync proto keys start stop restart reset status demo test accept report report-all clean

help:
	@echo "make setup      初始化 VM 依赖（需 sudo）"
	@echo "make sync       从开发机同步源码到 VM（在开发机执行）"
	@echo "make proto      生成 protobuf Python 代码（需 protoc）"
	@echo "make keys       生成本地演示密钥 config/keys.local.yaml"
	@echo "make start      启动全部组件"
	@echo "make stop       停止全部组件"
	@echo "make reset      重置到干净基线并等待就绪"
	@echo "make status     查看组件状态"
	@echo "make demo       启动并等待看板"
	@echo "make test       运行单元测试"
	@echo "make accept     运行 S0～S10 验收场景"
	@echo "make report     打包当前报告/存证/日志"
	@echo "make report-all 先跑全量场景再打包"

setup:
	sudo bash scripts/setup_vm.sh

sync:
	bash scripts/sync_to_vm.sh

$(PROTO_PY): proto/agent.proto
	protoc -I proto --python_out=src/proto proto/agent.proto

proto: $(PROTO_PY)

keys:
	$(PY) scripts/gen_demo_keys.py

start: keys proto
	$(PY) -m src.orchestrator start --profile $(PROFILE)

stop:
	bash scripts/stop_demo.sh $(PROFILE)

restart: keys proto
	$(PY) -m src.orchestrator restart --profile $(PROFILE)

reset: keys proto
	bash scripts/reset_demo.sh $(PROFILE)

status:
	$(PY) -m src.orchestrator status --profile $(PROFILE)

demo: keys proto
	bash scripts/run_demo.sh $(PROFILE)

test: proto
	$(PY) -m pytest -q

accept: keys proto
	$(PY) -m scenarios.runner --all --profile $(PROFILE)

report:
	bash scripts/collect_report.sh

report-all:
	bash scripts/collect_report.sh --run-all --profile $(PROFILE)

clean:
	rm -rf var/log/* var/state/* var/evidence/* var/run/*.pid
