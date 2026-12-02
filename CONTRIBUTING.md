# 贡献指南

感谢你考虑为 RootShift 做贡献。提交前请确认你同意以 [Apache License 2.0](LICENSE) 授权你的贡献。

## 开发环境

- Linux（推荐 Ubuntu 24.04），Python 3.12
- 安装依赖：

  ```bash
  python3 -m venv --system-site-packages .venv
  .venv/bin/pip install -r requirements.txt
  .venv/bin/python scripts/gen_demo_keys.py
  make proto
  ```

- 运行单元测试：

  ```bash
  make test
  ```

- 运行完整场景需要可用的回环网络与 53 端口权限，参见 [VM 搭建指南](docs/VM搭建指南.md)。

## 提交前检查

1. 不提交任何密钥、密码、SSH 私钥、运行日志、存证或内部文档。
2. `config/keys.local.yaml`、`var/`、`src/proto/agent_pb2.py` 已被 `.gitignore` 忽略，不要强制加入。
3. 新增或修改算法时，补充对应单元测试；涉及场景断言时，说明预期与实测值。
4. 保持现有指标口径、事件 ID 与安全边界不被无意改变。
5. 文档与代码注释使用中文；代码标识符保持英文。

## Pull Request

- 描述改动目的、影响范围与验证方式；
- 附上 `make test` 结果；如运行了场景，附上场景报告路径或关键断言；
- 一次 PR 尽量只解决一个主题；
- 不要在 PR 中粘贴真实密钥、内网地址或未公开材料。

## 问题反馈

提交 Issue 时请说明版本、运行环境、复现步骤与期望行为。安全问题请按 [SECURITY.md](SECURITY.md) 私密报告。
