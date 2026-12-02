# 第三方组件说明

RootShift 以 Apache License 2.0 发布。以下第三方组件随仓库分发或由用户单独安装。

## 随仓库分发的组件

| 组件 | 版本 | 许可证 | 位置 |
|------|------|--------|------|
| Apache ECharts | 5.6.0 | Apache License 2.0 | `third_party/echarts.min.js` |

`third_party/echarts.min.js` 保留了上游文件头部的 Apache License 2.0 声明。ECharts 项目主页：<https://echarts.apache.org/>。

## 由用户单独安装的 Python 依赖

`requirements.txt` 中的依赖不会随仓库打包，而是由 `pip` 在本地安装。它们各自遵循上游许可证，使用前请查阅对应项目的许可证与 NOTICE 文件。直接依赖包括：

- dnspython
- dnslib
- protobuf
- cryptography
- fastapi
- uvicorn
- numpy
- PyYAML
- httpx
- pytest
- pytest-asyncio
- rich

BCC/eBPF、Unbound、protobuf-compiler 等系统组件由操作系统包管理器安装，不属于本仓库分发内容。
