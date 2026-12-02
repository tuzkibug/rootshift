"""进程运行时调优。

演示在单 VM 上运行十余个 Python 进程，DNS 高 QPS 路径每秒创建大量短命
对象。默认 GC 阈值会让分代回收频繁扫描整个堆，产生数十到数百毫秒的
事件循环停顿，表现为周期性单秒可用率跌落。这里在服务启动完成后冻结
启动期对象，并放宽分代阈值，把回收开销移出关键路径。
"""

from __future__ import annotations

import gc


def tune_gc() -> None:
    """冻结启动期对象并放宽 GC 阈值；不改变业务语义。"""
    gc.collect()
    gc.freeze()
    # (gen0 分配阈值, gen1 触发倍数, gen2 触发倍数)：降低全堆扫描频率。
    gc.set_threshold(50_000, 30, 30)


__all__ = ["tune_gc"]
