/* DNS 根服务多智能体演示看板。
 *
 * 数据路径：SSE /api/stream（1s）为主，失败后自动降级为 /api/state 轮询。
 * 图表只使用一个 Y 轴；切换权重与逐秒成功率拆成上下两张小图。
 */
(() => {
  "use strict";

  // 已通过 dataviz 校验的深色分类 / 状态色。文字始终使用文本色，不穿数据色。
  const C = Object.freeze({
    surface: "#1a1a19",
    surface2: "#222220",
    text: "#f0efec",
    secondary: "#c3c2b7",
    muted: "#898781",
    grid: "#2c2c2a",
    axis: "#383835",
    border: "rgba(255,255,255,0.10)",
    blue: "#3987e5",
    orange: "#d95926",
    aqua: "#199e70",
    yellow: "#c98500",
    good: "#0ca30c",
    warning: "#fab219",
    serious: "#ec835a",
    critical: "#d03b3b",
  });

  const ROOT_KEYS = ["public", "self", "union", "intl"];
  const ROOT_COLORS = {
    public: C.blue,
    self: C.orange,
    union: C.aqua,
    intl: C.yellow,
  };
  const ROOT_NAMES = {
    public: "R_public",
    self: "R_self",
    union: "R_union",
    intl: "R_intl",
  };
  const ROOT_TYPES = {
    public: "公共根",
    self: "自建根",
    union: "联盟根",
    intl: "国际根",
  };
  const ROOT_SHORT = {
    public: "公有",
    self: "自建",
    union: "联盟",
    intl: "国际",
  };
  const LEVEL_NAMES = ["正常", "Ⅰ级-关注", "Ⅱ级-警告", "Ⅲ级-高危"];
  const SWITCH_NAMES = {
    0: "待触发",
    1: "准备中",
    2: "切换中",
    3: "已切换",
    4: "已回滚",
    5: "冷却中",
  };
  const FAULT_NAMES = {
    0: "—",
    1: "可用率下降",
    2: "答案不一致",
    3: "时延升高",
    4: "发布延迟",
    5: "综合健康下降",
  };
  const COLLECTOR_MODES = {
    ebpf: "eBPF",
    userspace: "用户态抓包",
    reference: "参考模式",
    unavailable: "不可用",
  };
  const ACTION_KINDS = {
    fault: "故障",
    recover: "恢复",
    switch: "切换",
    decision: "决策",
    preheat: "预热",
    tamper: "存证",
    poison: "联邦",
    malicious: "告警",
    loadgen: "负载",
  };
  const FED_EXCLUDE_REASONS = {
    untrusted: "信誉过低剔除",
    no_samples: "无样本剔除",
    shape_mismatch: "维度不符剔除",
  };
  const POISON_PROBE_ID = 19; // probe-9 的 num_id；UI 上仍显示 probe-9
  const PARAM_META = {
    probe_interval_s: ["探针采样周期", "s", "探针向根发起探测的间隔"],
    window_s: ["健康统计窗口", "s", "成功率与 P95 的滑动窗口"],
    sigma_cycles: ["σ 统计周期数", "周期", "EWMA 最近周期数；标准 30 / 演示 10"],
    switch_duration_s: ["Sigmoid 切换时长", "s", "W(t) 从 0 到 1 的总时长"],
    switch_t0_s: ["Sigmoid 中点 t₀", "s", "权重达到 50% 的时间点"],
    switch_k: ["Sigmoid 斜率 k", "", "数值越大切换越陡"],
    min_samples_per_second: ["逐秒最少样本", "条", "低于该值不触发回滚判据"],
    recovery_hold_s: ["回切确认保持", "s", "原根恢复健康后需持续的时间"],
    cooldown_s: ["切换冷却", "s", "冷却期内拒绝新的主动切换"],
    preheat_top_n: ["预热 Top N", "条", "切换前预取的域名数量"],
    preheat_qps: ["预热速率", "QPS", "预热周期内的查询速率"],
    federated_round_s: ["联邦聚合周期", "s", "FedAvg 最长等待时间"],
  };

  const dom = {};
  const charts = { health: null, weights: null, seconds: null };
  let latest = null;
  let history = [];
  let lastMsgAt = 0;
  let sse = null;
  let sseErrors = 0;
  let pollingTimer = null;
  let rootOptionsFilled = false;
  let rootTouched = false;
  let paramsCache = null;
  let toastTimer = null;
  let parseWarned = false;
  let resizeRaf = 0;

  document.addEventListener("DOMContentLoaded", init);

  async function init() {
    cacheDom();
    if (!dom.rootCards) return;
    initCharts();
    bindControls();
    updateClock();
    window.setInterval(updateClock, 1000);
    window.setInterval(updateLive, 1000);
    renderAll();
    await boot();
  }

  function cacheDom() {
    dom.statusChip = document.getElementById("statusChip");
    dom.statusText = document.getElementById("statusText");
    dom.statusDetail = document.getElementById("statusDetail");
    dom.profile = document.getElementById("profile");
    dom.currentRoot = document.getElementById("currentRoot");
    dom.clock = document.getElementById("clock");
    dom.rootSelect = document.getElementById("rootSelect");
    dom.faultSelect = document.getElementById("faultSelect");
    dom.faultBtn = document.getElementById("faultBtn");
    dom.recoverBtn = document.getElementById("recoverBtn");
    dom.s1Btn = document.getElementById("s1Btn");
    dom.switchBtn = document.getElementById("switchBtn");
    dom.preheatBtn = document.getElementById("preheatBtn");
    dom.tamperBtn = document.getElementById("tamperBtn");
    dom.poisonBtn = document.getElementById("poisonBtn");
    dom.maliciousBtn = document.getElementById("maliciousBtn");
    dom.paramsBtn = document.getElementById("paramsBtn");
    dom.loadgenBtn = document.getElementById("loadgenBtn");
    dom.liveFlag = document.getElementById("liveFlag");
    dom.liveText = document.getElementById("liveText");
    dom.rootCards = document.getElementById("rootCards");
    dom.healthChart = document.getElementById("healthChart");
    dom.healthMeta = document.getElementById("healthMeta");
    dom.healthTable = document.getElementById("healthTable");
    dom.switchMeta = document.getElementById("switchMeta");
    dom.switchTable = document.getElementById("switchTable");
    dom.decisionMeta = document.getElementById("decisionMeta");
    dom.decisionSummary = document.getElementById("decisionSummary");
    dom.decisionTable = document.getElementById("decisionTable");
    dom.recursiveMeta = document.getElementById("recursiveMeta");
    dom.kpiGrid = document.getElementById("kpiGrid");
    dom.collectorCompare = document.getElementById("collectorCompare");
    dom.preheatBlock = document.getElementById("preheatBlock");
    dom.topology = document.getElementById("topology");
    dom.topologyMeta = document.getElementById("topologyMeta");
    dom.evidenceMeta = document.getElementById("evidenceMeta");
    dom.evidenceAlert = document.getElementById("evidenceAlert");
    dom.evidenceTable = document.getElementById("evidenceTable");
    dom.fedMeta = document.getElementById("fedMeta");
    dom.fedAccuracy = document.getElementById("fedAccuracy");
    dom.fedDelta = document.getElementById("fedDelta");
    dom.fedRound = document.getElementById("fedRound");
    dom.fedParticipants = document.getElementById("fedParticipants");
    dom.fedPending = document.getElementById("fedPending");
    dom.fedTable = document.getElementById("fedTable");
    dom.eventsMeta = document.getElementById("eventsMeta");
    dom.eventList = document.getElementById("eventList");
    dom.footerHealth = document.getElementById("footerHealth");
    dom.paramsDialog = document.getElementById("paramsDialog");
    dom.paramsClose = document.getElementById("paramsClose");
    dom.paramsTable = document.getElementById("paramsTable");
    dom.toast = document.getElementById("toast");
    dom.chartWeights = document.querySelector(".chart-weights");
    dom.chartSeconds = document.querySelector(".chart-seconds");
  }

  // ------------------------------------------------------------------ 图表初始化
  function initCharts() {
    if (!window.echarts) {
      for (const el of [dom.healthChart, dom.chartWeights, dom.chartSeconds]) {
        if (el) el.innerHTML = '<div class="chart-empty">ECharts 未加载</div>';
      }
      return;
    }
    const base = { renderer: "canvas" };
    charts.health = dom.healthChart
      ? window.echarts.init(dom.healthChart, null, base)
      : null;
    charts.weights = dom.chartWeights
      ? window.echarts.init(dom.chartWeights, null, base)
      : null;
    charts.seconds = dom.chartSeconds
      ? window.echarts.init(dom.chartSeconds, null, base)
      : null;

    const resize = () => {
      window.cancelAnimationFrame(resizeRaf);
      resizeRaf = window.requestAnimationFrame(() => {
        Object.values(charts).forEach((chart) => chart && chart.resize());
      });
    };
    if (window.ResizeObserver) {
      const observer = new ResizeObserver(resize);
      [dom.healthChart, dom.chartWeights, dom.chartSeconds].forEach((el) => {
        if (el) observer.observe(el);
      });
    } else {
      window.addEventListener("resize", resize);
    }
  }

  function tooltipBase() {
    return {
      confine: true,
      backgroundColor: C.surface2,
      borderColor: C.border,
      borderWidth: 1,
      padding: [7, 9],
      textStyle: { color: C.text, fontSize: 11, fontFamily: fontFamily() },
      axisPointer: {
        type: "line",
        lineStyle: { color: C.axis, width: 1, type: "solid" },
      },
      extraCssText: "box-shadow: 0 8px 24px rgba(0,0,0,.45); border-radius: 7px;",
    };
  }

  function fontFamily() {
    return 'system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif';
  }

  function legendBase(data) {
    return {
      data,
      top: 0,
      left: 0,
      itemWidth: 10,
      itemHeight: 3,
      itemGap: 12,
      icon: "roundRect",
      textStyle: { color: C.secondary, fontSize: 9, fontFamily: fontFamily() },
      selectedMode: true,
    };
  }

  function emptyGraphic(show, text) {
    return [
      {
        id: "empty-hint",
        type: "text",
        left: "center",
        top: "middle",
        silent: true,
        invisible: !show,
        style: {
          text,
          fill: C.muted,
          fontSize: 10,
          fontFamily: fontFamily(),
          textAlign: "center",
        },
      },
    ];
  }

  function timeAxis() {
    return {
      type: "time",
      boundaryGap: false,
      axisLine: { lineStyle: { color: C.axis, width: 1 } },
      axisTick: { show: false },
      axisLabel: {
        color: C.muted,
        fontSize: 9,
        hideOverlap: true,
        formatter: (value) => hhmmss(value),
      },
      splitLine: { show: false },
      axisPointer: { lineStyle: { color: C.axis, width: 1, type: "solid" } },
    };
  }

  function valueAxis(interval, formatter) {
    return {
      type: "value",
      min: 0,
      max: 1,
      interval,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: {
        color: C.muted,
        fontSize: 9,
        formatter: formatter || ((value) => `${Math.round(value * 100)}%`),
      },
      splitLine: { show: true, lineStyle: { color: C.grid, width: 1, type: "solid" } },
    };
  }

  function renderHealthChart() {
    if (!charts.health) return;
    const points = history
      .filter((p) => p && p.ts_ms)
      .slice(-900)
      .sort((a, b) => a.ts_ms - b.ts_ms);

    const health = [];
    const baseline = [];
    const bandLow = [];
    const bandDelta = [];
    for (const p of points) {
      const ts = Number(p.ts_ms);
      const h = numberOrNull(p.health);
      const b = numberOrNull(p.baseline);
      const s = numberOrNull(p.sigma);
      health.push([ts, h]);
      baseline.push([ts, b]);
      if (b !== null && s !== null) {
        const lo = clamp01(b - 2 * s);
        const hi = clamp01(b + 2 * s);
        bandLow.push([ts, lo]);
        bandDelta.push([ts, Math.max(0, hi - lo)]);
      } else {
        bandLow.push([ts, null]);
        bandDelta.push([ts, null]);
      }
    }
    const hasData = health.some((item) => item[1] !== null);

    charts.health.setOption(
      {
        animation: false,
        textStyle: { fontFamily: fontFamily() },
        grid: { left: 4, right: 62, top: 24, bottom: 18, containLabel: true },
        legend: legendBase(["融合健康", "EWMA 基线"]),
        tooltip: {
          ...tooltipBase(),
          formatter(params) {
            const fused = params.find((p) => p.seriesName === "融合健康");
            const point = fused ? points[fused.dataIndex] : null;
            if (!point) return "";
            const h = numberOrNull(point.health);
            const b = numberOrNull(point.baseline);
            const s = numberOrNull(point.sigma);
            const rows = [];
            for (const item of params) {
              if (item.seriesName === "融合健康") {
                rows.push(row(item.marker, "融合健康", score(h)));
              } else if (item.seriesName === "EWMA 基线") {
                rows.push(row(item.marker, "EWMA 基线", score(b)));
              }
            }
            let extra = "";
            if (s !== null && b !== null) {
              extra += `<div style="margin-top:4px;color:${C.muted};font-size:10px">±2σ 包络 ${score(Math.max(0, b - 2 * s))} – ${score(Math.min(1, b + 2 * s))}</div>`;
              if (h !== null) {
                const sigma = s > 0 ? (h - b) / s : 0;
                extra += `<div style="color:${C.muted};font-size:10px">偏差 ${signed(sigma, 1)}σ</div>`;
              }
            }
            return tooltipTitle(hhmmss(point.ts_ms)) + rows.join("") + extra;
          },
        },
        xAxis: timeAxis(),
        yAxis: valueAxis(0.25),
        graphic: emptyGraphic(!hasData, "等待健康采样"),
        series: [
          {
            name: "健康区间下界",
            type: "line",
            data: bandLow,
            stack: "health-band",
            symbol: "none",
            silent: true,
            tooltip: { show: false },
            lineStyle: { opacity: 0 },
            areaStyle: { opacity: 0 },
            z: 1,
          },
          {
            name: "±2σ 包络",
            type: "line",
            data: bandDelta,
            stack: "health-band",
            symbol: "none",
            silent: true,
            tooltip: { show: false },
            lineStyle: { opacity: 0 },
            areaStyle: { color: "rgba(57,135,229,0.10)" },
            z: 1,
          },
          {
            name: "EWMA 基线",
            type: "line",
            data: baseline,
            symbol: "none",
            connectNulls: false,
            lineStyle: { color: C.muted, width: 2, type: "solid" },
            itemStyle: { color: C.muted },
            endLabel: {
              show: true,
              formatter: "基线",
              color: C.secondary,
              fontSize: 9,
              distance: 3,
              fontFamily: fontFamily(),
            },
            labelLayout: { moveOverlap: "shiftY" },
            clip: false,
            z: 2,
          },
          {
            name: "融合健康",
            type: "line",
            data: health,
            symbol: "none",
            connectNulls: false,
            lineStyle: { color: C.blue, width: 2, type: "solid" },
            itemStyle: { color: C.blue },
            endLabel: {
              show: true,
              formatter: "融合健康",
              color: C.secondary,
              fontSize: 9,
              distance: 3,
              fontFamily: fontFamily(),
            },
            labelLayout: { moveOverlap: "shiftY" },
            clip: false,
            z: 3,
          },
        ],
      },
      { notMerge: false },
    );

    const judge = latest?.recursive?.judge || {};
    const h = numberOrNull(judge.fused_health);
    const b = numberOrNull(judge.baseline);
    const s = numberOrNull(judge.sigma);
    if (h === null) {
      dom.healthMeta.textContent = "等待采样";
    } else {
      const sigma = s && s > 0 && b !== null ? (h - b) / s : null;
      dom.healthMeta.textContent = `${score(h)} · 基线 ${score(b)} · ${sigma === null ? "σ —" : `${signed(sigma, 1)}σ`}`;
    }

    renderHealthTable(points);
  }

  function renderHealthTable(points) {
    const rows = points.slice(-10).reverse();
    if (!rows.length) {
      dom.healthTable.innerHTML = emptyTable(6, "暂无健康采样");
      return;
    }
    dom.healthTable.innerHTML = `
      <thead><tr><th>时间</th><th class="num">健康</th><th class="num">基线</th><th class="num">σ</th><th class="num">偏差</th><th>等级</th></tr></thead>
      <tbody>${rows
        .map((p) => {
          const h = numberOrNull(p.health);
          const b = numberOrNull(p.baseline);
          const s = numberOrNull(p.sigma);
          const sigma = h !== null && b !== null && s && s > 0 ? (h - b) / s : null;
          return `<tr>
            <td>${hhmmss(p.ts_ms)}</td>
            <td class="num">${score(h)}</td>
            <td class="num">${score(b)}</td>
            <td class="num">${s === null ? "—" : s.toFixed(4)}</td>
            <td class="num">${sigma === null ? "—" : `${signed(sigma, 2)}σ`}</td>
            <td>${levelName(p.level)}</td>
          </tr>`;
        })
        .join("")}</tbody>`;
  }

  function currentSwitchRows(sw, active) {
    if (active && Array.isArray(sw.per_second) && sw.per_second.length) {
      return sw.per_second;
    }
    if (Array.isArray(sw.per_second) && sw.per_second.length) {
      return sw.per_second;
    }
    if (Array.isArray(sw.last_result?.per_second) && sw.last_result.per_second.length) {
      return sw.last_result.per_second;
    }
    return [];
  }

  function renderSwitchCharts() {
    const rec = latest?.recursive || {};
    const sw = rec.switch || {};
    const active = Number(sw.state) === 2;
    const rows = currentSwitchRows(sw, active);
    const duration = Math.max(1, Number(sw.duration_s) || 30);
    const t0 = Number(sw.t0_s) || duration / 2;
    const k = Number(sw.k) || 0.3;
    const hasSwitch = active || Boolean(sw.last_result) || rows.length > 0;

    if (charts.weights) {
      const original = [];
      const target = [];
      for (let i = 0; i <= 120; i += 1) {
        const t = (duration * i) / 120;
        if (hasSwitch) {
          const w = sigmoidWeight(t, duration, t0, k);
          original.push([t, 1 - w]);
          target.push([t, w]);
        } else {
          original.push([t, 1]);
          target.push([t, 0]);
        }
      }
      const elapsed = active ? clamp(Number(sw.elapsed_s) || 0, 0, duration) : 0;
      const currentW = sigmoidWeight(elapsed, duration, t0, k);
      charts.weights.setOption(
        {
          animation: false,
          textStyle: { fontFamily: fontFamily() },
          grid: { left: 4, right: 52, top: 20, bottom: 18, containLabel: true },
          legend: legendBase(["原根 W₀", "目标 W₁"]),
          tooltip: {
            ...tooltipBase(),
            formatter(params) {
              const t = Number(params[0]?.value?.[0] ?? 0);
              const lines = params
                .filter((p) => p.seriesName === "原根 W₀" || p.seriesName === "目标 W₁")
                .map((p) => row(p.marker, p.seriesName, pct(p.value?.[1], 1)))
                .join("");
              return (
                `<div style="color:${C.muted};font-size:10px;margin-bottom:3px">t = ${t.toFixed(1)} s</div>` +
                lines +
                (active
                  ? `<div style="color:${C.muted};font-size:10px;margin-top:3px">当前 W₁ = ${pct(currentW, 1)}</div>`
                  : "")
              );
            },
          },
          xAxis: {
            type: "value",
            min: 0,
            max: duration,
            splitNumber: 3,
            axisLine: { lineStyle: { color: C.axis, width: 1 } },
            axisTick: { show: false },
            axisLabel: {
              color: C.muted,
              fontSize: 9,
              formatter: (v) => `${Math.round(v)}s`,
            },
            splitLine: { show: false },
          },
          yAxis: valueAxis(0.5),
          graphic: emptyGraphic(false, ""),
          series: [
            {
              name: "原根 W₀",
              type: "line",
              data: original,
              symbol: "none",
              lineStyle: { color: C.blue, width: 2, type: "solid" },
              itemStyle: { color: C.blue },
              endLabel: {
                show: true,
                formatter: "原根",
                color: C.secondary,
                fontSize: 9,
                distance: 3,
                fontFamily: fontFamily(),
              },
              labelLayout: { moveOverlap: "shiftY" },
              clip: false,
              z: 2,
            },
            {
              name: "目标 W₁",
              type: "line",
              data: target,
              symbol: "none",
              lineStyle: { color: C.orange, width: 2, type: "solid" },
              itemStyle: { color: C.orange },
              endLabel: {
                show: true,
                formatter: "目标",
                color: C.secondary,
                fontSize: 9,
                distance: 3,
                fontFamily: fontFamily(),
              },
              labelLayout: { moveOverlap: "shiftY" },
              clip: false,
              z: 2,
            },
            {
              name: "当前时刻",
              type: "scatter",
              data: active ? [[elapsed, currentW]] : [],
              symbolSize: 9,
              itemStyle: { color: C.orange, borderColor: C.surface, borderWidth: 2 },
              tooltip: { show: false },
              silent: true,
              z: 5,
            },
          ],
        },
        { notMerge: false },
      );
    }

    if (charts.seconds) {
      const target = rows.map((r) => [Number(r.t_s) || 0, numberOrNull(r.availability)]);
      const overall = rows.map((r) => [
        Number(r.t_s) || 0,
        numberOrNull(r.overall_availability),
      ]);
      const threshold = Number(sw.success_threshold) || 0.95;
      const rowByT = new Map(rows.map((r) => [Number(r.t_s) || 0, r]));
      charts.seconds.setOption(
        {
          animation: false,
          textStyle: { fontFamily: fontFamily() },
          grid: { left: 4, right: 52, top: 20, bottom: 18, containLabel: true },
          legend: legendBase(["整体成功率", "目标根成功率"]),
          tooltip: {
            ...tooltipBase(),
            formatter(params) {
              const t = Number(params[0]?.value?.[0] ?? 0);
              const r = rowByT.get(t);
              const lines = params
                .filter(
                  (p) =>
                    p.seriesName === "整体成功率" || p.seriesName === "目标根成功率",
                )
                .map((p) => {
                  const count =
                    p.seriesName === "目标根成功率" ? r?.total : r?.overall_total;
                  return row(
                    p.marker,
                    p.seriesName,
                    `${pct(p.value?.[1], 1)}${count === undefined ? "" : ` · n=${count}`}`,
                  );
                })
                .join("");
              return (
                `<div style="color:${C.muted};font-size:10px;margin-bottom:3px">t = ${t} s</div>` +
                lines +
                `<div style="color:${C.muted};font-size:10px;margin-top:3px">回滚阈值 ${pct(threshold, 0)} · 仅统计目标根查询</div>`
              );
            },
          },
          xAxis: {
            type: "value",
            min: 0,
            max: duration,
            splitNumber: 3,
            axisLine: { lineStyle: { color: C.axis, width: 1 } },
            axisTick: { show: false },
            axisLabel: {
              color: C.muted,
              fontSize: 9,
              formatter: (v) => `${Math.round(v)}s`,
            },
            splitLine: { show: false },
          },
          yAxis: valueAxis(0.5),
          graphic: emptyGraphic(!rows.length, "切换期间每 1s 采样"),
          series: [
            {
              name: "整体成功率",
              type: "line",
              data: overall,
              symbol: "none",
              connectNulls: false,
              lineStyle: { color: C.blue, width: 2, type: "solid" },
              itemStyle: { color: C.blue },
              endLabel: {
                show: true,
                formatter: "整体",
                color: C.secondary,
                fontSize: 9,
                distance: 3,
                fontFamily: fontFamily(),
              },
              labelLayout: { moveOverlap: "shiftY" },
              clip: false,
              z: 3,
            },
            {
              name: "目标根成功率",
              type: "line",
              data: target,
              symbol: "none",
              connectNulls: false,
              lineStyle: { color: C.orange, width: 2, type: "solid" },
              itemStyle: { color: C.orange },
              endLabel: {
                show: true,
                formatter: "目标根",
                color: C.secondary,
                fontSize: 9,
                distance: 3,
                fontFamily: fontFamily(),
              },
              labelLayout: { moveOverlap: "shiftY" },
              clip: false,
              z: 2,
              markLine: {
                silent: true,
                symbol: "none",
                lineStyle: { color: C.warning, type: "dashed", width: 1 },
                label: {
                  show: true,
                  position: "insideEndTop",
                  formatter: `回滚阈值 ${pct(threshold, 0)}`,
                  color: C.muted,
                  fontSize: 9,
                  fontFamily: fontFamily(),
                },
                data: [{ yAxis: threshold }],
              },
            },
          ],
        },
        { notMerge: false },
      );
    }

    const state = Number(sw.state) || 0;
    let meta = "";
    if (state === 2) {
      meta = `切换中 · t=${fmtNum(sw.elapsed_s, 1)}/${duration}s · W₁=${pct(sw.weights?.target, 0)}`;
    } else if (sw.last_result) {
      const result = sw.last_result;
      meta = `${SWITCH_NAMES[Number(result.state)] || "已结束"} · ${fmtNum(result.elapsed_s, 1)}s · 成功 ${pct(result.success, 1)}`;
    } else {
      meta = `${SWITCH_NAMES[state] || "待触发"} · k=${k} / t₀=${t0}s · 阈值 ${pct(sw.success_threshold || 0.95, 0)}`;
    }
    dom.switchMeta.textContent = meta;
    renderSwitchTable(rows);
  }

  function renderSwitchTable(rows) {
    const items = rows.slice(-20);
    if (!items.length) {
      dom.switchTable.innerHTML = emptyTable(6, "切换期间逐秒记录");
      return;
    }
    dom.switchTable.innerHTML = `
      <thead><tr><th>时间</th><th class="num">t</th><th class="num">目标成功率</th><th class="num">样本</th><th class="num">整体成功率</th><th class="num">W(t)</th></tr></thead>
      <tbody>${items
        .map(
          (r) => `<tr>
            <td>${r.second ? hhmmss(r.second * 1000) : "—"}</td>
            <td class="num">${fmtNum(r.t_s, 0)}s</td>
            <td class="num">${pct(r.availability, 1)}</td>
            <td class="num">${fmtNum(r.total, 0)}</td>
            <td class="num">${pct(r.overall_availability, 1)}</td>
            <td class="num">${pct(r.weight, 1)}</td>
          </tr>`,
        )
        .join("")}</tbody>`;
  }

  // ------------------------------------------------------------------ 根卡片
  function rootDefs() {
    const map = new Map((latest?.roots || []).map((item) => [item.key, item]));
    return ROOT_KEYS.map(
      (key) =>
        map.get(key) || {
          key,
          name: ROOT_NAMES[key],
          type: "",
          cred: null,
          health: null,
          avail: null,
          p95_ms: null,
          load: 0,
          delay_pub_s: null,
          level: 0,
          fault_type: 0,
          probes: 0,
          regions: 0,
          faults: {},
          active: false,
          target: false,
        },
    );
  }

  function renderRoots() {
    const roots = rootDefs();
    const rec = latest?.recursive || {};
    const sw = rec.switch || {};
    const currentKey = rec.current_root || latest?.status?.current_root;
    const switching = Number(sw.state) === 2;
    const valuesByRoot = {};

    dom.rootCards.innerHTML = roots
      .map((root) => {
        const health = numberOrNull(root.health);
        const level = Number(root.level) || 0;
        const active = root.key === currentKey;
        const target = switching && root.key === sw.target_root;
        const faulty = level >= 3 || (health !== null && health < 0.6);
        const cls = [
          "root-card",
          active ? "current" : "",
          target ? "target" : "",
          faulty ? "faulty" : "",
        ]
          .filter(Boolean)
          .join(" ");
        const color = ROOT_COLORS[root.key] || C.muted;
        const meterLevel =
          health === null ? "critical" : health < 0.6 ? "critical" : health < 0.85 ? "warning" : "good";
        const width = health === null ? 0 : clamp(health, 0, 1) * 100;
        const faultText = faultSummary(root.faults);
        const statusText = faultText
          ? `注入：${faultText}`
          : level > 0
            ? `探针判定：${FAULT_NAMES[Number(root.fault_type)] || "异常"}`
            : "无故障注入";
        const sparkValues = history
          .slice(-60)
          .map((p) => numberOrNull(p.roots?.[root.key]?.health));
        valuesByRoot[root.key] = health;

        return `<article class="${cls}" data-root="${esc(root.key)}" aria-label="${esc(root.name)} 健康卡">
          <div class="root-head">
            <span class="root-swatch" style="background:${color}" aria-hidden="true"></span>
            <span class="root-name" title="${esc(root.name)}">${esc(root.name || ROOT_NAMES[root.key])}</span>
            <span class="root-badges">
              ${active ? '<span class="badge current">当前</span>' : ""}
              ${target ? '<span class="badge target">切换目标</span>' : ""}
            </span>
            <span class="root-type">${esc(ROOT_TYPES[root.key] || root.type || "")}</span>
          </div>
          <div class="root-body">
            <div>
              <div class="root-health">${health === null ? "—" : formatHealth(health)}</div>
              <div class="root-health-sub">${esc(levelName(level))} · ${root.probes || 0} 探针 / ${root.regions || 0} 区域</div>
              <div class="meter ${meterLevel === "good" ? "" : meterLevel}" role="img" aria-label="健康 ${health === null ? "未知" : formatHealth(health)}">
                <span style="width:${width.toFixed(1)}%"></span>
              </div>
              ${sparkline(sparkValues, color)}
            </div>
            <div class="root-metrics">
              <div><span>可用率</span><span>${pct(root.avail, 1)}</span></div>
              <div><span>P95</span><span>${ms(root.p95_ms)}</span></div>
              <div><span title="CPU 与带宽负载取较大值">负载</span><span>${pct(root.load, 0)}</span></div>
              <div><span title="根区发布延迟">发布</span><span>${fmtNum(root.delay_pub_s, 1)}s</span></div>
            </div>
          </div>
          <div class="root-fault ${faultText || level > 0 ? "active" : ""}" title="${esc(statusText)}">${esc(statusText)}</div>
        </article>`;
      })
      .join("");

    updateRootSelect(roots, currentKey);
  }

  function updateRootSelect(roots, currentKey) {
    if (!dom.rootSelect) return;
    if (!rootOptionsFilled) {
      dom.rootSelect.innerHTML = roots
        .map(
          (root) =>
            `<option value="${esc(root.key)}">${esc(root.name || ROOT_NAMES[root.key])} · ${esc(ROOT_TYPES[root.key] || root.type || "")}</option>`,
        )
        .join("");
      rootOptionsFilled = true;
    }
    if (!rootTouched && currentKey) dom.rootSelect.value = currentKey;
  }

  function sparkline(values, color) {
    const valid = values.filter((v) => v !== null);
    if (valid.length < 2) {
      return `<svg class="spark" viewBox="0 0 100 18" preserveAspectRatio="none" aria-hidden="true"></svg>`;
    }
    const min = Math.min(...valid);
    const max = Math.max(...valid);
    const span = Math.max(0.01, max - min);
    let d = "";
    let drawing = false;
    values.forEach((value, index) => {
      if (value === null) {
        drawing = false;
        return;
      }
      const x = (index / Math.max(1, values.length - 1)) * 100;
      const y = 15 - ((value - min) / span) * 12;
      d += `${drawing ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)} `;
      drawing = true;
    });
    return `<svg class="spark" viewBox="0 0 100 18" preserveAspectRatio="none" aria-hidden="true">
      <path d="${d}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"></path>
    </svg>`;
  }

  function faultSummary(faults) {
    if (!faults || typeof faults !== "object") return "";
    const parts = [];
    const drop = Number(faults.drop_prob) || 0;
    const servfail = Number(faults.servfail_prob) || 0;
    const delay = Number(faults.delay_ms) || 0;
    const delayBySrc = faults.delay_by_src || {};
    const cpu = Number(faults.cpu_load) || 0;
    const bandwidth = Number(faults.bandwidth_load) || 0;
    const base = Number(faults.base_load) || 0.15;
    if (drop > 0) parts.push(`丢包 ${pct(drop, 0)}`);
    if (servfail > 0) parts.push(`SERVFAIL ${pct(servfail, 0)}`);
    if (delay > 0) parts.push(`时延 +${fmtNum(delay, 0)}ms`);
    if (Object.keys(delayBySrc).length) parts.push(`定向时延 +${fmtNum(Object.values(delayBySrc)[0], 0)}ms`);
    if ((faults.corrupt_tlds || []).length || (faults.corrupt_records || []).length) {
      const tlds = (faults.corrupt_tlds || []).join(",");
      parts.push(tlds ? `记录篡改 ${tlds}` : "记录篡改");
    }
    if (faults.serial_mode === "stall") parts.push("SOA 停滞");
    if (cpu > base + 0.12 || bandwidth > base + 0.12) {
      parts.push(`负载 ${pct(Math.max(cpu, bandwidth), 0)}`);
    }
    return parts.slice(0, 2).join(" · ");
  }

  // ------------------------------------------------------------------ 决策 / 递归
  function renderDecision() {
    const rec = latest?.recursive || {};
    const decision = rec.last_decision || rec.decision?.last || {};
    const trusted = latest?.trusted || {};
    const sourceCandidates =
      Array.isArray(decision.candidates) && decision.candidates.length
        ? decision.candidates
        : trusted.candidates || [];
    const candidates = sourceCandidates.slice().sort((a, b) => (b.score || 0) - (a.score || 0));
    const currentKey = rec.current_root || latest?.status?.current_root;
    const targetKey = decision.target || rec.switch?.target_root;
    const roots = rootDefs();
    const byId = new Map(roots.map((r) => [r.num_id, r]));
    const byKey = new Map(roots.map((r) => [r.key, r]));

    const alive = latest?.schedulers?.alive || 0;
    const total = latest?.schedulers?.total || 0;
    const degraded = Boolean(decision.degraded || trusted.degraded);
    dom.decisionMeta.textContent = `候选 ${candidates.length} · 调度器 ${alive}/${total}${degraded ? " · 降级" : ""}`;

    const targetRoot = targetKey ? byKey.get(targetKey) : null;
    const targetText = targetKey
      ? `${rootName(targetKey)}${targetRoot?.num_id ? ` (${targetRoot.num_id})` : ""}`
      : "—";
    const summaryItems = [
      `<span>目标 <b>${esc(targetText)}</b></span>`,
      `<span>来源 <b>${esc(sourceLabel(decision.source))}</b></span>`,
      `<span>耗时 <b>${decision.request_ms === undefined ? "—" : `${fmtNum(decision.request_ms, 1)}ms`}</b></span>`,
      `<span>降级 <b>${degraded ? "是" : "否"}</b></span>`,
    ];
    if (decision.event_id) {
      summaryItems.push(`<span>事件 <b class="mono">${esc(shortHash(String(decision.event_id_hex || decision.event_id)))}</b></span>`);
    }
    dom.decisionSummary.innerHTML = summaryItems.join("");

    if (!candidates.length) {
      dom.decisionTable.innerHTML = emptyTable(6, "等待调度器候选摘要");
      return;
    }
    dom.decisionTable.innerHTML = `
      <thead><tr><th>根</th><th class="num">评分</th><th class="num">P95</th><th class="num">负载</th><th class="num">可用</th><th class="num">Cred</th></tr></thead>
      <tbody>${candidates
        .map((item) => {
          const root = byId.get(Number(item.root_id)) || byKey.get(item.key);
          const key = item.key || root?.key;
          const color = ROOT_COLORS[key] || C.muted;
          const name = root?.name || item.key || `R#${item.root_id}`;
          const selected = key === targetKey;
          const isCurrent = key === currentKey;
          const normTitle = `归一化：时延 ${fmtNum(item.norm_latency, 3)} · 负载 ${fmtNum(item.norm_load, 3)} · 可用 ${fmtNum(item.norm_avail, 3)}`;
          return `<tr class="${selected ? "selected-row" : ""}" title="${esc(normTitle)}">
            <td>
              <span class="dot" style="background:${color}"></span>${esc(name)}
              ${selected ? '<span class="badge target">首选</span>' : ""}
              ${isCurrent ? '<span class="badge current">当前</span>' : ""}
            </td>
            <td class="num"><b>${fmtNum(item.score, 4)}</b></td>
            <td class="num">${fmtNum(item.latency_ms, 1)}ms</td>
            <td class="num">${pct(item.load, 0)}</td>
            <td class="num">${pct(item.avail, 1)}</td>
            <td class="num">${fmtNum(item.cred, 2)}</td>
          </tr>`;
        })
        .join("")}</tbody>`;
  }

  function sourceLabel(source) {
    if (!source) return "—";
    if (String(source).startsWith("scheduler:")) return String(source).replace("scheduler:", "调度器 ");
    if (source === "cache") return "调度器缓存";
    if (source === "local") return "本地测量";
    return String(source);
  }

  function renderRecursive() {
    const rec = latest?.recursive || {};
    const judge = rec.judge || {};
    const passive = rec.passive || {};
    const cache = rec.cache || {};
    const preheat = rec.preheat || {};
    const verifier = rec.verifier || {};
    const collector = latest?.collector || {};
    const loadgen = latest?.loadgen || {};
    const currentKey = rec.current_root || latest?.status?.current_root;
    const model = rec.model || {};

    const kpis = [
      {
        label: "用户侧成功率",
        value: pct(passive.success, 1),
        detail: `P95 ${ms(passive.p95_ms)} · ${fmtNum(passive.qps, 0)} QPS`,
        title: "通过递归智能体的真实用户查询成功率",
      },
      {
        label: "递归健康",
        value: score(judge.health_rec),
        detail: `主动校验失败 ${pct(judge.fail_verify ?? verifier.fail_verify, 1)} · ${fmtNum(verifier.checks, 0)} 次`,
        title: "0.6×Success + 0.3×(1−Fail_Verify) + 0.1×Norm_Latency",
      },
      {
        label: "根侧健康",
        value: score(judge.root_health),
        detail: `当前 ${rootName(currentKey)} · 探针中位数`,
        title: "调度器聚合的当前根多探针健康中位数",
      },
      {
        label: "缓存命中",
        value: pct(cache.recent_hit_rate, 1),
        detail: `预热就绪 ${pct(preheat.readiness, 1)} · ${fmtNum(preheat.completed_cycles, 0)} 周期`,
        title: "最近 10s 缓存命中率；预热就绪度用于切换前置条件",
      },
    ];
    dom.kpiGrid.innerHTML = kpis
      .map(
        (item) => `<div class="kpi" title="${esc(item.title)}">
          <div class="stat-label">${esc(item.label)}</div>
          <div class="stat-value small">${esc(item.value)}</div>
          <div class="stat-delta">${esc(item.detail)}</div>
        </div>`,
      )
      .join("");

    const modelText =
      Number(model.round) > 0
        ? `模型 R${fmtNum(model.round, 0)} · 置信 ${pct(model.confidence, 0)}`
        : "全局模型待下发";
    dom.recursiveMeta.textContent = `${modelText} · 负载 ${fmtNum(loadgen.qps, 0)}/${fmtNum(loadgen.qps_target, 0)} QPS`;

    const mode = COLLECTOR_MODES[collector.mode] || collector.mode || "未知";
    const overall = collector.overall || {};
    if (!collector.online) {
      dom.collectorCompare.innerHTML = "<b>采集器</b> 离线，等待 /snapshot";
    } else {
      const lines = [
        `<b>采集器</b> ${esc(mode)} · 可用 ${pct(overall.availability, 2)} · ${fmtNum(overall.qps, 0)} pps · P95 ${ms(overall.p95_ms)}`,
      ];
      const cmp = collector.comparison;
      if (cmp) {
        lines.push(
          `对照应用层 ${pct(cmp.app_availability, 2)}：可用率误差 ${fmtNum(cmp.availability_error_pct, 2)}pp · P95 误差 ${fmtNum(cmp.p95_error_pct, 1)}%`,
        );
      } else {
        lines.push(
          collector.mode === "reference"
            ? "抓包不可用，使用递归侧参考数据，不参与误差对照"
            : "对照样本不足或参考接口不可用",
        );
      }
      if (collector.capture_error) {
        lines.push(`抓包提示：${esc(String(collector.capture_error).slice(0, 72))}`);
      }
      dom.collectorCompare.innerHTML = lines.join("<br>");
    }

    dom.preheatBlock.innerHTML = `<b>预热</b> ${pct(preheat.readiness, 1)} ${preheat.ready ? "已就绪" : "未达阈值"} · Top ${fmtNum(preheat.top_n, 0)} @ ${fmtNum(preheat.qps, 0)} QPS · 周期 ${fmtNum(preheat.completed_cycles, 0)}/${fmtNum(preheat.cycle, 0)}`;
  }

  // ------------------------------------------------------------------ 拓扑
  function renderTopology() {
    const roots = rootDefs();
    const rec = latest?.recursive || {};
    const currentKey = rec.current_root || latest?.status?.current_root;
    const switching = Number(rec.switch?.state) === 2;
    const targetKey = switching ? rec.switch?.target_root : null;
    const rootColor = (root) => rootStatusColor(root);
    const rootNodeY = { public: 38, self: 76, union: 114, intl: 152 };
    const recX = 286;
    const recY = 95;

    const links = roots
      .map((root) => {
        const y = rootNodeY[root.key] || 95;
        const isCurrent = root.key === currentKey;
        const isTarget = root.key === targetKey;
        const color = isCurrent ? C.blue : isTarget ? C.orange : C.axis;
        const dash = isTarget ? ' stroke-dasharray="4 3"' : "";
        return `<path d="M${recX + 12} ${recY} C318 ${recY}, 326 ${y}, 346 ${y}" fill="none" stroke="${color}" stroke-width="${isCurrent || isTarget ? 1.6 : 1}" opacity="${isCurrent || isTarget ? 0.9 : 0.45}"${dash}></path>`;
      })
      .join("");

    const rootNodes = roots
      .map((root) => {
        const y = rootNodeY[root.key] || 95;
        const isCurrent = root.key === currentKey;
        const isTarget = root.key === targetKey;
        const fill = rootColor(root);
        const ring = isCurrent
          ? `<circle cx="354" cy="${y}" r="9" fill="none" stroke="${C.blue}" stroke-width="2"></circle>`
          : isTarget
            ? `<circle cx="354" cy="${y}" r="10" fill="none" stroke="${C.orange}" stroke-width="1.5" stroke-dasharray="3 2"></circle>`
            : "";
        return `<g>
          <title>${esc(root.name || ROOT_NAMES[root.key])} · ${esc(levelName(root.level))} · 健康 ${esc(root.health === null ? "未知" : score(root.health))}</title>
          ${ring}
          <circle cx="354" cy="${y}" r="5" fill="${fill}" stroke="${C.surface}" stroke-width="2"></circle>
          <text x="346" y="${y + 3}" text-anchor="end" font-size="8.5" fill="${C.secondary}" font-family="${fontFamily()}">${esc(ROOT_SHORT[root.key] || root.key)}</text>
        </g>`;
      })
      .join("");

    const schedItems = latest?.schedulers?.items || [];
    const schedY = [38, 67, 94, 121, 148];
    const schedNodes = schedItems
      .slice(0, 5)
      .map((item, index) => {
        const y = schedY[index] || 38 + index * 28;
        const fill = item.alive ? C.good : C.muted;
        return `<g>
          <title>${esc(item.key)} · ${item.alive ? "在线" : "离线"} · 对端 ${fmtNum(item.peers, 0)} · 探针 ${fmtNum(item.probes, 0)}</title>
          <circle cx="190" cy="${y}" r="4.5" fill="${fill}" stroke="${C.surface}" stroke-width="2"></circle>
          <text x="200" y="${y + 3}" font-size="8" fill="${item.alive ? C.secondary : C.muted}" font-family="${fontFamily()}">S${index + 1}</text>
        </g>`;
      })
      .join("");

    const probeItems = latest?.probes?.items || [];
    const probeCells = [];
    for (let row = 0; row < 3; row += 1) {
      for (let col = 0; col < 3; col += 1) {
        const index = row * 3 + col;
        const item = probeItems[index];
        const x = 26 + col * 16;
        const y = 55 + row * 40;
        const fill = !item
          ? C.muted
          : Number(item.roots) > 0
            ? C.good
            : C.warning;
        const title = item
          ? `${item.key || `probe-${index + 1}`} · ${item.region || "区域未知"} · 观测 ${item.roots || 0} 根`
          : `probe-${index + 1} · 无状态`;
        probeCells.push(`<g>
          <title>${esc(title)}</title>
          <circle cx="${x}" cy="${y}" r="4" fill="${fill}" stroke="${C.surface}" stroke-width="1.5"></circle>
        </g>`);
      }
    }

    const probeLinks = [55, 95, 135]
      .map(
        (y, index) =>
          `<path d="M50 ${y} C104 ${y}, 122 ${72 + index * 14}, 180 ${72 + index * 14}" fill="none" stroke="${C.axis}" stroke-width="1" opacity="0.5"></path>`,
      )
      .join("");

    const recFill = rec.online ? C.good : C.muted;
    dom.topology.innerHTML = `<svg viewBox="0 0 400 185" role="img" aria-label="多智能体拓扑：9 个探针、5 个调度器、1 个递归智能体与 4 个根">
      <text x="14" y="18" font-size="8" fill="${C.muted}" font-family="${fontFamily()}">探针 ×${fmtNum(latest?.probes?.count, 0)}</text>
      <text x="188" y="18" font-size="8" fill="${C.muted}" font-family="${fontFamily()}">调度器 ×${fmtNum(schedItems.length, 0)}</text>
      <text x="270" y="18" font-size="8" fill="${C.muted}" font-family="${fontFamily()}">递归</text>
      <text x="340" y="18" font-size="8" fill="${C.muted}" font-family="${fontFamily()}">根 ×4</text>
      ${probeLinks}
      ${probeCells.join("")}
      <path d="M236 94 L274 94" fill="none" stroke="${C.axis}" stroke-width="1" stroke-dasharray="3 3" opacity="0.8"></path>
      <text x="244" y="88" font-size="7" fill="${C.muted}" font-family="${fontFamily()}">决策</text>
      ${schedNodes}
      <circle cx="${recX}" cy="${recY}" r="12" fill="${recFill}" stroke="${C.surface}" stroke-width="3"></circle>
      <circle cx="${recX}" cy="${recY}" r="16" fill="none" stroke="${C.blue}" stroke-width="1" opacity="0.7"></circle>
      <text x="${recX}" y="${recY + 3}" text-anchor="middle" font-size="7.5" fill="${C.surface}" font-family="${fontFamily()}" font-weight="600">REC</text>
      ${links}
      ${rootNodes}
    </svg>`;

    dom.topologyMeta.textContent = `探针 ${fmtNum(latest?.probes?.count, 0)}/9 · 调度器 ${fmtNum(latest?.schedulers?.alive, 0)}/${fmtNum(latest?.schedulers?.total, 0)} · 根 ${roots.length}/4`;
  }

  function rootStatusColor(root) {
    const health = numberOrNull(root.health);
    const level = Number(root.level) || 0;
    if (level >= 3 || (health !== null && health < 0.6)) return C.critical;
    if (level === 2) return C.serious;
    if (level === 1 || (health !== null && health < 0.8)) return C.warning;
    if (health === null && !root.probes) return C.muted;
    return C.good;
  }

  // ------------------------------------------------------------------ 存证 / 联邦 / 事件
  function renderEvidence() {
    const ev = latest?.evidence || {};
    const recEv = ev.recursive || {};
    const lastRec = recEv.last || null;
    const frozen = Array.isArray(ev.frozen) ? ev.frozen : [];
    const frozenCount = Number(ev.frozen_count) || frozen.length;
    dom.evidenceMeta.textContent = `存证根 ${fmtNum(ev.count, 0)} · 递归周期 ${fmtNum(recEv.cycles, 0)} · 冻结 ${frozenCount}`;

    let alertClass = "";
    let alertText = "";
    if (frozenCount > 0) {
      alertClass = "critical";
      alertText = `检测到 ${frozenCount} 个 Merkle 根冲突，相关 (节点, 周期) 已冻结且不可覆盖`;
    } else if (lastRec?.tampered) {
      alertClass = "warning";
      alertText = "最新递归证据文件被演示篡改，已重发同周期不同根，等待交叉比对";
    } else if (ev.count) {
      alertClass = "good";
      alertText = "证据根已送达调度器；未检测到同周期哈希冲突";
    }
    if (alertText) {
      dom.evidenceAlert.hidden = false;
      dom.evidenceAlert.className = `alert-line ${alertClass}`;
      dom.evidenceAlert.textContent = alertText;
    } else {
      dom.evidenceAlert.hidden = true;
    }

    const rows = [];
    const seen = new Set();
    for (const item of frozen.slice(-4)) {
      rows.push({
        node: `节点 ${item.node_id ?? "?"}`,
        cycle: item.cycle,
        hash: shortHash(String(item.local_root || item.new_root || item.peer_root || "")),
        fullHash: item.local_root || item.new_root || item.peer_root || "",
        records: "—",
        status: "冲突冻结",
        conflict: true,
      });
    }
    if (lastRec) {
      const hash = String(lastRec.root_hash || "");
      seen.add(`${lastRec.cycle}:${hash}`);
      rows.push({
        node: `递归 ${lastRec.node || ""}`.trim(),
        cycle: lastRec.cycle,
        hash: shortHash(hash),
        fullHash: hash,
        records: lastRec.record_count,
        status: lastRec.tampered ? "演示篡改" : "已广播",
        conflict: Boolean(lastRec.tampered),
      });
    }
    const schedLast = ev.last;
    if (schedLast) {
      const key = `${schedLast.cycle}:${schedLast.root_hash}`;
      if (!seen.has(key)) {
        rows.push({
          node: `节点 ${schedLast.node_id}`,
          cycle: schedLast.cycle,
          hash: shortHash(String(schedLast.root_hash || "")),
          fullHash: schedLast.root_hash || "",
          records: schedLast.record_count,
          status: "已接收",
          conflict: false,
        });
      }
    }
    if (!rows.length) {
      dom.evidenceTable.innerHTML = emptyTable(5, "等待首个存证周期");
      return;
    }
    dom.evidenceTable.innerHTML = `
      <thead><tr><th>节点</th><th class="num">周期</th><th>Merkle 根</th><th class="num">记录</th><th>状态</th></tr></thead>
      <tbody>${rows
        .map(
          (item) => `<tr class="${item.conflict ? "conflict-row" : ""}">
            <td>${esc(item.node)}</td>
            <td class="num">${fmtNum(item.cycle, 0)}</td>
            <td><span class="hash" title="${esc(item.fullHash)}">${esc(item.hash)}</span></td>
            <td class="num">${fmtNum(item.records, 0)}</td>
            <td>${esc(item.status)}</td>
          </tr>`,
        )
        .join("")}</tbody>`;
  }

  function renderFed() {
    const fed = latest?.fed || {};
    const validation = fed.validation || {};
    const items = Array.isArray(fed.items) ? fed.items : [];
    const pending = Array.isArray(fed.pending) ? fed.pending.length : Number(fed.pending) || 0;
    const accuracy = numberOrNull(fed.accuracy);
    dom.fedAccuracy.textContent = accuracy === null ? "—" : pct(accuracy, 1);
    dom.fedRound.textContent = fed.round ? `R${fmtNum(fed.round, 0)}` : "—";
    dom.fedParticipants.textContent = fmtNum(fed.participants, 0);
    dom.fedPending.textContent = fmtNum(pending, 0);
    dom.fedMeta.textContent = "62 维 · 4 类 · 权重 Nᵢ×Scoreᵢ";

    const equal = numberOrNull(validation.equal_weight_accuracy);
    if (accuracy !== null && equal !== null) {
      const diff = accuracy - equal;
      dom.fedDelta.textContent = `较等权 ${signedPp(diff)} · 等权 ${pct(equal, 1)}`;
      dom.fedDelta.style.color = diff >= 0 ? C.good : C.critical;
    } else {
      dom.fedDelta.textContent = "等待共享验证集结果";
      dom.fedDelta.style.color = C.secondary;
    }

    if (!items.length) {
      dom.fedTable.innerHTML = emptyTable(5, "等待首轮 FedAvg 聚合");
      return;
    }
    dom.fedTable.innerHTML = `
      <thead><tr><th>探针</th><th class="num">样本</th><th class="num">信誉</th><th class="num">准确率</th><th>聚合</th></tr></thead>
      <tbody>${items
        .map((item) => {
          const included = Boolean(item.included);
          const reason = FED_EXCLUDE_REASONS[item.reason] || item.reason || "已剔除";
          const status = included
            ? `计入 ${item.weight_ratio === undefined ? "" : pct(item.weight_ratio, 0)}`
            : reason;
          const poison = item.poisoned ? " · 投毒" : "";
          return `<tr>
            <td>probe-${esc(item.probe_id)}${item.poisoned ? ' <span class="badge">投毒</span>' : ""}</td>
            <td class="num">${fmtNum(item.samples, 0)}</td>
            <td class="num">${fmtNum(item.score, 3)}</td>
            <td class="num">${pct(item.accuracy, 1)}</td>
            <td>${esc(status)}${esc(poison)}</td>
          </tr>`;
        })
        .join("")}</tbody>`;
  }

  function renderEvents() {
    const events = (latest?.events || []).map((item) => {
      const confirmed = Boolean(item.confirmed);
      const settled = Boolean(item.settled);
      let badge;
      let level;
      if (settled && !confirmed) {
        badge = "未确认";
        level = 1;
      } else if (settled && confirmed) {
        badge = "确认结算";
        level = 3;
      } else if (confirmed) {
        badge = "已确认";
        level = 3;
      } else {
        badge = "待确认";
        level = 2;
      }
      const root = (latest?.roots || []).find(
        (candidate) => Number(candidate.num_id) === Number(item.root_id),
      );
      const regions = item.regions && typeof item.regions === "object" ? Object.keys(item.regions).length : 0;
      return {
        ts: Number(item.last_ts_ms || item.first_ts_ms) || 0,
        level,
        badge,
        title: confirmed ? "事件达成共识" : settled ? "事件未获确认" : "事件聚合中",
        target: root?.name || `根 #${item.root_id ?? "?"}`,
        meta: `${shortHash(String(item.event_id_hex || item.event_id || ""))} · ${fmtNum(item.count, 0)} 探针 · ${regions} 区域`,
        detail: `探针 ${(item.probes || []).join(", ") || "—"}`,
      };
    });

    const actions = (latest?.actions || []).map((item) => ({
      ts: Number(item.ts_ms) || 0,
      level: Number(item.level) || 0,
      badge: ACTION_KINDS[item.kind] || "动作",
      title: item.title || "看板操作",
      target: item.detail || "—",
      meta: "看板操作",
      detail: item.detail || item.title || "",
    }));

    const merged = [...events, ...actions]
      .sort((a, b) => b.ts - a.ts)
      .slice(0, 12);
    dom.eventsMeta.textContent = `共识事件与看板操作 · 最近 ${merged.length} 条`;
    if (!merged.length) {
      dom.eventList.innerHTML = '<div class="event-empty">暂无事件，等待探针上报或执行看板操作</div>';
      return;
    }
    dom.eventList.innerHTML = merged
      .map(
        (item) => `<div class="event-row" title="${esc(item.detail)}">
          <span class="event-time">${hhmmss(item.ts, true)}</span>
          <span class="level-badge level-${clampInt(item.level, 0, 3)}">${esc(item.badge)}</span>
          <span class="event-action">${esc(item.title)}</span>
          <span>${esc(item.target)}</span>
          <span>${esc(item.meta)}</span>
        </div>`,
      )
      .join("");
  }

  // ------------------------------------------------------------------ 头部 / 总渲染
  function renderHeader() {
    const status = latest?.status || {};
    const rec = latest?.recursive || {};
    const judge = rec.judge || {};
    const sw = rec.switch || {};
    const state = Number(status.switch_state ?? sw.state) || 0;
    const level = Number(status.level ?? judge.level) || 0;
    let cls = "status-good";
    if (state === 4 || level >= 3) cls = "status-critical";
    else if (level === 2) cls = "status-serious";
    else if (level === 1 || state === 2 || state === 5) cls = "status-warning";

    dom.statusChip.className = `status-chip ${cls}`;
    dom.statusText.textContent = status.label || "启动中";
    dom.profile.textContent = latest?.profile || "demo";
    const currentKey = rec.current_root || status.current_root;
    dom.currentRoot.textContent = currentKey ? rootName(currentKey) : "—";

    if (!latest) {
      dom.statusDetail.textContent = "等待看板首次聚合";
    } else if (state === 2) {
      dom.statusDetail.textContent = `${rootName(sw.original_root)} → ${rootName(sw.target_root)} · ${fmtNum(sw.elapsed_s, 1)}/${fmtNum(sw.duration_s, 0)}s · W₁=${pct(sw.weights?.target, 0)}`;
    } else {
      // fault_type=5（FAULT_HEALTH）是无单一指标异常时的占位码；等级 0 时
      // 展示“综合健康下降”会与“正常”状态矛盾，因此只在触发研判后展示。
      const fault = level > 0 ? Number(status.fault_type ?? judge.fault_type) || 0 : 0;
      const h = numberOrNull(judge.fused_health);
      const detail = fault ? FAULT_NAMES[fault] : "融合健康";
      dom.statusDetail.textContent = h === null ? detail : `${detail} ${score(h)}`;
    }

    const h = numberOrNull(judge.fused_health);
    const b = numberOrNull(judge.baseline);
    const s = numberOrNull(judge.sigma);
    if (h === null) {
      dom.footerHealth.textContent = "健康 — · 基线 —";
    } else {
      const sigma = b !== null && s && s > 0 ? (h - b) / s : null;
      dom.footerHealth.textContent = `健康 ${score(h)} · 基线 ${score(b)} · ${sigma === null ? "偏差 —" : `偏差 ${signed(sigma, 1)}σ`}`;
    }
  }

  function renderAll() {
    const tasks = [
      ["header", renderHeader],
      ["roots", renderRoots],
      ["health", renderHealthChart],
      ["switch", renderSwitchCharts],
      ["decision", renderDecision],
      ["recursive", renderRecursive],
      ["topology", renderTopology],
      ["evidence", renderEvidence],
      ["fed", renderFed],
      ["events", renderEvents],
      ["controls", syncControlLabels],
    ];
    for (const [name, fn] of tasks) {
      try {
        fn();
      } catch (error) {
        console.error(`[dashboard] 渲染 ${name} 失败`, error);
      }
    }
  }

  function syncControlLabels() {
    const fedItems = latest?.probes?.fed?.probes || [];
    const probe = fedItems.find(
      (item) => Number(item.probe_id) === POISON_PROBE_ID || item.probe === "probe-9",
    );
    if (dom.poisonBtn) {
      dom.poisonBtn.textContent = probe?.poisoned ? "取消投毒 probe-9" : "联邦投毒 probe-9";
    }
    if (dom.loadgenBtn) {
      dom.loadgenBtn.textContent = latest?.loadgen?.running ? "暂停负载" : "恢复负载";
    }
    if (dom.switchBtn) {
      const current = latest?.recursive?.current_root;
      dom.switchBtn.disabled = current === "self";
      dom.switchBtn.title = current === "self" ? "当前已在 R_self" : "向 R_self 发起手动平滑切换";
    }
  }

  function updateClock() {
    if (!dom.clock) return;
    const now = new Date();
    dom.clock.textContent = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  }

  function updateLive() {
    if (!dom.liveFlag) return;
    const now = Date.now();
    const msgAge = lastMsgAt ? now - lastMsgAt : Infinity;
    const dataAge = latest?.ts_ms ? now - latest.ts_ms : Infinity;
    const ok = msgAge < 5000 && dataAge < 8000;
    dom.liveFlag.classList.toggle("offline", !ok);
    if (dom.liveText) {
      dom.liveText.textContent = ok ? "实时" : msgAge > 5000 ? "数据中断" : "连接中";
    }
  }

  // ------------------------------------------------------------------ 数据流
  async function boot() {
    let initial = null;
    let points = [];
    const [stateResult, historyResult] = await Promise.allSettled([
      fetchJson("/api/state", 5000),
      fetchJson("/api/history?limit=1800", 8000),
    ]);
    if (stateResult.status === "fulfilled" && stateResult.value?.ts_ms) {
      initial = stateResult.value;
    }
    if (historyResult.status === "fulfilled" && Array.isArray(historyResult.value?.points)) {
      points = historyResult.value.points.filter((p) => p && p.ts_ms);
    }
    history = points.slice(-1800);
    if (initial) {
      latest = initial;
      lastMsgAt = Date.now();
      appendHistory(initial);
    }
    if (stateResult.status === "rejected" && historyResult.status === "rejected") {
      toast(`看板数据加载失败：${describeError(stateResult.reason)}`, true);
    }
    renderAll();
    connectStream();
  }

  function connectStream() {
    if (!window.EventSource) {
      startFallbackPolling();
      return;
    }
    try {
      sse = new EventSource("/api/stream");
    } catch (error) {
      startFallbackPolling();
      return;
    }
    sse.onopen = () => {
      sseErrors = 0;
      lastMsgAt = Date.now();
      updateLive();
    };
    sse.onmessage = (event) => {
      let snapshot;
      try {
        snapshot = JSON.parse(event.data);
      } catch (error) {
        if (!parseWarned) {
          parseWarned = true;
          console.warn("[dashboard] SSE 数据不是合法 JSON", error);
        }
        return;
      }
      handleSnapshot(snapshot);
    };
    sse.onerror = () => {
      sseErrors += 1;
      if (sseErrors >= 3) startFallbackPolling();
      updateLive();
    };
  }

  function startFallbackPolling() {
    if (pollingTimer) return;
    if (sse) {
      sse.close();
      sse = null;
    }
    pollingTimer = window.setInterval(async () => {
      try {
        const snapshot = await fetchJson("/api/state", 3000);
        lastMsgAt = Date.now();
        handleSnapshot(snapshot);
      } catch (error) {
        updateLive();
      }
    }, 1000);
  }

  function handleSnapshot(snapshot) {
    if (!snapshot || typeof snapshot !== "object") return;
    lastMsgAt = Date.now();
    if (latest && snapshot.ts_ms && snapshot.ts_ms === latest.ts_ms) {
      updateLive();
      return;
    }
    latest = snapshot;
    appendHistory(snapshot);
    renderAll();
    updateLive();
  }

  function appendHistory(snapshot) {
    if (!snapshot?.ts_ms) return;
    const last = history[history.length - 1];
    if (last && Number(last.ts_ms) >= Number(snapshot.ts_ms)) return;
    history.push(historyPoint(snapshot));
    if (history.length > 1800) history.splice(0, history.length - 1800);
  }

  function historyPoint(snapshot) {
    const rec = snapshot.recursive || {};
    const judge = rec.judge || {};
    const sw = rec.switch || {};
    const roots = {};
    for (const root of snapshot.roots || []) {
      roots[root.key] = { health: root.health, avail: root.avail };
    }
    return {
      ts_ms: snapshot.ts_ms,
      health: judge.fused_health ?? null,
      baseline: judge.baseline ?? null,
      sigma: judge.sigma ?? null,
      level: judge.level || 0,
      rule_level: judge.rule_level || 0,
      switch_state: sw.state || 0,
      current_root: rec.current_root || null,
      weight_target: sw.weights?.target ?? 0,
      weight_original: sw.weights?.original ?? 1,
      cache_hit: rec.cache?.recent_hit_rate ?? null,
      loadgen_availability: snapshot.loadgen?.availability ?? null,
      loadgen_p95_ms: snapshot.loadgen?.p95_ms ?? null,
      collector_availability: snapshot.collector?.overall?.availability ?? null,
      collector_mode: snapshot.collector?.mode || null,
      roots,
    };
  }

  async function fetchJson(url, timeoutMs) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs || 5000);
    try {
      const response = await fetch(url, {
        cache: "no-store",
        signal: controller.signal,
        headers: { Accept: "application/json" },
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.json();
    } finally {
      window.clearTimeout(timer);
    }
  }

  // ------------------------------------------------------------------ 控制动作
  function bindControls() {
    dom.rootSelect?.addEventListener("change", () => {
      rootTouched = true;
    });
    dom.faultBtn?.addEventListener("click", () => injectFault());
    dom.recoverBtn?.addEventListener("click", () => recoverRoot());
    dom.s1Btn?.addEventListener("click", () => injectFault("drop", currentRootKey(), 1.0, true));
    dom.switchBtn?.addEventListener("click", () => manualSwitch());
    dom.preheatBtn?.addEventListener("click", () => runPreheat());
    dom.tamperBtn?.addEventListener("click", () => tamperEvidence());
    dom.poisonBtn?.addEventListener("click", () => togglePoison());
    dom.maliciousBtn?.addEventListener("click", () => forgeAlert());
    dom.paramsBtn?.addEventListener("click", () => openParams());
    dom.paramsClose?.addEventListener("click", () => dom.paramsDialog?.close());
    dom.paramsDialog?.addEventListener("click", (event) => {
      if (event.target === dom.paramsDialog) dom.paramsDialog.close();
    });
    dom.loadgenBtn?.addEventListener("click", () => toggleLoadgen());
  }

  function currentRootKey() {
    return latest?.recursive?.current_root || latest?.status?.current_root || "public";
  }

  function selectedRoot() {
    return dom.rootSelect?.value || currentRootKey();
  }

  async function injectFault(kind, rootKey, dropProb, s1) {
    const fault = kind || dom.faultSelect?.value || "drop";
    const root = rootKey || selectedRoot();
    let body;
    if (fault === "drop") body = { prob: dropProb === undefined ? 0.6 : dropProb };
    else if (fault === "delay") body = { ms: 1500 };
    else if (fault === "servfail") body = { prob: 0.6 };
    else if (fault === "corrupt") body = { tlds: ["test"], records: ["ns", "glue"] };
    else if (fault === "serial") body = { stall: true };
    else if (fault === "load") body = { cpu: 0.98, bandwidth: 0.96 };
    else {
      toast(`未知故障类型：${fault}`, true);
      return;
    }
    const label = s1 ? "S1 断服" : `故障 ${fault}`;
    await withButton(dom.s1Btn && s1 ? dom.s1Btn : dom.faultBtn, async () => {
      try {
        await postControl(`/api/control/root/${encodeURIComponent(root)}/fault/${fault}`, body);
        toast(`${label} 已提交：${rootName(root)}`);
      } catch (error) {
        toast(`注入失败：${describeError(error)}`, true);
      }
    });
  }

  async function recoverRoot() {
    const root = selectedRoot();
    await withButton(dom.recoverBtn, async () => {
      try {
        await postControl(`/api/control/root/${encodeURIComponent(root)}/recover`);
        toast(`恢复请求已提交：${rootName(root)}`);
      } catch (error) {
        toast(`恢复失败：${describeError(error)}`, true);
      }
    });
  }

  async function manualSwitch() {
    if (currentRootKey() === "self") {
      toast("当前已在 R_self，无需切换");
      return;
    }
    await withButton(dom.switchBtn, async () => {
      try {
        await postControl("/api/control/switch", {
          target: "self",
          reason: "manual_demo",
          event_id: 0,
        });
        toast("手动切换已启动：30s Sigmoid 平滑过渡");
      } catch (error) {
        toast(`切换未开始：${describeError(error)}`, true);
      }
    });
  }

  async function runPreheat() {
    await withButton(dom.preheatBtn, async () => {
      try {
        const result = await postControl("/api/control/preheat");
        toast(`预热已启动：Top ${result?.top_n ?? "—"} @ ${result?.qps ?? "—"} QPS`);
      } catch (error) {
        toast(`预热失败：${describeError(error)}`, true);
      }
    });
  }

  async function tamperEvidence() {
    await withButton(dom.tamperBtn, async () => {
      try {
        const result = await postControl("/api/control/evidence/tamper");
        toast(`已篡改最新存证周期 ${result?.cycle ?? "—"}，观察调度器冻结`);
      } catch (error) {
        toast(`篡改失败：${describeError(error)}`, true);
      }
    });
  }

  async function togglePoison() {
    const fedItems = latest?.probes?.fed?.probes || [];
    const probe = fedItems.find(
      (item) => Number(item.probe_id) === POISON_PROBE_ID || item.probe === "probe-9",
    );
    const next = !probe?.poisoned;
    await withButton(dom.poisonBtn, async () => {
      try {
        await postControl(`/api/control/probe/${POISON_PROBE_ID}/poison`, {
          enabled: next,
        });
        toast(`probe-9 联邦投毒已${next ? "开启" : "关闭"}`);
      } catch (error) {
        toast(`投毒开关失败：${describeError(error)}`, true);
      }
    });
  }

  async function forgeAlert() {
    const root = currentRootKey();
    await withButton(dom.maliciousBtn, async () => {
      try {
        await postControl(`/api/control/probe/${POISON_PROBE_ID}/malicious`, {
          target: root,
          level: 3,
          interval_s: 0.5,
          duration_s: 20,
          bucket_s: 5,
        });
        toast(`probe-9 已开始伪造 ${rootName(root)} Ⅲ级告警（20s）`);
      } catch (error) {
        toast(`伪造告警失败：${describeError(error)}`, true);
      }
    });
  }

  async function toggleLoadgen() {
    const running = Boolean(latest?.loadgen?.running);
    await withButton(dom.loadgenBtn, async () => {
      try {
        await postControl(`/api/control/loadgen/${running ? "stop" : "start"}`, running ? undefined : {});
        toast(running ? "负载已暂停" : "负载已恢复");
      } catch (error) {
        toast(`负载控制失败：${describeError(error)}`, true);
      }
    });
  }

  async function withButton(button, task) {
    if (!button) {
      await task();
      return;
    }
    if (button.disabled) return;
    button.disabled = true;
    try {
      await task();
    } finally {
      button.disabled = false;
      syncControlLabels();
    }
  }

  async function postControl(path, body) {
    const options = { method: "POST", headers: { Accept: "application/json" } };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (!response.ok) {
      throw new Error(describeError(data) || `HTTP ${response.status}`);
    }
    return data;
  }

  function describeError(value) {
    if (value == null) return "未知错误";
    if (value instanceof Error) {
      if (value.name === "AbortError") return "请求超时";
      return value.message || String(value);
    }
    if (typeof value === "string") return value;
    const detail = value.detail ?? value;
    if (typeof detail === "string") return detail;
    if (detail && typeof detail === "object") {
      if (detail.cooldown_remaining_s !== undefined) {
        return `切换被拒绝：状态 ${detail.state || "—"}，冷却剩余 ${fmtNum(detail.cooldown_remaining_s, 1)}s`;
      }
      if (detail.started === false) return `切换未开始：${detail.state || "—"}`;
      try {
        return JSON.stringify(detail);
      } catch (error) {
        return String(detail);
      }
    }
    return String(detail);
  }

  // ------------------------------------------------------------------ 参数对照
  async function openParams() {
    if (!dom.paramsDialog) return;
    if (!paramsCache) {
      try {
        paramsCache = await fetchJson("/api/params", 4000);
      } catch (error) {
        toast(`参数加载失败：${describeError(error)}`, true);
        return;
      }
    }
    dom.paramsTable.innerHTML = paramsTableHtml(paramsCache);
    if (typeof dom.paramsDialog.showModal === "function") {
      if (!dom.paramsDialog.open) dom.paramsDialog.showModal();
    } else {
      dom.paramsDialog.setAttribute("open", "");
    }
  }

  function paramsTableHtml(data) {
    const demo = data?.demo || {};
    const standard = data?.standard || {};
    const keys = Object.keys(PARAM_META);
    return `<thead><tr><th>参数</th><th class="num">标准参数</th><th class="num">演示参数</th><th>说明</th></tr></thead>
      <tbody>${keys
        .map((key) => {
          const [label, unit, desc] = PARAM_META[key];
          return `<tr>
            <td>${esc(label)}</td>
            <td class="num">${esc(formatParam(key, standard[key], unit))}</td>
            <td class="num">${esc(formatParam(key, demo[key], unit))}</td>
            <td>${esc(desc)}</td>
          </tr>`;
        })
        .join("")}</tbody>`;
  }

  function formatParam(key, value, unit) {
    if (value === null || value === undefined || value === "") return "—";
    const numeric = Number(value);
    const formatted = Number.isFinite(numeric)
      ? Number.isInteger(numeric)
        ? String(numeric)
        : String(Number(numeric.toFixed(3)))
      : String(value);
    return unit ? `${formatted} ${unit}` : formatted;
  }

  // ------------------------------------------------------------------ 格式化工具
  function rootName(key) {
    if (!key) return "—";
    const root = (latest?.roots || []).find((item) => item.key === key);
    return root?.name || ROOT_NAMES[key] || key;
  }

  function levelName(level) {
    return LEVEL_NAMES[clampInt(Number(level) || 0, 0, 3)];
  }

  function score(value) {
    return value === null || value === undefined || !Number.isFinite(Number(value))
      ? "—"
      : Number(value).toFixed(3);
  }

  function formatHealth(value) {
    return Number(value).toFixed(3);
  }

  function pct(value, digits = 1) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
    return `${(Number(value) * 100).toFixed(digits)}%`;
  }

  function fmtNum(value, digits = 1) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
    return Number(value).toFixed(digits);
  }

  function ms(value) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
    return `${Number(value).toFixed(0)}ms`;
  }

  function signed(value, digits = 1) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
    const numeric = Number(value);
    return `${numeric >= 0 ? "+" : ""}${numeric.toFixed(digits)}`;
  }

  function signedPp(value) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
    const numeric = Number(value) * 100;
    return `${numeric >= 0 ? "+" : ""}${numeric.toFixed(1)} pp`;
  }

  function numberOrNull(value) {
    if (value === null || value === undefined || value === "") return null;
    const numeric = Number(value);
    return Number.isFinite(numeric) ? numeric : null;
  }

  function clamp(value, min, max) {
    return Math.max(min, Math.min(max, Number(value) || 0));
  }

  function clamp01(value) {
    return clamp(value, 0, 1);
  }

  function clampInt(value, min, max) {
    return Math.max(min, Math.min(max, Math.trunc(Number(value) || 0)));
  }

  function hhmmss(value, includeDate) {
    if (!value) return "—";
    const date = new Date(Number(value));
    if (Number.isNaN(date.getTime())) return "—";
    const time = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
    return includeDate ? `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${time}` : time;
  }

  function pad(value) {
    return String(value).padStart(2, "0");
  }

  function shortHash(value) {
    const text = String(value || "");
    if (!text) return "—";
    return text.length > 14 ? `${text.slice(0, 14)}…` : text;
  }

  function sigmoidWeight(t, duration, t0, k) {
    const raw = (value) => 1 / (1 + Math.exp(-k * (value - t0)));
    const r0 = raw(0);
    const r1 = raw(duration);
    if (Math.abs(r1 - r0) < 1e-12) return t >= duration / 2 ? 1 : 0;
    return clamp01((raw(clamp(t, 0, duration)) - r0) / (r1 - r0));
  }

  function row(marker, label, value) {
    return `<div style="display:flex;align-items:center;justify-content:space-between;gap:16px;line-height:1.6">
      <span style="color:${C.secondary}">${marker || ""}${esc(label)}</span>
      <span style="color:${C.text};font-weight:600;font-variant-numeric:tabular-nums">${esc(value)}</span>
    </div>`;
  }

  function tooltipTitle(text) {
    return `<div style="color:${C.muted};font-size:10px;margin-bottom:3px">${esc(text)}</div>`;
  }

  function emptyTable(columns, text) {
    return `<tbody><tr><td colspan="${columns}" class="table-empty">${esc(text)}</td></tr></tbody>`;
  }

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => {
      const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
      return map[char];
    });
  }

  function toast(message, isError) {
    if (!dom.toast) return;
    dom.toast.textContent = message;
    dom.toast.className = `toast show${isError ? " error" : ""}`;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      dom.toast.className = "toast";
    }, 3800);
  }
})();
