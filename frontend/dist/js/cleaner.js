// cleaner.js — 【分级安全清理】核心工作台模块（Phase 3 - Task 3.2）
// 完整实现经典四步交互流：
//   ① C 盘容量多段可视化仪表盘 → ② 一键并发扫描（实时滚动字节进度） → ③ 两级分类树状勾选（实时计算预计释放空间） → ④ 双模式清理与风险确认闭环

import { api } from "./api.js";
import { store, subscribeStore, updateStore } from "./state.js";
import { escapeHtml, formatBytes, openConfirmModal, showToast } from "./ui.js";

const cleanerState = {
  stage: "idle", // "idle" | "scanning" | "ready" | "cleaning" | "done"
  report: null,
  checkedSubIds: new Set(), // 精确记录选中的子项 ID（避免父子重复累计体积，并天然支持半选态）
  expandedCats: new Set(), // 展开查看子项详情的一级分类 ID
  sessionDeleteMode: null, // null 时跟随 store.config.deleteMode；用户可在清理按钮旁临时覆盖本次清理模式
  progress: {
    phase: "scan",
    currentTarget: "",
    processedItems: 0,
    totalItems: 0,
    bytesCounter: 0,
    percent: 0,
  },
  lastResult: null,
  dismAdvice: null, // { loading, cleanupRecommended, durationMs }
};

let rollingAnimFrame = null;
let displayedRollingBytes = 0;
let initialized = false;
let navigateToSettings = null;

export function initCleanerView({ onOpenSettings } = {}) {
  navigateToSettings = onOpenSettings;
  if (!initialized) {
    initialized = true;

    // 订阅后端 Wails 实时扫描/清理事件 `cleaner:progress`
    api.onEvent("cleaner:progress", (evt) => {
      if (!evt) return;
      cleanerState.progress = {
        phase: evt.phase || cleanerState.progress.phase,
        currentTarget: evt.currentTarget || "",
        processedItems: Number(evt.processedItems || 0),
        totalItems: Number(evt.totalItems || 0),
        bytesCounter: Number(evt.bytesCounter || 0),
        percent: Number(evt.percent || 0),
      };
      updateLiveProgressDOM();
    });

    // 当全局 store.drive 或 store.config 更新时同步刷新仪表盘与默认删除模式显示
    subscribeStore(() => {
      if (store.activeTab === "cleaner" && cleanerState.stage !== "scanning" && cleanerState.stage !== "cleaning") {
        updateDashboardMetricsDOM();
        updateActionFooterDOM();
      }
    });
  }

  renderCleanerWorkspace();
}

// 汇总当前勾选子项的精确字节数、安全项字节数、深度项字节数与涉及的深度分类列表
function computeSelectionSummary() {
  const report = cleanerState.report;
  if (!report || !Array.isArray(report.categories)) {
    return {
      totalBytes: 0,
      safeBytes: 0,
      deepBytes: 0,
      selectedSubIds: [],
      selectedDeepCats: [],
    };
  }

  let safeBytes = 0;
  let deepBytes = 0;
  const selectedSubIds = [];
  const deepCatMap = new Map();

  for (const cat of report.categories) {
    const isDeep = cat.tier === "deep" || String(cat.id).startsWith("deep_");
    for (const sub of cat.subItems || []) {
      if (cleanerState.checkedSubIds.has(sub.id)) {
        selectedSubIds.push(sub.id);
        const sz = Number(sub.sizeBytes || 0);
        if (isDeep) {
          deepBytes += sz;
          deepCatMap.set(cat.id, cat);
        } else {
          safeBytes += sz;
        }
      }
    }
  }

  return {
    totalBytes: safeBytes + deepBytes,
    safeBytes,
    deepBytes,
    selectedSubIds,
    selectedDeepCats: Array.from(deepCatMap.values()),
  };
}

function getEffectiveDeleteMode() {
  return cleanerState.sessionDeleteMode || store.config?.deleteMode || "permanent";
}

function resolveStepIndex() {
  switch (cleanerState.stage) {
    case "idle":
      return 1;
    case "scanning":
      return 2;
    case "ready":
      return 3;
    case "cleaning":
    case "done":
      return 4;
    default:
      return 1;
  }
}

export function renderCleanerWorkspace() {
  const root = document.getElementById("cleaner-view-root");
  if (!root) return;

  root.className = "space-y-5 pb-6";
  const stepIdx = resolveStepIndex();
  const busy = cleanerState.stage === "scanning" || cleanerState.stage === "cleaning";

  root.innerHTML = `
    <!-- 四步经典交互流步骤条 -->
    <div class="flex flex-wrap items-center justify-between gap-3 bg-surface border border-border rounded-xl px-5 py-3">
      <ol class="flex flex-wrap items-center gap-2 sm:gap-4 text-xs" aria-label="清理流程步骤">
        ${renderStepPill(1, "磁盘概览", stepIdx)}
        <span class="text-border" aria-hidden="true">/</span>
        ${renderStepPill(2, "一键扫描", stepIdx)}
        <span class="text-border" aria-hidden="true">/</span>
        ${renderStepPill(3, "分级勾选", stepIdx)}
        <span class="text-border" aria-hidden="true">/</span>
        ${renderStepPill(4, "执行清理", stepIdx)}
      </ol>
      <div class="flex items-center gap-2">
        <button
          id="cl-btn-refresh-drive"
          type="button"
          ${busy ? "disabled" : ""}
          class="focus-ring inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs text-ink-muted hover:text-ink-primary hover:bg-canvas border border-transparent hover:border-border transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
          title="重新读取 C 盘实时空间占用"
        >
          <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/>
            <path d="M3 3v5h5"/>
            <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/>
            <path d="M16 16h5v5"/>
          </svg>
          <span>刷新容量</span>
        </button>
      </div>
    </div>

    <!-- 第一部分：C 盘空间可视化仪表盘 -->
    <section class="bg-surface border border-border rounded-xl p-6 space-y-4" aria-labelledby="cl-dash-heading">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="space-y-1">
          <div class="flex items-center gap-2.5">
            <h2 id="cl-dash-heading" class="text-base font-semibold text-ink-primary">本地系统盘 (C:) 空间仪表盘</h2>
            <span id="cl-dash-pct-badge" class="px-2 py-0.5 rounded-full text-xs font-mono font-medium bg-canvas border border-border text-ink-muted">--% 已用</span>
          </div>
          <p id="cl-dash-subtitle" class="text-xs text-ink-muted">正在读取磁盘分区扇区统计...</p>
        </div>

        <!-- 主扫描触发按钮 -->
        <div class="flex items-center gap-2.5">
          <button
            id="cl-btn-scan"
            type="button"
            ${busy ? "disabled" : ""}
            class="focus-ring inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold bg-semantic-accent hover:bg-[#3b8bfd] text-white shadow-sm transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <svg class="w-4 h-4 ${cleanerState.stage === "scanning" ? "animate-spin" : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              ${
                cleanerState.stage === "scanning"
                  ? `<path d="M21 12a9 9 0 1 1-6.219-8.56"/>`
                  : `<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>`
              }
            </svg>
            <span>${cleanerState.report ? "重新扫描可清理空间" : "一键高速扫描 C 盘"}</span>
          </button>
        </div>
      </div>

      <!-- 核心三联 KPI 数字看板 -->
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div class="rounded-xl bg-canvas border border-border px-4 py-3">
          <span class="text-xs text-ink-muted">已用空间</span>
          <div id="cl-kpi-used" class="text-xl font-semibold font-mono tabular-nums text-ink-primary mt-0.5">--</div>
        </div>
        <div class="rounded-xl bg-canvas border border-border px-4 py-3">
          <span class="text-xs text-ink-muted">可用空间</span>
          <div id="cl-kpi-free" class="text-xl font-semibold font-mono tabular-nums text-semantic-safe mt-0.5">--</div>
        </div>
        <div class="rounded-xl bg-canvas border border-border px-4 py-3">
          <span class="text-xs text-ink-muted">预计勾选可释放</span>
          <div id="cl-kpi-reclaim" class="text-xl font-semibold font-mono tabular-nums text-semantic-accent mt-0.5">0 B</div>
        </div>
      </div>

      <!-- 多段堆叠容量可视化条（保留已用 + 斜纹预计释放 + 空闲空间） -->
      <div class="space-y-2">
        <div
          class="w-full h-3.5 rounded-full bg-[#21262D] border border-border overflow-hidden flex"
          role="img"
          id="cl-stacked-bar-a11y"
          aria-label="C盘容量分布条"
        >
          <div id="cl-bar-retained" class="h-full bg-semantic-accent transition-all duration-300" style="width: 0%"></div>
          <div id="cl-bar-reclaim" class="h-full bar-striped-reclaim transition-all duration-300" style="width: 0%"></div>
        </div>

        <!-- 无障碍文字图例（不依赖单一颜色传达含义） -->
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
          <div class="flex flex-wrap items-center gap-4">
            <span class="inline-flex items-center gap-1.5">
              <span id="cl-legend-used-dot" class="w-2.5 h-2.5 rounded-xs bg-semantic-accent inline-block"></span>
              <span id="cl-legend-retained-text">保留已用: --</span>
            </span>
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2.5 h-2.5 rounded-xs bar-striped-reclaim inline-block border border-white/20"></span>
              <span id="cl-legend-reclaim-text">勾选预计释放: 0 B</span>
            </span>
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2.5 h-2.5 rounded-xs bg-[#21262D] border border-border inline-block"></span>
              <span id="cl-legend-free-text">当前可用: --</span>
            </span>
          </div>
          <span id="cl-legend-total-text" class="font-mono">总容量: --</span>
        </div>
      </div>
    </section>

    <!-- 第二部分：动态主内容区（未扫描引导态 / 扫描清理实时滚动进度态 / 清理完成战报卡 / 分级分类树列表） -->
    <div id="cl-dynamic-stage" aria-live="polite" ${busy ? 'aria-busy="true"' : ""}>
      ${renderStageBodyHTML()}
    </div>
  `;

  updateDashboardMetricsDOM();
  bindCleanerWorkspaceEvents(root);
}

function renderStepPill(num, label, activeStep) {
  const isDone = num < activeStep;
  const isCurrent = num === activeStep;
  const dotCls = isCurrent
    ? "bg-semantic-accent text-white"
    : isDone
      ? "bg-semantic-safe/20 text-semantic-safe border border-semantic-safe/40"
      : "bg-canvas text-ink-muted border border-border";
  const textCls = isCurrent ? "text-ink-primary font-semibold" : isDone ? "text-ink-primary" : "text-ink-muted";

  return `
    <li class="inline-flex items-center gap-1.5 ${textCls}">
      <span class="w-5 h-5 rounded-full text-[11px] font-mono inline-flex items-center justify-center ${dotCls}">${num}</span>
      <span>${escapeHtml(label)}</span>
    </li>
  `;
}

function renderStageBodyHTML() {
  if (cleanerState.stage === "scanning" || cleanerState.stage === "cleaning") {
    const isScan = cleanerState.stage === "scanning";
    return `
      <section class="bg-surface border border-border rounded-xl p-8 space-y-5">
        <div class="flex items-center justify-between gap-4">
          <div class="space-y-1 min-w-0">
            <div class="inline-flex items-center gap-2 text-xs font-medium ${isScan ? "text-semantic-accent" : "text-semantic-safe"}">
              <span class="w-2 h-2 rounded-full ${isScan ? "bg-semantic-accent" : "bg-semantic-safe"} animate-ping"></span>
              <span>${isScan ? "多协程高速安全扫描进行中..." : "正在安全执行选中清理项..."}</span>
            </div>
            <h3 id="cl-prog-target" class="text-base font-semibold text-ink-primary truncate">
              ${escapeHtml(cleanerState.progress.currentTarget || "正在准备目录与系统状态...")}
            </h3>
          </div>
          <div class="flex items-center gap-4 shrink-0">
            <div class="text-right">
              <div class="text-xs text-ink-muted">${isScan ? "已发现可释放空间" : "累计已释放空间"}</div>
              <div id="cl-prog-rolling-bytes" class="text-2xl font-bold font-mono tabular-nums ${isScan ? "text-semantic-accent" : "text-semantic-safe"}">
                ${formatBytes(cleanerState.progress.bytesCounter)}
              </div>
            </div>
            <button
              id="cl-btn-cancel-op"
              type="button"
              class="focus-ring inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-semantic-danger/15 border border-semantic-danger/40 text-semantic-danger hover:bg-semantic-danger/25 transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <span>${isScan ? "取消扫描" : "中止任务"}</span>
            </button>
          </div>
        </div>

        <div class="w-full h-2.5 bg-canvas border border-border rounded-full overflow-hidden">
          <div
            id="cl-prog-bar"
            class="h-full ${isScan ? "bg-semantic-accent" : "bg-semantic-safe"} transition-all duration-200"
            style="width: ${Math.max(cleanerState.progress.percent, 6)}%"
          ></div>
        </div>

        <div class="flex items-center justify-between text-xs text-ink-muted font-mono">
          <span id="cl-prog-items">已处理项目: ${cleanerState.progress.processedItems}</span>
          <span id="cl-prog-pct">${cleanerState.progress.percent}%</span>
        </div>
      </section>
    `;
  }

  if (cleanerState.stage === "done" && cleanerState.lastResult) {
    const sum = cleanerState.lastResult.summary || {};
    const stats = cleanerState.lastResult.categoryStats || [];
    return `
      <section class="bg-surface border border-semantic-safe/40 rounded-xl p-6 space-y-5">
        <div class="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-4">
          <div class="flex items-start gap-3.5">
            <div class="w-10 h-10 rounded-xl bg-semantic-safe/15 border border-semantic-safe/35 flex items-center justify-center text-semantic-safe shrink-0" aria-hidden="true">
              <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 6 9 17l-5-5"/>
              </svg>
            </div>
            <div>
              <h3 class="text-base font-semibold text-ink-primary">本次 C 盘清理已安全完成</h3>
              <p class="text-xs text-ink-muted mt-0.5">
                共耗时 ${Number(sum.durationMs || 0)} ms · 正在被系统或进程锁定的文件已自动安全跳过
              </p>
            </div>
          </div>

          <div class="text-right">
            <span class="text-xs text-ink-muted">实际释放空间</span>
            <div class="text-2xl font-bold font-mono tabular-nums text-semantic-safe">${escapeHtml(sum.freedHuman || "0 B")}</div>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div class="rounded-lg bg-canvas border border-border px-4 py-3">
            <div class="text-xs text-ink-muted">成功清理文件 / 系统项</div>
            <div class="text-lg font-semibold font-mono text-ink-primary mt-0.5">${Number(sum.deletedCount || 0) + Number(sum.systemCount || 0)}</div>
          </div>
          <div class="rounded-lg bg-canvas border border-border px-4 py-3">
            <div class="text-xs text-ink-muted">占用锁定安全跳过</div>
            <div class="text-lg font-semibold font-mono text-ink-muted mt-0.5">${Number(sum.skippedCount || 0)}</div>
          </div>
          <div class="rounded-lg bg-canvas border border-border px-4 py-3">
            <div class="text-xs text-ink-muted">清理审计日志</div>
            <div class="text-xs font-mono text-ink-primary truncate mt-1.5" title="${escapeHtml(sum.logFilePath || "已在设置中关闭文件日志")}">
              ${sum.logFilePath ? escapeHtml(sum.logFilePath.split("\\").pop()) : "未启用本地 .log 文件"}
            </div>
          </div>
        </div>

        ${
          stats.length > 0
            ? `<div class="rounded-lg bg-canvas border border-border divide-y divide-border">
                ${stats
                  .map(
                    (st) => `
                  <div class="px-4 py-2.5 flex items-center justify-between text-xs">
                    <span class="text-ink-primary font-medium">${escapeHtml(st.categoryName)}</span>
                    <span class="font-mono text-ink-muted">
                      清理 ${st.deletedCount} 项${st.skippedCount > 0 ? ` · 跳过 ${st.skippedCount} 项` : ""} · <strong class="text-semantic-safe">${escapeHtml(st.freedHuman)}</strong>
                    </span>
                  </div>`
                  )
                  .join("")}
               </div>`
            : ""
        }

        <div class="flex flex-wrap items-center justify-end gap-2.5 pt-1">
          ${
            sum.logFilePath
              ? `<button id="cl-btn-done-openlog" type="button" class="focus-ring px-4 py-2 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer">
                  打开 logs 审计目录
                 </button>`
              : ""
          }
          <button id="cl-btn-done-rescan" type="button" class="focus-ring px-4 py-2 rounded-lg text-xs font-semibold bg-semantic-accent hover:bg-[#3b8bfd] text-white transition-colors cursor-pointer">
            再次扫描 C 盘
          </button>
        </div>
      </section>
    `;
  }

  if (!cleanerState.report) {
    return `
      <section class="bg-surface border border-border rounded-xl p-10 text-center space-y-4">
        <div class="w-12 h-12 mx-auto rounded-2xl bg-semantic-accent/12 border border-semantic-accent/30 flex items-center justify-center text-semantic-accent" aria-hidden="true">
          <svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4"/>
          </svg>
        </div>
        <div class="max-w-md mx-auto space-y-1.5">
          <h3 class="text-base font-semibold text-ink-primary">准备就绪，点击上方“一键高速扫描 C 盘”开始检测</h3>
          <p class="text-xs text-ink-muted leading-relaxed">
            并发扫描临时缓存、浏览器纯缓存、回收站与系统更新冗余；所有结果按【零风险安全清理】与【深度瘦身】严格分级呈现，清理前完全由您掌控。
          </p>
        </div>
      </section>
    `;
  }

  // 已完成扫描：渲染两级分类树状勾选组件 + 底部执行控制栏
  const categories = cleanerState.report.categories || [];
  const safeCats = categories.filter((c) => c.tier !== "deep" && !String(c.id).startsWith("deep_"));
  const deepCats = categories.filter((c) => c.tier === "deep" || String(c.id).startsWith("deep_"));

  return `
    <div class="space-y-5">
      <!-- 层级一：安全清理（青绿语义色，默认全选） -->
      <section class="bg-surface border border-border rounded-xl overflow-hidden" aria-labelledby="cl-tier-safe-title">
        <div class="px-5 py-3.5 bg-canvas/60 border-b border-border flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <span class="w-2 h-2 rounded-full bg-semantic-safe"></span>
            <h3 id="cl-tier-safe-title" class="text-sm font-semibold text-ink-primary">层级一：安全清理（默认勾选 · 零风险）</h3>
            <span class="text-xs font-mono px-2 py-0.5 rounded-full bg-semantic-safe/15 text-semantic-safe border border-semantic-safe/30">
              共发现 ${escapeHtml(cleanerState.report.safeSizeHuman || "0 B")}
            </span>
          </div>
          <div class="flex items-center gap-3 text-xs">
            <button type="button" id="cl-btn-select-all-safe" class="focus-ring text-semantic-accent hover:underline cursor-pointer">全选安全项</button>
            <span class="text-border">|</span>
            <button type="button" id="cl-btn-clear-all-safe" class="focus-ring text-ink-muted hover:text-ink-primary cursor-pointer">取消全选</button>
          </div>
        </div>

        <div class="divide-y divide-border">
          ${safeCats.map((cat) => renderCategoryRowHTML(cat, false)).join("")}
        </div>
      </section>

      <!-- 层级二：深度清理（琥珀橙警示语义色，默认不勾选，需二次风险确认） -->
      <section class="bg-surface border border-semantic-warn/35 rounded-xl overflow-hidden" aria-labelledby="cl-tier-deep-title">
        <div class="px-5 py-3.5 bg-semantic-warn/8 border-b border-border flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <span class="w-2 h-2 rounded-full bg-semantic-warn"></span>
            <h3 id="cl-tier-deep-title" class="text-sm font-semibold text-ink-primary">层级二：深度清理与系统瘦身（默认不勾选 · 需二次确认）</h3>
            <span class="text-xs font-mono px-2 py-0.5 rounded-full bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/35">
              可深入释放 ${escapeHtml(cleanerState.report.deepSizeHuman || "0 B")}
            </span>
          </div>
          <button
            type="button"
            id="cl-btn-jump-settings"
            class="focus-ring text-xs text-ink-muted hover:text-ink-primary underline underline-offset-2 cursor-pointer"
          >
            管理深度能力开关
          </button>
        </div>

        <div class="divide-y divide-border">
          ${deepCats.map((cat) => renderCategoryRowHTML(cat, true)).join("")}
        </div>
      </section>

      <!-- 底部常驻汇总与双模式清理动作栏 -->
      <section class="sticky bottom-0 z-20 bg-surface/95 backdrop-blur-md border border-border rounded-xl p-4 shadow-2xl flex flex-wrap items-center justify-between gap-4">
        <div class="space-y-0.5">
          <div class="flex items-center gap-2 text-xs text-ink-muted">
            <span>当前已勾选预计释放空间</span>
            <span id="cl-footer-deep-warn" class="hidden px-2 py-0.5 rounded-full bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/35 font-medium">
              含深度清理项 · 将弹出风险确认
            </span>
          </div>
          <div class="flex items-baseline gap-2.5">
            <span id="cl-footer-selected-bytes" class="text-2xl font-bold font-mono tabular-nums text-semantic-safe">0 B</span>
            <span id="cl-footer-selected-detail" class="text-xs text-ink-muted">尚未勾选任何可清理项目</span>
          </div>
        </div>

        <!-- 清理方式即时切换器 + 执行按钮 -->
        <div class="flex flex-wrap items-center gap-3">
          <div class="inline-flex rounded-lg bg-canvas border border-border p-0.5 text-xs" role="group" aria-label="本次清理删除模式">
            <button
              type="button"
              data-run-mode="permanent"
              class="cl-mode-pill focus-ring px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer"
            >
              直接彻底删除
            </button>
            <button
              type="button"
              data-run-mode="recycle_bin"
              class="cl-mode-pill focus-ring px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer"
            >
              先移入回收站
            </button>
          </div>

          <button
            id="cl-btn-execute"
            type="button"
            class="focus-ring inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-sm font-semibold bg-semantic-safe hover:bg-[#36b54e] text-white transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
          >
            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="3 6 5 6 21 6"/>
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
            </svg>
            <span id="cl-btn-execute-text">立即执行清理</span>
          </button>
        </div>
      </section>
    </div>
  `;
}

function renderCategoryRowHTML(cat, isDeep) {
  const subs = cat.subItems || [];
  const expanded = cleanerState.expandedCats.has(cat.id);
  const checkboxCls = isDeep ? "tree-checkbox tree-checkbox-warn" : "tree-checkbox";
  const isAdmin = Boolean(store.privilege?.isAdmin);
  const needsAdminHint =
    !isAdmin &&
    (cat.id === "system_temp" || cat.id === "deep_windows_update" || cat.id === "deep_dism_winsxs" || cat.id === "deep_hibernation");

  // DISM 专属按需评估小工具按钮
  let dismExtraHTML = "";
  if (cat.id === "deep_dism_winsxs") {
    const adv = cleanerState.dismAdvice;
    dismExtraHTML = `
      <div class="mt-2 flex flex-wrap items-center gap-2">
        <button
          type="button"
          id="cl-btn-dism-analyze"
          ${adv?.loading ? "disabled" : ""}
          class="focus-ring px-2.5 py-1 rounded-md text-[11px] font-medium bg-canvas border border-border text-ink-primary hover:border-semantic-warn transition-colors cursor-pointer disabled:opacity-50"
        >
          ${adv?.loading ? "正在运行 DISM 组件存储诊断..." : "按需执行 DISM 组件库评估"}
        </button>
        ${
          adv?.loading
            ? `<button
                type="button"
                id="cl-btn-dism-cancel"
                class="focus-ring px-2.5 py-1 rounded-md text-[11px] font-medium bg-semantic-danger/15 border border-semantic-danger/40 text-semantic-danger hover:bg-semantic-danger/25 transition-colors cursor-pointer"
              >
                取消诊断
              </button>`
            : ""
        }
        ${
          adv && !adv.loading
            ? `<span class="text-[11px] px-2 py-0.5 rounded ${
                adv.cleanupRecommended
                  ? "bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/30"
                  : "bg-semantic-safe/15 text-semantic-safe border border-semantic-safe/30"
              }">
                ${adv.cleanupRecommended ? "DISM 评估结论：建议执行清理" : "DISM 评估结论：当前组件库健康，暂无需清理"}
               </span>`
            : ""
        }
      </div>
    `;
  }

  return `
    <div class="transition-colors hover:bg-[#1C2128]/60">
      <div class="px-5 py-3.5 flex items-start gap-3.5">
        <div class="pt-0.5">
          <input
            type="checkbox"
            data-cat-check="${escapeHtml(cat.id)}"
            aria-label="选择分类 ${escapeHtml(cat.name)}"
            class="${checkboxCls}"
          />
        </div>

        <div class="flex-1 min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-cat-toggle="${escapeHtml(cat.id)}"
              aria-expanded="${expanded ? "true" : "false"}"
              class="focus-ring inline-flex items-center gap-1.5 text-sm font-medium text-ink-primary hover:text-semantic-accent text-left cursor-pointer"
            >
              <svg class="w-3.5 h-3.5 text-ink-muted transition-transform duration-150 ${expanded ? "rotate-90" : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="9 18 15 12 9 6"/>
              </svg>
              <span>${escapeHtml(cat.name)}</span>
            </button>

            <span class="text-[11px] font-mono text-ink-muted">(${Number(cat.itemCount || 0)} 项)</span>
            ${
              isDeep
                ? `<span class="text-[11px] px-1.5 py-0.5 rounded bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/30">深度风险项</span>`
                : ""
            }
            ${
              needsAdminHint
                ? `<span class="text-[11px] px-1.5 py-0.5 rounded bg-canvas text-ink-muted border border-border">需管理员权限</span>`
                : ""
            }
          </div>
          <p class="text-xs text-ink-muted mt-1 leading-relaxed">${escapeHtml(cat.description)}</p>
          ${dismExtraHTML}
        </div>

        <div class="text-right shrink-0 pl-2">
          <span class="text-sm font-semibold font-mono tabular-nums ${
            Number(cat.sizeBytes || 0) > 0 ? (isDeep ? "text-semantic-warn" : "text-ink-primary") : "text-ink-muted"
          }">
            ${escapeHtml(cat.sizeHuman || "0 B")}
          </span>
        </div>
      </div>

      <!-- 展开的子项树明细与样本路径 -->
      <div data-cat-panel="${escapeHtml(cat.id)}" class="${expanded ? "block" : "hidden"} bg-canvas/75 border-t border-border/70 px-5 py-3 pl-12 space-y-2.5">
        ${subs
          .map((sub) => {
            const checked = cleanerState.checkedSubIds.has(sub.id);
            const samples = sub.samplePaths || [];
            return `
              <div class="space-y-1">
                <div class="flex items-center justify-between gap-3 text-xs">
                  <label class="inline-flex items-center gap-2.5 cursor-pointer min-w-0">
                    <input
                      type="checkbox"
                      data-sub-check="${escapeHtml(sub.id)}"
                      data-parent-cat="${escapeHtml(cat.id)}"
                      ${checked ? "checked" : ""}
                      class="${checkboxCls}"
                    />
                    <span class="text-ink-primary font-medium truncate">${escapeHtml(sub.name)}</span>
                    <span class="text-ink-muted font-mono hidden sm:inline">(${Number(sub.itemCount || 0)} 项)</span>
                  </label>
                  <span class="font-mono tabular-nums text-ink-muted shrink-0">${escapeHtml(sub.sizeHuman || "0 B")}</span>
                </div>
                ${
                  samples.length > 0
                    ? `<div class="pl-6 space-y-0.5">
                        ${samples
                          .slice(0, 3)
                          .map((sp) => `<div class="text-[11px] font-mono text-ink-muted/80 truncate" title="${escapeHtml(sp)}">↳ ${escapeHtml(sp)}</div>`)
                          .join("")}
                       </div>`
                    : ""
                }
              </div>
            `;
          })
          .join("")}
      </div>
    </div>
  `;
}

// 同步父级分类 Checkbox 的全选 / 未选 / 半选（indeterminate）三态与底部实时空间统计
function syncTreeCheckStatesAndTotals() {
  const root = document.getElementById("cleaner-view-root");
  if (!root || !cleanerState.report) return;

  for (const cat of cleanerState.report.categories || []) {
    const parentBox = root.querySelector(`[data-cat-check="${CSS.escape(cat.id)}"]`);
    if (!parentBox) continue;

    const subs = cat.subItems || [];
    const checkedCount = subs.filter((s) => cleanerState.checkedSubIds.has(s.id)).length;
    if (subs.length === 0 || checkedCount === 0) {
      parentBox.checked = false;
      parentBox.indeterminate = false;
    } else if (checkedCount === subs.length) {
      parentBox.checked = true;
      parentBox.indeterminate = false;
    } else {
      parentBox.checked = false;
      parentBox.indeterminate = true;
    }

    subs.forEach((s) => {
      const subBox = root.querySelector(`[data-sub-check="${CSS.escape(s.id)}"]`);
      if (subBox) {
        subBox.checked = cleanerState.checkedSubIds.has(s.id);
      }
    });
  }

  updateDashboardMetricsDOM();
  updateActionFooterDOM();
}

function updateDashboardMetricsDOM() {
  const drive = store.drive;
  const sel = computeSelectionSummary();

  const kpiReclaim = document.getElementById("cl-kpi-reclaim");
  const legendReclaim = document.getElementById("cl-legend-reclaim-text");
  if (kpiReclaim) kpiReclaim.textContent = formatBytes(sel.totalBytes);
  if (legendReclaim) legendReclaim.textContent = `勾选预计释放: ${formatBytes(sel.totalBytes)}`;

  if (!drive || !drive.totalBytes) return;

  const total = Number(drive.totalBytes);
  const used = Number(drive.usedBytes);
  const pct = Number(drive.usedPercent || 0);
  const reclaimCapped = Math.min(sel.totalBytes, used);
  const retainedUsed = Math.max(used - reclaimCapped, 0);

  const retainedPct = (retainedUsed / total) * 100;
  const reclaimPct = (reclaimCapped / total) * 100;

  const pctBadge = document.getElementById("cl-dash-pct-badge");
  const subtitle = document.getElementById("cl-dash-subtitle");
  const kpiUsed = document.getElementById("cl-kpi-used");
  const kpiFree = document.getElementById("cl-kpi-free");
  const barRetained = document.getElementById("cl-bar-retained");
  const barReclaim = document.getElementById("cl-bar-reclaim");
  const legendDot = document.getElementById("cl-legend-used-dot");
  const legendRetained = document.getElementById("cl-legend-retained-text");
  const legendFree = document.getElementById("cl-legend-free-text");
  const legendTotal = document.getElementById("cl-legend-total-text");
  const barA11y = document.getElementById("cl-stacked-bar-a11y");

  const usedColorCls = pct >= 90 ? "bg-semantic-danger" : pct >= 78 ? "bg-semantic-warn" : "bg-semantic-accent";

  if (pctBadge) {
    pctBadge.textContent = `${pct.toFixed(1)}% 已用`;
    pctBadge.className = `px-2 py-0.5 rounded-full text-xs font-mono font-medium border ${
      pct >= 90
        ? "bg-semantic-danger/15 text-semantic-danger border-semantic-danger/35"
        : pct >= 78
          ? "bg-semantic-warn/15 text-semantic-warn border-semantic-warn/35"
          : "bg-canvas text-ink-muted border-border"
    }`;
  }
  if (subtitle) {
    subtitle.textContent =
      reclaimCapped > 0
        ? `清理当前勾选项后，预计可用空间将由 ${drive.freeHuman} 提升至 ${formatBytes(Number(drive.freeBytes) + reclaimCapped)}`
        : `系统分区运行正常 · 所有扫描与删除操作均受底层核心目录白名单实时保护`;
  }
  if (kpiUsed) kpiUsed.textContent = drive.usedHuman;
  if (kpiFree) kpiFree.textContent = drive.freeHuman;

  if (barRetained) {
    barRetained.className = `h-full ${usedColorCls} transition-all duration-300`;
    barRetained.style.width = `${retainedPct.toFixed(2)}%`;
  }
  if (legendDot) {
    legendDot.className = `w-2.5 h-2.5 rounded-xs ${usedColorCls} inline-block`;
  }
  if (barReclaim) {
    barReclaim.style.width = `${reclaimPct.toFixed(2)}%`;
  }
  if (legendRetained) legendRetained.textContent = `保留已用: ${formatBytes(retainedUsed)}`;
  if (legendFree) legendFree.textContent = `当前可用: ${drive.freeHuman}`;
  if (legendTotal) legendTotal.textContent = `总容量: ${drive.totalHuman}`;
  if (barA11y) {
    barA11y.setAttribute(
      "aria-label",
      `C盘总容量 ${drive.totalHuman}，当前已用 ${drive.usedHuman}，预计释放 ${formatBytes(reclaimCapped)}，当前可用 ${drive.freeHuman}`
    );
  }
}

function updateActionFooterDOM() {
  const bytesEl = document.getElementById("cl-footer-selected-bytes");
  const detailEl = document.getElementById("cl-footer-selected-detail");
  const warnBadge = document.getElementById("cl-footer-deep-warn");
  const execBtn = document.getElementById("cl-btn-execute");
  const execText = document.getElementById("cl-btn-execute-text");
  if (!bytesEl || !execBtn) return;

  const sel = computeSelectionSummary();
  const mode = getEffectiveDeleteMode();
  const hasDeep = sel.selectedDeepCats.length > 0;

  bytesEl.textContent = formatBytes(sel.totalBytes);
  bytesEl.className = `text-2xl font-bold font-mono tabular-nums ${
    hasDeep ? "text-semantic-warn" : "text-semantic-safe"
  }`;

  if (detailEl) {
    if (sel.selectedSubIds.length === 0) {
      detailEl.textContent = "请至少勾选一项需要清理的分类";
    } else if (hasDeep) {
      detailEl.textContent = `已选 ${sel.selectedSubIds.length} 个子项（安全项 ${formatBytes(sel.safeBytes)} + 深度项 ${formatBytes(sel.deepBytes)}）`;
    } else {
      detailEl.textContent = `已选 ${sel.selectedSubIds.length} 个零风险安全清理子项`;
    }
  }

  warnBadge?.classList.toggle("hidden", !hasDeep);

  document.querySelectorAll(".cl-mode-pill").forEach((pill) => {
    const active = pill.getAttribute("data-run-mode") === mode;
    pill.className = active
      ? `cl-mode-pill focus-ring px-3 py-1.5 rounded-md font-medium cursor-pointer ${
          mode === "recycle_bin" ? "bg-semantic-safe text-white" : "bg-semantic-accent text-white"
        }`
      : "cl-mode-pill focus-ring px-3 py-1.5 rounded-md font-medium text-ink-muted hover:text-ink-primary cursor-pointer";
  });

  execBtn.disabled = sel.selectedSubIds.length === 0;
  execBtn.className = `focus-ring inline-flex items-center gap-2 px-6 py-2.5 rounded-xl text-sm font-semibold transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
    hasDeep
      ? "bg-semantic-warn hover:bg-[#e0a629] text-[#0D1117]"
      : "bg-semantic-safe hover:bg-[#36b54e] text-white"
  }`;
  if (execText) {
    execText.textContent =
      sel.totalBytes > 0 ? `立即清理 (${formatBytes(sel.totalBytes)})` : "立即执行清理";
  }
}

// 实时滚动数字与进度条更新（遵循 prefers-reduced-motion）
function updateLiveProgressDOM() {
  const targetEl = document.getElementById("cl-prog-target");
  const rollingEl = document.getElementById("cl-prog-rolling-bytes");
  const barEl = document.getElementById("cl-prog-bar");
  const itemsEl = document.getElementById("cl-prog-items");
  const pctEl = document.getElementById("cl-prog-pct");

  const p = cleanerState.progress;
  if (targetEl && p.currentTarget) targetEl.textContent = p.currentTarget;
  if (barEl) barEl.style.width = `${Math.min(Math.max(p.percent, 5), 100)}%`;
  if (itemsEl) {
    itemsEl.textContent =
      p.totalItems > 0 ? `已处理项目: ${p.processedItems} / ${p.totalItems}` : `已扫描文件: ${p.processedItems}`;
  }
  if (pctEl) pctEl.textContent = `${p.percent}%`;

  if (!rollingEl) return;
  const targetBytes = p.bytesCounter;
  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduceMotion) {
    displayedRollingBytes = targetBytes;
    rollingEl.textContent = formatBytes(targetBytes);
    return;
  }

  if (rollingAnimFrame) cancelAnimationFrame(rollingAnimFrame);
  const startBytes = displayedRollingBytes;
  const startTime = performance.now();
  const duration = 180;

  const step = (now) => {
    const t = Math.min((now - startTime) / duration, 1);
    const cur = Math.round(startBytes + (targetBytes - startBytes) * t);
    displayedRollingBytes = cur;
    const liveNode = document.getElementById("cl-prog-rolling-bytes");
    if (liveNode) liveNode.textContent = formatBytes(cur);
    if (t < 1) {
      rollingAnimFrame = requestAnimationFrame(step);
    }
  };
  rollingAnimFrame = requestAnimationFrame(step);
}

function bindCleanerWorkspaceEvents(root) {
  // 刷新磁盘占用
  root.querySelector("#cl-btn-refresh-drive")?.addEventListener("click", async () => {
    try {
      const latestDrive = await api.getDriveUsage();
      updateStore({ drive: latestDrive });
      showToast("C 盘空间数据已刷新", "info", 1800);
    } catch (err) {
      showToast(`读取磁盘容量失败：${err}`, "danger");
    }
  });

  // 一键扫描 / 再次扫描
  const triggerScan = async () => {
    cleanerState.stage = "scanning";
    cleanerState.lastResult = null;
    cleanerState.dismAdvice = null;
    displayedRollingBytes = 0;
    cleanerState.progress = {
      phase: "scan",
      currentTarget: "正在并发枚举临时目录、浏览器纯缓存与系统冗余...",
      processedItems: 0,
      totalItems: 0,
      bytesCounter: 0,
      percent: 8,
    };
    renderCleanerWorkspace();

    try {
      const report = await api.scanAllCleanItems();
      cleanerState.report = report;
      cleanerState.checkedSubIds.clear();

      // 严格按照分级规范：层级一默认勾选，层级二深度清理默认不勾选！
      for (const cat of report?.categories || []) {
        const isDeep = cat.tier === "deep" || String(cat.id).startsWith("deep_");
        if (!isDeep && cat.defaultChecked) {
          for (const sub of cat.subItems || []) {
            cleanerState.checkedSubIds.add(sub.id);
          }
        }
      }

      if (report?.drive) {
        updateStore({ drive: report.drive });
      }
      cleanerState.stage = "ready";
      renderCleanerWorkspace();
      syncTreeCheckStatesAndTotals();
    } catch (err) {
      cleanerState.stage = "idle";
      renderCleanerWorkspace();
      const msg = String(err || "");
      if (msg.toLowerCase().includes("canceled")) {
        showToast("已取消当前扫描任务", "info", 2200);
      } else {
        showToast(`扫描过程中发生异常：${err}`, "danger", 4800);
      }
    }
  };

  root.querySelector("#cl-btn-scan")?.addEventListener("click", triggerScan);
  root.querySelector("#cl-btn-done-rescan")?.addEventListener("click", triggerScan);

  root.querySelector("#cl-btn-cancel-op")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "正在中止...";
    }
    await api.cancelCleanOperation();
  });

  root.querySelector("#cl-btn-done-openlog")?.addEventListener("click", async () => {
    try {
      await api.openLogDirectory();
    } catch (err) {
      showToast(`打开日志目录失败：${err}`, "danger");
    }
  });

  root.querySelector("#cl-btn-jump-settings")?.addEventListener("click", () => {
    if (typeof navigateToSettings === "function") navigateToSettings();
  });

  if (cleanerState.stage !== "ready" || !cleanerState.report) return;

  // 全选 / 取消全选层级一安全项
  root.querySelector("#cl-btn-select-all-safe")?.addEventListener("click", () => {
    for (const cat of cleanerState.report.categories || []) {
      const isDeep = cat.tier === "deep" || String(cat.id).startsWith("deep_");
      if (!isDeep) {
        (cat.subItems || []).forEach((s) => cleanerState.checkedSubIds.add(s.id));
      }
    }
    syncTreeCheckStatesAndTotals();
  });

  root.querySelector("#cl-btn-clear-all-safe")?.addEventListener("click", () => {
    for (const cat of cleanerState.report.categories || []) {
      const isDeep = cat.tier === "deep" || String(cat.id).startsWith("deep_");
      if (!isDeep) {
        (cat.subItems || []).forEach((s) => cleanerState.checkedSubIds.delete(s.id));
      }
    }
    syncTreeCheckStatesAndTotals();
  });

  // 折叠/展开子项树
  root.querySelectorAll("[data-cat-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const catId = btn.getAttribute("data-cat-toggle");
      if (!catId) return;
      if (cleanerState.expandedCats.has(catId)) {
        cleanerState.expandedCats.delete(catId);
      } else {
        cleanerState.expandedCats.add(catId);
      }
      renderCleanerWorkspace();
      syncTreeCheckStatesAndTotals();
    });
  });

  // 一级分类父复选框勾选联动所有子项
  root.querySelectorAll("[data-cat-check]").forEach((box) => {
    box.addEventListener("change", () => {
      const catId = box.getAttribute("data-cat-check");
      const cat = (cleanerState.report.categories || []).find((c) => c.id === catId);
      if (!cat) return;
      for (const sub of cat.subItems || []) {
        if (box.checked) {
          cleanerState.checkedSubIds.add(sub.id);
        } else {
          cleanerState.checkedSubIds.delete(sub.id);
        }
      }
      syncTreeCheckStatesAndTotals();
    });
  });

  // 二级子项复选框单独勾选联动
  root.querySelectorAll("[data-sub-check]").forEach((box) => {
    box.addEventListener("change", () => {
      const subId = box.getAttribute("data-sub-check");
      if (!subId) return;
      if (box.checked) {
        cleanerState.checkedSubIds.add(subId);
      } else {
        cleanerState.checkedSubIds.delete(subId);
      }
      syncTreeCheckStatesAndTotals();
    });
  });

  // DISM 按需评估按钮
  root.querySelector("#cl-btn-dism-analyze")?.addEventListener("click", async () => {
    if (!store.privilege?.isAdmin) {
      showToast("执行官方 DISM 组件存储评估需要管理员权限", "warn", 3800);
      return;
    }
    cleanerState.dismAdvice = { loading: true };
    renderCleanerWorkspace();
    syncTreeCheckStatesAndTotals();
    try {
      const res = await api.analyzeWinSxSStore();
      cleanerState.dismAdvice = {
        loading: false,
        cleanupRecommended: Boolean(res?.cleanupRecommended),
        durationMs: res?.durationMs || 0,
      };
    } catch (err) {
      cleanerState.dismAdvice = null;
      const msg = String(err || "");
      if (msg.toLowerCase().includes("canceled")) {
        showToast("已取消 DISM 组件库评估", "info", 2200);
      } else {
        showToast(`DISM 评估执行失败：${err}`, "danger", 4500);
      }
    }
    renderCleanerWorkspace();
    syncTreeCheckStatesAndTotals();
  });

  root.querySelector("#cl-btn-dism-cancel")?.addEventListener("click", async () => {
    await api.cancelCleanOperation();
  });

  // 本次删除模式快速切换按钮
  root.querySelectorAll(".cl-mode-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const m = pill.getAttribute("data-run-mode");
      if (m === "permanent" || m === "recycle_bin") {
        cleanerState.sessionDeleteMode = m;
        updateActionFooterDOM();
      }
    });
  });

  // 立即执行清理（含深度清理强制二次风险确认！）
  root.querySelector("#cl-btn-execute")?.addEventListener("click", async () => {
    const sel = computeSelectionSummary();
    if (sel.selectedSubIds.length === 0) return;

    const mode = getEffectiveDeleteMode();
    const hasDeep = sel.selectedDeepCats.length > 0;
    let confirmedDeep = false;

    if (hasDeep) {
      const warnings = sel.selectedDeepCats.map((c) => `${c.name}（预计涉及 ${c.sizeHuman}）`);
      warnings.push("深度清理涉及系统服务、补丁备份或休眠镜像；正在被系统占用的文件将自动安全跳过。");
      const ok = await openConfirmModal({
        title: "包含深度清理项目 — 请进行二次风险确认",
        description: `您手动勾选了 ${sel.selectedDeepCats.length} 项【层级二：深度清理】内容，是否确认继续执行？`,
        warningItems: warnings,
        confirmText: "我已知晓风险，确认执行",
        cancelText: "返回调整勾选",
        tone: "warn",
      });
      if (!ok) return;
      confirmedDeep = true;
    }

    cleanerState.stage = "cleaning";
    displayedRollingBytes = 0;
    cleanerState.progress = {
      phase: "clean",
      currentTarget: "正在初始化清理会话与安全白名单守卫...",
      processedItems: 0,
      totalItems: sel.selectedSubIds.length,
      bytesCounter: 0,
      percent: 5,
    };
    renderCleanerWorkspace();

    try {
      const result = await api.executeCleanItems({
        selectedIds: sel.selectedSubIds,
        deleteMode: mode,
        confirmDeepRisk: confirmedDeep,
      });

      cleanerState.lastResult = result;
      cleanerState.report = null;
      cleanerState.checkedSubIds.clear();
      cleanerState.stage = "done";

      // 同步更新全局 C 盘占用与休眠文件状态
      const patch = {};
      if (result?.driveAfter) patch.drive = result.driveAfter;
      if (sel.selectedDeepCats.some((c) => c.id === "deep_hibernation")) {
        try {
          patch.hibernation = await api.getHibernationStatus();
        } catch (_) {}
      }
      updateStore(patch);

      renderCleanerWorkspace();
      showToast(`清理完成，共释放 ${result?.summary?.freedHuman || "0 B"} 空间`, "success", 3800);
    } catch (err) {
      const msg = String(err || "");
      if (msg.toLowerCase().includes("canceled")) {
        cleanerState.report = null;
        cleanerState.checkedSubIds.clear();
        cleanerState.stage = "idle";
        renderCleanerWorkspace();
        showToast("已中止当前清理任务（已停止外部子进程）", "info", 2800);
      } else {
        cleanerState.stage = "ready";
        renderCleanerWorkspace();
        syncTreeCheckStatesAndTotals();
        showToast(`清理执行失败：${err}`, "danger", 5000);
      }
    }
  });

  syncTreeCheckStatesAndTotals();
}
