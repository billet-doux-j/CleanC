// analyzer.js — 【C 盘大文件与目录空间分析】核心视图模块（Phase 3 - Task 3.3）
// 类 WizTree / SpaceSniffer 极简体验：
//   1. 高速并发扫描 C 盘（实时滚动目录/文件/字节进度 + 支持随时取消）；
//   2. 目录树体积占比钻取视图（含比例色块条 Treemap Strip、面包屑导航与返回上级）；
//   3. Top 100 大文件排行榜（支持 全部 / >100MB / >500MB / >1GB 毫秒级切换）；
//   4. 每项均支持【资源管理器定位】【移入回收站】【彻底删除】，严格遵循底层白名单保护与二次确认。

import { api } from "./api.js";
import { updateStore } from "./state.js";
import { escapeHtml, formatBytes, openConfirmModal, showToast } from "./ui.js";

const SEGMENT_COLORS = [
  "#2F81F7",
  "#2EA043",
  "#D29922",
  "#8957E5",
  "#39C5BB",
  "#F778BA",
  "#58A6FF",
];

const analyzerState = {
  stage: "idle", // "idle" | "scanning" | "ready"
  subTab: "tree", // "tree" | "topfiles"
  report: null,
  currentDirNode: null, // 当前钻取到的目录节点视图
  topFiles: [],
  minSizeMB: 0, // 0 | 100 | 500 | 1024
  progress: {
    currentDir: "",
    scannedFiles: 0,
    scannedDirs: 0,
    scannedBytes: 0,
    scannedHuman: "0 B",
  },
};

let initialized = false;

export function initAnalyzerView() {
  if (!initialized) {
    initialized = true;
    api.onEvent("analyzer:progress", (evt) => {
      if (!evt) return;
      analyzerState.progress = {
        currentDir: evt.currentDir || "",
        scannedFiles: Number(evt.scannedFiles || 0),
        scannedDirs: Number(evt.scannedDirs || 0),
        scannedBytes: Number(evt.scannedBytes || 0),
        scannedHuman: evt.scannedHuman || formatBytes(evt.scannedBytes || 0),
      };
      updateAnalyzerProgressDOM();
    });
  }
  renderAnalyzerWorkspace();
}

export function renderAnalyzerWorkspace() {
  const root = document.getElementById("analyzer-view-root");
  if (!root) return;

  root.className = "space-y-5 pb-6";
  const isScanning = analyzerState.stage === "scanning";
  const rep = analyzerState.report;

  root.innerHTML = `
    <!-- 顶部控制与扫描统计概览卡 -->
    <section class="bg-surface border border-border rounded-xl p-6 space-y-4">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="space-y-1">
          <h2 class="text-base font-semibold text-ink-primary">C 盘目录空间占比与大文件透视</h2>
          <p class="text-xs text-ink-muted">
            基于内核级 <code class="font-mono text-ink-primary/90">FindFirstFileExW</code> 高速遍历，自动排除符号链接与未下载云盘占位文件
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          ${
            isScanning
              ? `<button
                  id="an-btn-cancel"
                  type="button"
                  class="focus-ring inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl text-sm font-medium bg-semantic-danger/15 border border-semantic-danger/40 text-semantic-danger hover:bg-semantic-danger/25 transition-colors cursor-pointer"
                >
                  <span>取消扫描</span>
                </button>`
              : `<button
                  id="an-btn-scan"
                  type="button"
                  class="focus-ring inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold bg-semantic-accent hover:bg-[#3b8bfd] text-white transition-colors cursor-pointer"
                >
                  <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/>
                    <rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>
                  </svg>
                  <span>${rep ? "重新全盘扫描 C:" : "开始高速分析 C 盘"}</span>
                </button>`
          }
        </div>
      </div>

      ${
        rep && !isScanning
          ? `
        <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
          <div class="rounded-xl bg-canvas border border-border px-4 py-2.5">
            <span class="text-xs text-ink-muted">统计总占用</span>
            <div class="text-base font-semibold font-mono tabular-nums text-ink-primary mt-0.5">${escapeHtml(rep.totalScanHuman)}</div>
          </div>
          <div class="rounded-xl bg-canvas border border-border px-4 py-2.5">
            <span class="text-xs text-ink-muted">扫描文件总数</span>
            <div class="text-base font-semibold font-mono tabular-nums text-ink-primary mt-0.5">${Number(rep.totalFiles || 0).toLocaleString()}</div>
          </div>
          <div class="rounded-xl bg-canvas border border-border px-4 py-2.5">
            <span class="text-xs text-ink-muted">扫描目录总数</span>
            <div class="text-base font-semibold font-mono tabular-nums text-ink-primary mt-0.5">${Number(rep.totalDirs || 0).toLocaleString()}</div>
          </div>
          <div class="rounded-xl bg-canvas border border-border px-4 py-2.5">
            <span class="text-xs text-ink-muted">扫描耗时</span>
            <div class="text-base font-semibold font-mono tabular-nums text-semantic-safe mt-0.5">${Number(rep.durationMs || 0)} ms</div>
          </div>
        </div>`
          : ""
      }
    </section>

    <!-- 主内容体 -->
    <div id="an-stage-body" aria-live="polite" ${isScanning ? 'aria-busy="true"' : ""}>
      ${renderAnalyzerBodyHTML()}
    </div>
  `;

  bindAnalyzerEvents(root);
}

function renderAnalyzerBodyHTML() {
  if (analyzerState.stage === "scanning") {
    const p = analyzerState.progress;
    return `
      <section class="bg-surface border border-border rounded-xl p-8 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-4">
          <div class="space-y-1 min-w-0 flex-1">
            <div class="inline-flex items-center gap-2 text-xs font-medium text-semantic-accent">
              <span class="w-2 h-2 rounded-full bg-semantic-accent animate-ping"></span>
              <span>多协程工作栈高速遍历磁盘目录树中...</span>
            </div>
            <p id="an-prog-dir" class="text-xs font-mono text-ink-muted truncate">${escapeHtml(p.currentDir || "C:\\")}</p>
          </div>
          <div class="text-right shrink-0">
            <span class="text-xs text-ink-muted">累计已统计物理占用</span>
            <div id="an-prog-bytes" class="text-2xl font-bold font-mono tabular-nums text-semantic-accent">${escapeHtml(p.scannedHuman)}</div>
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3 text-xs font-mono text-ink-muted bg-canvas border border-border rounded-lg px-4 py-2.5">
          <span id="an-prog-files">已扫描文件: ${p.scannedFiles.toLocaleString()}</span>
          <span id="an-prog-dirs" class="text-right">已遍历目录: ${p.scannedDirs.toLocaleString()}</span>
        </div>
      </section>
    `;
  }

  if (!analyzerState.report) {
    return `
      <section class="bg-surface border border-border rounded-xl p-10 text-center space-y-4">
        <div class="w-12 h-12 mx-auto rounded-2xl bg-semantic-accent/12 border border-semantic-accent/30 flex items-center justify-center text-semantic-accent" aria-hidden="true">
          <svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/>
            <rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>
          </svg>
        </div>
        <div class="max-w-md mx-auto space-y-1.5">
          <h3 class="text-base font-semibold text-ink-primary">透视 C 盘空间去向与揪出隐藏大文件</h3>
          <p class="text-xs text-ink-muted leading-relaxed">
            点击上方“开始高速分析 C 盘”，数秒内生成完整目录树占比与 Top 100 大文件排行榜；支持在资源管理器定位、移入回收站或彻底删除。
          </p>
        </div>
      </section>
    `;
  }

  const isTree = analyzerState.subTab === "tree";

  return `
    <div class="space-y-4">
      <!-- 子视图切换器：目录树空间占比 vs Top 100 大文件排行榜 -->
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex rounded-xl bg-surface border border-border p-1" role="tablist" aria-label="空间分析视图切换">
          <button
            type="button"
            role="tab"
            aria-selected="${isTree ? "true" : "false"}"
            data-an-subtab="tree"
            class="an-subtab-btn focus-ring px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
              isTree ? "bg-semantic-accent text-white" : "text-ink-muted hover:text-ink-primary"
            }"
          >
            目录树体积占比钻取
          </button>
          <button
            type="button"
            role="tab"
            aria-selected="${!isTree ? "true" : "false"}"
            data-an-subtab="topfiles"
            class="an-subtab-btn focus-ring px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
              !isTree ? "bg-semantic-accent text-white" : "text-ink-muted hover:text-ink-primary"
            }"
          >
            Top 100 大文件排行榜
          </button>
        </div>

        ${
          !isTree
            ? `
          <!-- 大文件阈值实时筛选器 -->
          <div class="inline-flex rounded-xl bg-surface border border-border p-1 text-xs" role="group" aria-label="大文件体积筛选">
            ${[
              { mb: 0, label: "全部 Top 100" },
              { mb: 100, label: "> 100 MB" },
              { mb: 500, label: "> 500 MB" },
              { mb: 1024, label: "> 1 GB" },
            ]
              .map(
                (f) => `
              <button
                type="button"
                data-size-filter="${f.mb}"
                class="an-filter-btn focus-ring px-3 py-1.5 rounded-lg font-medium transition-colors cursor-pointer ${
                  analyzerState.minSizeMB === f.mb
                    ? "bg-[#21262D] text-ink-primary border border-border"
                    : "text-ink-muted hover:text-ink-primary"
                }"
              >
                ${escapeHtml(f.label)}
              </button>`
              )
              .join("")}
          </div>`
            : ""
        }
      </div>

      ${isTree ? renderDirectoryTreePanelHTML() : renderTopFilesPanelHTML()}
    </div>
  `;
}

function buildBreadcrumbs(normPath) {
  const clean = String(normPath || "C:\\").replace(/\\+$/, "");
  if (clean.length <= 2) {
    return [{ label: "C:\\", path: "C:\\" }];
  }
  const parts = clean.split("\\");
  const crumbs = [{ label: `${parts[0]}\\`, path: `${parts[0]}\\` }];
  let acc = `${parts[0]}`;
  for (let i = 1; i < parts.length; i++) {
    acc = `${acc}\\${parts[i]}`;
    crumbs.push({ label: parts[i], path: acc });
  }
  return crumbs;
}

function renderDirectoryTreePanelHTML() {
  const node = analyzerState.currentDirNode || analyzerState.report?.rootTree;
  if (!node) return "";

  const crumbs = buildBreadcrumbs(node.path);
  const canGoUp = crumbs.length > 1;
  const parentPath = canGoUp ? crumbs[crumbs.length - 2].path : "";
  const children = node.children || [];

  // 顶部类 SpaceSniffer 横向比例矩阵条（前 6 大子目录可视化占比）
  const topVisual = children.filter((c) => c.percentOfParent >= 1.5).slice(0, 6);

  return `
    <section class="bg-surface border border-border rounded-xl overflow-hidden">
      <!-- 面包屑与返回上级栏 -->
      <div class="px-5 py-3.5 bg-canvas/60 border-b border-border flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-1.5 text-xs min-w-0">
          <button
            type="button"
            id="an-btn-up"
            data-drill-path="${escapeHtml(parentPath)}"
            ${!canGoUp ? "disabled" : ""}
            class="focus-ring inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-surface border border-border text-ink-primary hover:bg-[#21262D] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer mr-1"
          >
            <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="15 18 9 12 15 6"/>
            </svg>
            <span>上级</span>
          </button>

          <nav aria-label="目录层级面包屑" class="flex flex-wrap items-center gap-1 font-mono">
            ${crumbs
              .map((c, idx) => {
                const isLast = idx === crumbs.length - 1;
                return isLast
                  ? `<span class="px-2 py-0.5 rounded bg-semantic-accent/15 text-ink-primary font-semibold">${escapeHtml(c.label)}</span>`
                  : `<button type="button" data-drill-path="${escapeHtml(c.path)}" class="focus-ring px-1.5 py-0.5 rounded text-ink-muted hover:text-ink-primary hover:bg-surface cursor-pointer">${escapeHtml(c.label)}</button><span class="text-border">/</span>`;
              })
              .join("")}
          </nav>
        </div>

        <div class="text-xs font-mono text-ink-muted shrink-0">
          当前目录总计：<strong class="text-ink-primary">${escapeHtml(node.sizeHuman)}</strong>
        </div>
      </div>

      ${
        topVisual.length > 0
          ? `
        <!-- 比例色块透视条（辅助视觉感知，点击可直接钻取） -->
        <div class="px-5 py-3 border-b border-border bg-canvas/30 space-y-2">
          <div class="w-full h-5 rounded-lg bg-canvas border border-border overflow-hidden flex gap-[2px] p-[2px]">
            ${topVisual
              .map((ch, i) => {
                const color = SEGMENT_COLORS[i % SEGMENT_COLORS.length];
                return `<button
                  type="button"
                  data-drill-path="${escapeHtml(ch.path)}"
                  style="width: ${Math.max(ch.percentOfParent, 2).toFixed(2)}%; background-color: ${color};"
                  title="${escapeHtml(ch.name)}: ${escapeHtml(ch.sizeHuman)} (${ch.percentOfParent}%)"
                  aria-label="钻取目录 ${escapeHtml(ch.name)} (${escapeHtml(ch.sizeHuman)})"
                  class="h-full rounded-xs hover:opacity-85 transition-opacity cursor-pointer"
                ></button>`;
              })
              .join("")}
          </div>
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-ink-muted">
            ${topVisual
              .map((ch, i) => {
                const color = SEGMENT_COLORS[i % SEGMENT_COLORS.length];
                return `<span class="inline-flex items-center gap-1.5">
                  <span class="w-2 h-2 rounded-xs inline-block" style="background-color: ${color}"></span>
                  <span class="text-ink-primary truncate max-w-[140px]">${escapeHtml(ch.name)}</span>
                  <span class="font-mono">${ch.percentOfParent}%</span>
                </span>`;
              })
              .join("")}
          </div>
        </div>`
          : ""
      }

      <!-- 子目录明细表 -->
      <div class="divide-y divide-border">
        ${
          children.length === 0
            ? `<div class="p-8 text-center text-xs text-ink-muted">该目录下没有更大的子目录（直属文件共占用 ${escapeHtml(node.directHuman || "0 B")}）</div>`
            : children.map((ch) => renderDirectoryRowHTML(ch)).join("")
        }
        ${
          Number(node.directBytes || 0) > 0
            ? `
          <div class="px-5 py-3 bg-canvas/40 flex items-center justify-between text-xs text-ink-muted">
            <span>[当前目录直属文件汇总（不含子文件夹）]</span>
            <span class="font-mono text-ink-primary">${escapeHtml(node.directHuman)}</span>
          </div>`
            : ""
        }
      </div>
    </section>
  `;
}

function renderDirectoryRowHTML(ch) {
  const pct = Number(ch.percentOfParent || 0);
  const canDrill = Boolean(ch.hasChildren);
  return `
    <div class="px-5 py-3 hover:bg-[#1C2128]/60 transition-colors flex flex-wrap sm:flex-nowrap items-center justify-between gap-4">
      <div class="min-w-0 flex-1 space-y-1.5">
        <div class="flex items-center gap-2 min-w-0">
          <svg class="w-4 h-4 text-semantic-accent shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
          </svg>
          ${
            canDrill
              ? `<button type="button" data-drill-path="${escapeHtml(ch.path)}" class="focus-ring text-sm font-medium text-ink-primary hover:text-semantic-accent truncate text-left cursor-pointer">${escapeHtml(ch.name)}</button>`
              : `<span class="text-sm font-medium text-ink-primary truncate">${escapeHtml(ch.name)}</span>`
          }
          <span class="text-[11px] font-mono text-ink-muted shrink-0">(${Number(ch.fileCount || 0).toLocaleString()} 文件)</span>
          ${renderProtectionBadge(ch.protected, ch.protectReason)}
        </div>

        <div class="flex items-center gap-3">
          <div class="w-40 sm:w-56 h-1.5 rounded-full bg-canvas border border-border overflow-hidden">
            <div class="h-full bg-semantic-accent rounded-full" style="width: ${Math.min(Math.max(pct, 1.5), 100)}%"></div>
          </div>
          <span class="text-xs font-mono tabular-nums text-ink-muted">${pct.toFixed(1)}% · <strong class="text-ink-primary">${escapeHtml(ch.sizeHuman)}</strong></span>
        </div>
      </div>

      ${renderItemActionButtons({
        targetPath: ch.path,
        displayName: ch.name,
        sizeHuman: ch.sizeHuman,
        isProtected: ch.protected,
        isDir: true,
      })}
    </div>
  `;
}

function renderTopFilesPanelHTML() {
  const files = analyzerState.topFiles || [];
  if (files.length === 0) {
    return `
      <section class="bg-surface border border-border rounded-xl p-10 text-center text-xs text-ink-muted">
        当前筛选阈值（${analyzerState.minSizeMB > 0 ? `> ${analyzerState.minSizeMB} MB` : "Top 100"}）下未找到匹配的大文件。
      </section>
    `;
  }

  return `
    <section class="bg-surface border border-border rounded-xl overflow-hidden divide-y divide-border">
      ${files
        .map(
          (f) => `
        <div class="px-5 py-3.5 hover:bg-[#1C2128]/60 transition-colors flex flex-wrap sm:flex-nowrap items-center justify-between gap-4">
          <div class="min-w-0 flex-1 space-y-1">
            <div class="flex items-center gap-2 min-w-0">
              <span class="text-xs font-mono px-1.5 py-0.5 rounded bg-canvas border border-border text-ink-muted shrink-0">#${f.rank}</span>
              <span class="text-sm font-medium text-ink-primary truncate" title="${escapeHtml(f.path)}">${escapeHtml(f.name)}</span>
              ${
                f.extension
                  ? `<span class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-[#21262D] text-ink-muted shrink-0">${escapeHtml(f.extension)}</span>`
                  : ""
              }
              ${renderProtectionBadge(f.protected, f.protectReason)}
            </div>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-ink-muted font-mono">
              <span class="truncate max-w-md" title="${escapeHtml(f.dirPath)}">${escapeHtml(f.dirPath)}</span>
              <span>·</span>
              <strong class="text-ink-primary tabular-nums">${escapeHtml(f.sizeHuman)}</strong>
              <span>(${Number(f.percentOfRoot || 0).toFixed(2)}%)</span>
            </div>
          </div>

          ${renderItemActionButtons({
            targetPath: f.path,
            displayName: f.name,
            sizeHuman: f.sizeHuman,
            isProtected: f.protected,
            isDir: false,
          })}
        </div>`
        )
        .join("")}
    </section>
  `;
}

function renderProtectionBadge(isProtected, reason) {
  if (!isProtected) return "";
  return `
    <span
      title="${escapeHtml(reason || "受底层硬编码安全白名单保护，禁止删除")}"
      class="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full bg-canvas border border-border text-ink-muted shrink-0"
    >
      <svg class="w-3 h-3 text-semantic-safe" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
      </svg>
      <span>白名单保护</span>
    </span>
  `;
}

function renderItemActionButtons({ targetPath, displayName, sizeHuman, isProtected, isDir }) {
  const kindText = isDir ? "目录" : "文件";
  return `
    <div class="flex items-center gap-1.5 shrink-0">
      <button
        type="button"
        data-reveal-path="${escapeHtml(targetPath)}"
        aria-label="在资源管理器中定位${kindText} ${escapeHtml(displayName)}"
        class="focus-ring px-2.5 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer"
      >
        定位文件夹
      </button>

      <button
        type="button"
        data-delete-path="${escapeHtml(targetPath)}"
        data-delete-mode="recycle_bin"
        data-delete-name="${escapeHtml(displayName)}"
        data-delete-size="${escapeHtml(sizeHuman)}"
        data-delete-isdir="${isDir ? "1" : "0"}"
        ${isProtected ? 'disabled title="受安全白名单保护，禁止删除"' : ""}
        aria-label="将${kindText} ${escapeHtml(displayName)} 移入回收站"
        class="focus-ring px-2.5 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:border-semantic-safe hover:text-semantic-safe transition-colors cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
      >
        移入回收站
      </button>

      <button
        type="button"
        data-delete-path="${escapeHtml(targetPath)}"
        data-delete-mode="permanent"
        data-delete-name="${escapeHtml(displayName)}"
        data-delete-size="${escapeHtml(sizeHuman)}"
        data-delete-isdir="${isDir ? "1" : "0"}"
        ${isProtected ? 'disabled title="受安全白名单保护，禁止删除"' : ""}
        aria-label="彻底删除${kindText} ${escapeHtml(displayName)}"
        class="focus-ring px-2.5 py-1.5 rounded-lg text-xs font-medium bg-semantic-danger/12 border border-semantic-danger/35 text-semantic-danger hover:bg-semantic-danger hover:text-white transition-colors cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
      >
        彻底删除
      </button>
    </div>
  `;
}

function updateAnalyzerProgressDOM() {
  const p = analyzerState.progress;
  const dirEl = document.getElementById("an-prog-dir");
  const bytesEl = document.getElementById("an-prog-bytes");
  const filesEl = document.getElementById("an-prog-files");
  const dirsEl = document.getElementById("an-prog-dirs");

  if (dirEl && p.currentDir) dirEl.textContent = p.currentDir;
  if (bytesEl) bytesEl.textContent = p.scannedHuman;
  if (filesEl) filesEl.textContent = `已扫描文件: ${p.scannedFiles.toLocaleString()}`;
  if (dirsEl) dirsEl.textContent = `已遍历目录: ${p.scannedDirs.toLocaleString()}`;
}

function bindAnalyzerEvents(root) {
  // 启动高速全盘分析
  root.querySelector("#an-btn-scan")?.addEventListener("click", async () => {
    analyzerState.stage = "scanning";
    analyzerState.progress = {
      currentDir: "C:\\",
      scannedFiles: 0,
      scannedDirs: 0,
      scannedBytes: 0,
      scannedHuman: "0 B",
    };
    renderAnalyzerWorkspace();

    try {
      const rep = await api.analyzeDiskSpace("C:\\");
      analyzerState.report = rep;
      analyzerState.currentDirNode = rep.rootTree;
      analyzerState.minSizeMB = 0;
      analyzerState.topFiles = rep.topFiles || [];
      analyzerState.stage = "ready";
      if (rep?.drive) updateStore({ drive: rep.drive });
      renderAnalyzerWorkspace();
    } catch (err) {
      analyzerState.stage = analyzerState.report ? "ready" : "idle";
      renderAnalyzerWorkspace();
      const msg = String(err || "");
      if (msg.toLowerCase().includes("canceled")) {
        showToast("已取消磁盘空间扫描", "info", 2200);
      } else {
        showToast(`空间扫描异常：${err}`, "danger", 4500);
      }
    }
  });

  // 取消正在进行的扫描
  root.querySelector("#an-btn-cancel")?.addEventListener("click", async () => {
    await api.cancelAnalyzeDiskSpace();
  });

  if (analyzerState.stage !== "ready" || !analyzerState.report) return;

  // 切换子标签页（目录占比 vs Top 100 大文件）
  root.querySelectorAll("[data-an-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.getAttribute("data-an-subtab");
      if (next && next !== analyzerState.subTab) {
        analyzerState.subTab = next;
        renderAnalyzerWorkspace();
      }
    });
  });

  // Top 100 大文件体积阈值筛选
  root.querySelectorAll("[data-size-filter]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mb = Number(btn.getAttribute("data-size-filter") || 0);
      analyzerState.minSizeMB = mb;
      try {
        analyzerState.topFiles = (await api.getTopLargeFiles(mb, 100)) || [];
        renderAnalyzerWorkspace();
      } catch (err) {
        showToast(`筛选大文件失败：${err}`, "danger");
      }
    });
  });

  // 目录树下钻与面包屑回退
  root.querySelectorAll("[data-drill-path]").forEach((el) => {
    el.addEventListener("click", async () => {
      const targetDir = el.getAttribute("data-drill-path");
      if (!targetDir) return;
      try {
        const view = await api.getAnalyzedDirectory(targetDir);
        if (view) {
          analyzerState.currentDirNode = view;
          renderAnalyzerWorkspace();
        }
      } catch (err) {
        showToast(`无法读取该目录快照：${err}`, "warn");
      }
    });
  });

  // 在资源管理器定位
  root.querySelectorAll("[data-reveal-path]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const p = btn.getAttribute("data-reveal-path");
      if (!p) return;
      try {
        await api.revealPathInExplorer(p);
      } catch (err) {
        showToast(`定位失败：${err}`, "danger");
      }
    });
  });

  // 移入回收站 或 彻底删除（强制二次确认 + 受白名单保护）
  root.querySelectorAll("[data-delete-path]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetPath = btn.getAttribute("data-delete-path");
      const mode = btn.getAttribute("data-delete-mode") || "permanent";
      const name = btn.getAttribute("data-delete-name") || targetPath;
      const sizeHuman = btn.getAttribute("data-delete-size") || "";
      const isDir = btn.getAttribute("data-delete-isdir") === "1";
      if (!targetPath) return;

      const isPermanent = mode === "permanent";
      const ok = await openConfirmModal({
        title: isPermanent ? `确认彻底删除该${isDir ? "目录" : "文件"}？` : `确认移入 Windows 回收站？`,
        description: `${name}（${sizeHuman}）`,
        warningItems: [
          `目标完整路径：${targetPath}`,
          isPermanent
            ? "彻底删除将直接从磁盘移除且不经过回收站，删除后无法恢复！"
            : "将调用 Windows Shell 移入回收站，如需反悔可在回收站中还原。",
        ],
        confirmText: isPermanent ? "确认彻底删除" : "确认移入回收站",
        tone: isPermanent ? "danger" : "warn",
      });
      if (!ok) return;

      try {
        const res = await api.deleteAnalyzedPath({
          targetPath,
          deleteMode: mode,
          confirmed: true,
        });
        if (res?.driveAfter) {
          updateStore({ drive: res.driveAfter });
        }

        // 从后端同步最新排行榜与当前目录节点，无需重新全盘扫描
        analyzerState.topFiles = (await api.getTopLargeFiles(analyzerState.minSizeMB, 100)) || [];
        if (analyzerState.currentDirNode?.path) {
          try {
            analyzerState.currentDirNode = await api.getAnalyzedDirectory(analyzerState.currentDirNode.path);
          } catch (_) {
            analyzerState.currentDirNode = await api.getAnalyzedDirectory("C:\\");
          }
        }
        renderAnalyzerWorkspace();
        showToast(
          `${isPermanent ? "已彻底删除" : "已移入回收站"}，释放 ${res?.freedHuman || sizeHuman}`,
          "success",
          3400
        );
      } catch (err) {
        showToast(`删除被拦截或失败：${err}`, "danger", 4800);
      }
    });
  });
}
