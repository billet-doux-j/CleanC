// main.js — CleanC 前端主框架入口：初始化全局状态、渲染侧边栏与顶栏指示器、管理视图切换并触发首次启动引导弹窗。

import { initAnalyzerView, renderAnalyzerWorkspace } from "./analyzer.js";
import { api } from "./api.js";
import { initCleanerView, renderCleanerWorkspace } from "./cleaner.js";
import { openAuditLogsModal } from "./logs_modal.js";
import { openOnboardingModal } from "./onboarding.js";
import { renderSettingsView } from "./settings.js";
import { store, subscribeStore, updateStore } from "./state.js";
import { showToast } from "./ui.js";

const TAB_TITLES = {
  cleaner: "分级安全清理",
  analyzer: "C 盘大文件与目录空间分析",
  settings: "系统设置",
};

export function switchTab(tabName) {
  if (!TAB_TITLES[tabName]) return;
  updateStore({ activeTab: tabName });

  document.querySelectorAll("[data-view-panel]").forEach((panel) => {
    const isTarget = panel.getAttribute("data-view-panel") === tabName;
    panel.classList.toggle("hidden", !isTarget);
  });

  document.querySelectorAll(".nav-tab-btn").forEach((btn) => {
    const active = btn.getAttribute("data-nav-tab") === tabName;
    if (active) {
      btn.className =
        "nav-tab-btn focus-ring w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium bg-semantic-accent/15 text-ink-primary border border-semantic-accent/35 transition-colors duration-150 cursor-pointer";
      btn.setAttribute("aria-current", "page");
    } else {
      btn.className =
        "nav-tab-btn focus-ring w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium text-ink-muted hover:text-ink-primary hover:bg-[#21262D]/60 border border-transparent transition-colors duration-150 cursor-pointer";
      btn.removeAttribute("aria-current");
    }
  });

  const titleEl = document.getElementById("header-page-title");
  if (titleEl) {
    titleEl.textContent = TAB_TITLES[tabName];
  }

  if (tabName === "cleaner") {
    renderCleanerWorkspace();
  } else if (tabName === "analyzer") {
    renderAnalyzerWorkspace();
  } else if (tabName === "settings") {
    renderSettingsView();
  }
}

function syncChromeShell(state) {
  // 版本号
  const verEl = document.getElementById("sidebar-version");
  if (verEl && state.meta?.version) {
    verEl.textContent = `v${state.meta.version}`;
  }

  // 侧边栏迷你 C 盘容量卡
  if (state.drive) {
    const pct = Number(state.drive.usedPercent || 0);
    const pctEl = document.getElementById("sidebar-drive-pct");
    const barEl = document.getElementById("sidebar-drive-bar");
    const capEl = document.getElementById("sidebar-drive-caption");

    if (pctEl) pctEl.textContent = `${pct.toFixed(1)}%`;
    if (barEl) {
      barEl.style.width = `${Math.min(Math.max(pct, 2), 100)}%`;
      barEl.className = `h-full rounded-full transition-all duration-300 ${
        pct >= 90 ? "bg-semantic-danger" : pct >= 78 ? "bg-semantic-warn" : "bg-semantic-accent"
      }`;
    }
    if (capEl) {
      capEl.textContent = `可用 ${state.drive.freeHuman} / 共 ${state.drive.totalHuman}`;
    }
  }

  // 顶栏默认删除模式胶囊
  if (state.config) {
    const isRecycle = state.config.deleteMode === "recycle_bin";
    const dotEl = document.getElementById("header-delete-mode-dot");
    const txtEl = document.getElementById("header-delete-mode-text");
    if (dotEl) {
      dotEl.className = `w-1.5 h-1.5 rounded-full ${isRecycle ? "bg-semantic-safe" : "bg-semantic-accent"}`;
    }
    if (txtEl) {
      txtEl.textContent = isRecycle ? "默认模式: 移入回收站缓冲" : "默认模式: 直接彻底删除";
    }
  }

  // 顶栏 UAC 管理员权限状态徽章
  const adminBadge = document.getElementById("header-admin-badge");
  if (adminBadge && state.privilege) {
    if (state.privilege.isAdmin) {
      adminBadge.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-semantic-safe/15 border border-semantic-safe/35 text-semantic-safe";
      adminBadge.innerHTML = `
        <svg class="w-3.5 h-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
        <span>管理员权限已就绪</span>
      `;
    } else {
      adminBadge.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-semantic-warn/15 border border-semantic-warn/35 text-semantic-warn";
      adminBadge.title = "部分系统级清理（如 Windows\\Temp、DISM、休眠管理）需以管理员身份运行";
      adminBadge.innerHTML = `
        <svg class="w-3.5 h-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        <span>标准用户模式（受限）</span>
      `;
    }
  }
}

async function bootstrapApp() {
  // 绑定侧边栏导航点击
  document.querySelectorAll(".nav-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.getAttribute("data-nav-tab");
      if (tab) switchTab(tab);
    });
  });

  // 顶栏删除模式胶囊点击直达设置页
  document.getElementById("header-delete-mode-pill")?.addEventListener("click", () => {
    switchTab("settings");
  });

  // 侧边栏底部点击“清理日志”呼出可追溯审计日志查看器（内含一键打开 logs 目录）
  document.getElementById("btn-quick-open-logs")?.addEventListener("click", () => {
    openAuditLogsModal();
  });

  subscribeStore(syncChromeShell);
  initCleanerView({ onOpenSettings: () => switchTab("settings") });
  initAnalyzerView();
  switchTab("cleaner");

  try {
    const boot = await api.getBootstrapState();
    updateStore({
      meta: boot.meta,
      privilege: boot.privilege,
      firstRun: boot.firstRun,
      config: boot.config,
      drive: boot.drive,
      hibernation: boot.hibernation,
      scheduler: boot.scheduler,
      logsDir: boot.logsDir,
    });

    // 若本地 config.json 不存在或 firstRun === true，自动弹出首次启动深色引导向导
    if (boot.firstRun) {
      openOnboardingModal({
        allowCancel: false,
        onCompleted: () => {
          if (store.activeTab === "settings") {
            renderSettingsView();
          }
        },
      });
    }
  } catch (err) {
    showToast(`初始化状态读取失败：${err}`, "danger", 5000);
  }
}

window.addEventListener("DOMContentLoaded", bootstrapApp);
