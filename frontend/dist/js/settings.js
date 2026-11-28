// settings.js — 【系统设置】完整视图模块
// 涵盖：删除模式切换、清理审计日志开关与一键打开日志目录、三项系统深度瘦身开关、hiberfil.sys 实时休眠释放/恢复控制器、schtasks 计划任务配置及硬编码白名单公示。

import { api } from "./api.js";
import { openAuditLogsModal } from "./logs_modal.js";
import { openOnboardingModal } from "./onboarding.js";
import { store, updateStore } from "./state.js";
import { bindToggleSwitch, escapeHtml, openConfirmModal, renderToggleSwitch, showToast } from "./ui.js";

const WEEK_OPTIONS = [
  { value: "SUN", label: "每周日" },
  { value: "MON", label: "每周一" },
  { value: "TUE", label: "每周二" },
  { value: "WED", label: "每周三" },
  { value: "THU", label: "每周四" },
  { value: "FRI", label: "每周五" },
  { value: "SAT", label: "每周六" },
];

const PROTECTED_WHITELIST_PATHS = [
  "A:\\ .. Z:\\（所有磁盘驱动器根目录）",
  "C:\\Windows\\System32 & SysWOW64 & Boot",
  "C:\\Windows\\WinSxS（仅允许通过官方 DISM 清理）",
  "C:\\hiberfil.sys（仅允许通过 powercfg 开关管理）",
  "C:\\Program Files & C:\\Program Files (x86)",
  "C:\\Users\\<所有用户>\\Documents / Desktop / Pictures / Videos / OneDrive",
  "Chrome / Edge / Firefox 书签、密码库与 Cookie 数据库",
];

export function renderSettingsView() {
  const root = document.getElementById("settings-view-root");
  if (!root || !store.config) return;

  const cfg = structuredClone(store.config);
  const hib = store.hibernation || { enabled: false, fileExists: false, sizeBytes: 0, sizeHuman: "0 B" };
  const sched = store.scheduler || { registered: false, taskName: "CleanC_AutoSafeClean" };
  const isAdmin = Boolean(store.privilege?.isAdmin);

  root.innerHTML = `
    <div class="space-y-6 pb-8">
      <!-- 1. 清理模式与审计日志设置 -->
      <section class="bg-surface border border-border rounded-xl p-6 space-y-5">
        <div class="flex items-center justify-between border-b border-border pb-3.5">
          <div>
            <h2 class="text-base font-semibold text-ink-primary">清理安全模式与可追溯日志</h2>
            <p class="text-xs text-ink-muted mt-0.5">控制文件删除默认缓冲策略与本地结构化审计记录</p>
          </div>
          <button
            id="st-btn-reopen-onboarding"
            type="button"
            class="focus-ring px-3 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-muted hover:text-ink-primary hover:border-[#484F58] transition-colors cursor-pointer"
          >
            重新运行配置向导
          </button>
        </div>

        <!-- 删除模式二选一卡片 -->
        <div class="space-y-2">
          <span class="block text-xs font-medium text-ink-muted">默认文件删除方式</span>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="默认文件删除方式">
            <button
              type="button"
              data-del-mode="permanent"
              class="st-del-mode-card focus-ring text-left rounded-xl p-4 border transition-colors cursor-pointer ${
                cfg.deleteMode === "permanent"
                  ? "bg-semantic-accent/10 border-semantic-accent text-ink-primary"
                  : "bg-canvas border-border text-ink-muted hover:border-[#484F58]"
              }"
            >
              <div class="flex items-center justify-between">
                <span class="text-sm font-semibold text-ink-primary">直接彻底删除（默认）</span>
                <span class="text-[11px] px-2 py-0.5 rounded-full bg-semantic-accent/15 text-semantic-accent">立即释放空间</span>
              </div>
              <p class="text-xs text-ink-muted mt-1.5 leading-relaxed">
                直接移除临时缓存与垃圾文件，跳过回收站中转，立刻释放 C 盘可用容量。
              </p>
            </button>

            <button
              type="button"
              data-del-mode="recycle_bin"
              class="st-del-mode-card focus-ring text-left rounded-xl p-4 border transition-colors cursor-pointer ${
                cfg.deleteMode === "recycle_bin"
                  ? "bg-semantic-safe/10 border-semantic-safe text-ink-primary"
                  : "bg-canvas border-border text-ink-muted hover:border-[#484F58]"
              }"
            >
              <div class="flex items-center justify-between">
                <span class="text-sm font-semibold text-ink-primary">先移入回收站缓冲</span>
                <span class="text-[11px] px-2 py-0.5 rounded-full bg-semantic-safe/15 text-semantic-safe">支持反悔恢复</span>
              </div>
              <p class="text-xs text-ink-muted mt-1.5 leading-relaxed">
                调用 Windows Shell API 将待清理文件移入回收站，确认系统运行无异常后再清空。
              </p>
            </button>
          </div>
        </div>

        <!-- 审计日志开关与打开目录 -->
        <div class="pt-4 border-t border-border flex flex-wrap items-center justify-between gap-4">
          <div class="space-y-1 min-w-0 flex-1">
            <div class="text-sm font-medium text-ink-primary">每次清理生成本地结构化 .log 审计日志</div>
            <p class="text-xs text-ink-muted">
              保存在程序同级 <code class="font-mono text-ink-primary/90">logs/</code> 目录下，完整记录清理模式、删除路径、释放字节数与占用跳过原因。
            </p>
          </div>
          <div class="flex items-center gap-3 shrink-0">
            <button
              id="st-btn-view-logs"
              type="button"
              class="focus-ring inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer"
            >
              <span>查看历史日志</span>
            </button>
            <button
              id="st-btn-open-logs"
              type="button"
              class="focus-ring inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer"
            >
              <svg class="w-3.5 h-3.5 text-ink-muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
              </svg>
              <span>打开日志目录</span>
            </button>
            ${renderToggleSwitch({
              id: "st-sw-auditlog",
              checked: cfg.enableAuditLog,
              label: "生成清理审计日志文件",
            })}
          </div>
        </div>
      </section>

      <!-- 2. 系统级深度瘦身开关 + 休眠文件一键释放/恢复卡片 -->
      <section class="bg-surface border border-border rounded-xl p-6 space-y-5">
        <div class="border-b border-border pb-3.5">
          <h2 class="text-base font-semibold text-ink-primary">系统级深度瘦身能力与休眠管理</h2>
          <p class="text-xs text-ink-muted mt-0.5">控制主界面【深度清理】层级显示的高级清理项，或在此直接管理休眠镜像文件</p>
        </div>

        <div class="rounded-xl bg-canvas border border-border divide-y divide-border">
          <div class="p-4 flex items-center justify-between gap-4">
            <div class="space-y-0.5">
              <div class="text-sm font-medium text-ink-primary">允许清理 Windows 更新安装缓存（SoftwareDistribution\\Download）</div>
              <p class="text-xs text-ink-muted">开启后在主界面深度清理列表提供选项（默认不勾选）</p>
            </div>
            ${renderToggleSwitch({
              id: "st-sw-wu",
              checked: cfg.deepClean.enableWindowsUpdateCleanup,
              label: "允许清理 Windows 更新缓存",
            })}
          </div>

          <div class="p-4 flex items-center justify-between gap-4">
            <div class="space-y-0.5">
              <div class="text-sm font-medium text-ink-primary">允许调用官方 DISM 清理 WinSxS 冗余组件</div>
              <p class="text-xs text-ink-muted">开启后支持通过 Dism.exe /StartComponentCleanup 回收旧版补丁备份</p>
            </div>
            ${renderToggleSwitch({
              id: "st-sw-dism",
              checked: cfg.deepClean.enableDismCleanup,
              label: "允许调用 DISM 清理 WinSxS 组件",
            })}
          </div>

          <div class="p-4 flex items-center justify-between gap-4">
            <div class="space-y-0.5">
              <div class="text-sm font-medium text-ink-primary">允许管理休眠文件 hiberfil.sys</div>
              <p class="text-xs text-ink-muted">支持通过 powercfg -h off/on 释放或恢复休眠占用的数 GB 空间</p>
            </div>
            ${renderToggleSwitch({
              id: "st-sw-hib",
              checked: cfg.deepClean.enableHibernationManager,
              label: "允许管理休眠文件 hiberfil.sys",
            })}
          </div>
        </div>

        <!-- 休眠文件实时状态与快捷释放/恢复操作卡 -->
        <div class="rounded-xl bg-canvas border border-border p-4 flex flex-wrap items-center justify-between gap-4">
          <div class="space-y-1">
            <div class="flex items-center gap-2">
              <span class="text-sm font-medium text-ink-primary">本机休眠镜像状态（C:\\hiberfil.sys）</span>
              <span class="text-xs px-2 py-0.5 rounded-full font-medium ${
                hib.enabled
                  ? "bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/30"
                  : "bg-semantic-safe/15 text-semantic-safe border border-semantic-safe/30"
              }">
                ${hib.enabled ? `休眠已开启 · 占用 ${escapeHtml(hib.sizeHuman)}` : "休眠已关闭 · 0 B 占用"}
              </span>
            </div>
            <p class="text-xs text-ink-muted">
              关闭休眠可立即释放内存等比级的 C 盘空间（台式机与不常用休眠的笔记本推荐关闭；随时可在此一键恢复）。
            </p>
          </div>
          <div>
            <button
              id="st-btn-toggle-hib"
              type="button"
              ${!isAdmin ? 'title="需要管理员权限执行 powercfg"' : ""}
              class="focus-ring px-3.5 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                hib.enabled
                  ? "bg-semantic-warn/15 text-semantic-warn border border-semantic-warn/40 hover:bg-semantic-warn/25"
                  : "bg-surface text-ink-primary border border-border hover:bg-[#21262D]"
              }"
            >
              ${hib.enabled ? "关闭休眠并释放空间 (powercfg -h off)" : "恢复开启系统休眠 (powercfg -h on)"}
            </button>
          </div>
        </div>
      </section>

      <!-- 3. 定时静默安全清理（Windows 任务计划程序 schtasks） -->
      <section class="bg-surface border border-border rounded-xl p-6 space-y-5">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3.5">
          <div>
            <h2 class="text-base font-semibold text-ink-primary">定时静默安全清理（Windows 任务计划程序）</h2>
            <p class="text-xs text-ink-muted mt-0.5">
              底层注册 <code class="font-mono text-ink-primary/90">${escapeHtml(sched.taskName || "CleanC_AutoSafeClean")}</code> 计划任务，绝不写注册表开机自启，绝不常驻系统托盘
            </p>
          </div>
          <span class="text-xs px-2.5 py-1 rounded-full border ${
            sched.registered
              ? "bg-semantic-safe/15 border-semantic-safe/35 text-semantic-safe"
              : "bg-canvas border-border text-ink-muted"
          }">
            ${
              sched.registered
                ? `已注册计划任务${sched.nextRunTime ? ` · 下次: ${escapeHtml(sched.nextRunTime)}` : ""}`
                : "当前未注册后台计划任务"
            }
          </span>
        </div>

        <div class="space-y-4">
          <div class="flex items-center justify-between gap-4">
            <div class="space-y-0.5">
              <div class="text-sm font-medium text-ink-primary">启用定时静默清理</div>
              <p class="text-xs text-ink-muted">仅自动清理零风险【安全清理】项（Temp 临时文件、回收站、浏览器纯缓存等）</p>
            </div>
            ${renderToggleSwitch({
              id: "st-sw-autoclean",
              checked: cfg.autoClean.enabled,
              label: "启用定时静默安全清理",
              warnStyle: true,
            })}
          </div>

          <div id="st-sched-controls" class="${cfg.autoClean.enabled ? "grid" : "hidden"} grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-border">
            <div>
              <label for="st-sel-freq" class="block text-xs text-ink-muted mb-1">清理周期</label>
              <select id="st-sel-freq" class="dark-input w-full cursor-pointer">
                <option value="weekly" ${cfg.autoClean.frequency === "weekly" ? "selected" : ""}>每周执行 (Weekly)</option>
                <option value="monthly" ${cfg.autoClean.frequency === "monthly" ? "selected" : ""}>每月执行 (Monthly)</option>
              </select>
            </div>

            <div id="st-wrap-dow" class="${cfg.autoClean.frequency === "monthly" ? "hidden" : "block"}">
              <label for="st-sel-dow" class="block text-xs text-ink-muted mb-1">触发星期</label>
              <select id="st-sel-dow" class="dark-input w-full cursor-pointer">
                ${WEEK_OPTIONS.map(
                  (w) => `<option value="${w.value}" ${cfg.autoClean.dayOfWeek === w.value ? "selected" : ""}>${w.label}</option>`
                ).join("")}
              </select>
            </div>

            <div id="st-wrap-dom" class="${cfg.autoClean.frequency === "monthly" ? "block" : "hidden"}">
              <label for="st-sel-dom" class="block text-xs text-ink-muted mb-1">每月日期</label>
              <select id="st-sel-dom" class="dark-input w-full cursor-pointer">
                ${Array.from({ length: 28 }, (_, i) => i + 1)
                  .map((d) => `<option value="${d}" ${cfg.autoClean.dayOfMonth === d ? "selected" : ""}>每月 ${d} 日</option>`)
                  .join("")}
              </select>
            </div>

            <div>
              <label for="st-inp-time" class="block text-xs text-ink-muted mb-1">触发时间</label>
              <input id="st-inp-time" type="time" value="${escapeHtml(cfg.autoClean.startTime || "12:30")}" class="dark-input w-full" />
            </div>
          </div>

          <div class="flex justify-end pt-2">
            <button
              id="st-btn-save-all"
              type="button"
              class="focus-ring px-5 py-2 rounded-lg text-sm font-medium bg-semantic-accent hover:bg-[#3b8bfd] text-white transition-colors cursor-pointer"
            >
              保存设置并同步系统状态
            </button>
          </div>
        </div>
      </section>

      <!-- 4. 硬编码安全防误删白名单透明公示 -->
      <section class="bg-surface border border-border rounded-xl p-6 space-y-3">
        <div class="flex items-center gap-2">
          <svg class="w-4 h-4 text-semantic-safe shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
          <h2 class="text-sm font-semibold text-ink-primary">底层硬编码防误删白名单保护中（不可关闭）</h2>
        </div>
        <p class="text-xs text-ink-muted">
          CleanC 在文件操作最底层内置路径规范化与重解析点防穿透拦截器，任何模式均严禁删除以下受保护区域：
        </p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
          ${PROTECTED_WHITELIST_PATHS.map(
            (p) => `<div class="px-3 py-2 rounded-lg bg-canvas border border-border text-xs font-mono text-ink-muted truncate" title="${escapeHtml(p)}">${escapeHtml(p)}</div>`
          ).join("")}
        </div>
      </section>
    </div>
  `;

  // 绑定事件逻辑
  const persistImmediate = async (successMsg = "设置已自动保存") => {
    try {
      const saved = await api.saveConfig(cfg);
      const latestSched = await api.getSchedulerStatus();
      updateStore({ config: saved, scheduler: latestSched });
      showToast(successMsg, "success", 2200);
      renderSettingsView();
    } catch (err) {
      showToast(`保存失败：${err}`, "danger", 4800);
      renderSettingsView();
    }
  };

  // 删除模式卡片点击立即切换保存
  root.querySelectorAll(".st-del-mode-card").forEach((card) => {
    card.addEventListener("click", () => {
      const nextMode = card.getAttribute("data-del-mode");
      if (nextMode && nextMode !== cfg.deleteMode) {
        cfg.deleteMode = nextMode;
        persistImmediate(`默认删除模式已切换为：${nextMode === "recycle_bin" ? "先移入回收站" : "直接彻底删除"}`);
      }
    });
  });

  bindToggleSwitch(root.querySelector("#st-sw-auditlog"), (val) => {
    cfg.enableAuditLog = val;
    persistImmediate(val ? "已开启清理审计日志记录" : "已关闭清理审计日志生成");
  });

  bindToggleSwitch(root.querySelector("#st-sw-wu"), (val) => {
    cfg.deepClean.enableWindowsUpdateCleanup = val;
    persistImmediate();
  });
  bindToggleSwitch(root.querySelector("#st-sw-dism"), (val) => {
    cfg.deepClean.enableDismCleanup = val;
    persistImmediate();
  });
  bindToggleSwitch(root.querySelector("#st-sw-hib"), (val) => {
    cfg.deepClean.enableHibernationManager = val;
    persistImmediate();
  });

  // 计划任务区域表单状态维护（点击“保存设置并同步系统状态”统一同步 schtasks）
  bindToggleSwitch(root.querySelector("#st-sw-autoclean"), (val) => {
    cfg.autoClean.enabled = val;
    root.querySelector("#st-sched-controls")?.classList.toggle("hidden", !val);
    root.querySelector("#st-sched-controls")?.classList.toggle("grid", val);
  });

  const freqSelect = root.querySelector("#st-sel-freq");
  freqSelect?.addEventListener("change", () => {
    cfg.autoClean.frequency = freqSelect.value;
    const monthly = freqSelect.value === "monthly";
    root.querySelector("#st-wrap-dow")?.classList.toggle("hidden", monthly);
    root.querySelector("#st-wrap-dom")?.classList.toggle("hidden", !monthly);
  });
  root.querySelector("#st-sel-dow")?.addEventListener("change", (e) => {
    cfg.autoClean.dayOfWeek = e.target.value;
  });
  root.querySelector("#st-sel-dom")?.addEventListener("change", (e) => {
    cfg.autoClean.dayOfMonth = Number(e.target.value) || 1;
  });
  root.querySelector("#st-inp-time")?.addEventListener("change", (e) => {
    if (e.target.value) cfg.autoClean.startTime = e.target.value.slice(0, 5);
  });

  const saveAllBtn = root.querySelector("#st-btn-save-all");
  saveAllBtn?.addEventListener("click", async () => {
    saveAllBtn.disabled = true;
    saveAllBtn.textContent = "正在同步计划任务...";
    await persistImmediate(cfg.autoClean.enabled ? "设置已保存，Windows 定时安全清理计划已生效" : "设置已保存，后台定时计划任务已确保关闭");
  });

  // 查看内嵌审计日志列表 / 打开日志目录
  root.querySelector("#st-btn-view-logs")?.addEventListener("click", () => {
    openAuditLogsModal();
  });
  root.querySelector("#st-btn-open-logs")?.addEventListener("click", async () => {
    try {
      await api.openLogDirectory();
      showToast("已在资源管理器打开 logs 审计目录", "info", 2200);
    } catch (err) {
      showToast(`打开日志目录失败：${err}`, "danger");
    }
  });

  // 重新打开引导向导
  root.querySelector("#st-btn-reopen-onboarding")?.addEventListener("click", () => {
    openOnboardingModal({
      allowCancel: true,
      onCompleted: () => renderSettingsView(),
    });
  });

  // 一键关闭或恢复系统休眠文件
  root.querySelector("#st-btn-toggle-hib")?.addEventListener("click", async () => {
    if (!isAdmin) {
      showToast("执行 powercfg 开关休眠文件需要以管理员身份运行 CleanC", "warn", 4200);
      return;
    }

    const targetEnable = !hib.enabled;
    if (!targetEnable) {
      const ok = await openConfirmModal({
        title: "确认关闭系统休眠并释放空间？",
        description: `将调用系统官方 powercfg -h off 移除 C:\\hiberfil.sys（预计立即释放 ${hib.sizeHuman}）。`,
        warningItems: [
          "关闭后系统将停用“休眠（Hibernate）”与基于休眠镜像的快速启动，不影响常规“睡眠（Sleep）”。",
          "您随时可回到此设置面板点击“恢复开启系统休眠”无损还原。",
        ],
        confirmText: "确认关闭并释放空间",
        tone: "warn",
      });
      if (!ok) return;
    }

    try {
      const res = await api.setHibernationEnabled(targetEnable);
      const latestDrive = await api.getDriveUsage();
      updateStore({
        hibernation: res.status,
        drive: latestDrive,
      });
      showToast(
        targetEnable ? "已恢复开启系统休眠 (powercfg -h on)" : `已关闭休眠，成功释放 ${res.freedHuman} C 盘空间`,
        "success",
        3800
      );
      renderSettingsView();
    } catch (err) {
      showToast(`休眠状态切换失败：${err}`, "danger", 4800);
    }
  });
}
