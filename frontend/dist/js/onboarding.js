// onboarding.js — 首次启动引导向导（First-Run Onboarding Modal）
// 当本地 config.json 不存在或 firstRun == true 时弹出，所有开关均由用户自主决定，后续可在【系统设置】随时更改。

import { api } from "./api.js";
import { store, updateStore } from "./state.js";
import { bindToggleSwitch, escapeHtml, renderToggleSwitch, showToast, trapModalFocus } from "./ui.js";

const DAY_OF_WEEK_OPTIONS = [
  { value: "SUN", label: "每周日 (推荐)" },
  { value: "MON", label: "每周一" },
  { value: "TUE", label: "每周二" },
  { value: "WED", label: "每周三" },
  { value: "THU", label: "每周四" },
  { value: "FRI", label: "每周五" },
  { value: "SAT", label: "每周六" },
];

export function openOnboardingModal({ onCompleted = null, allowCancel = false } = {}) {
  const backdrop = document.getElementById("onboarding-modal");
  const box = document.getElementById("onboarding-dialog-box");
  if (!backdrop || !box || !store.config) return;

  // 克隆工作草稿，默认严格匹配需求（3项深度能力默认开启，定时清理默认关闭）
  const draft = structuredClone(store.config);
  const isAdmin = Boolean(store.privilege?.isAdmin);
  const hibSizeHint =
    store.hibernation?.fileExists && store.hibernation?.sizeBytes > 0
      ? `（检测到本机 hiberfil.sys 当前占用 ${store.hibernation.sizeHuman}）`
      : "";

  box.innerHTML = `
    <!-- 头部 -->
    <div class="px-6 pt-6 pb-4 border-b border-border flex items-start justify-between gap-4">
      <div>
        <div class="inline-flex items-center gap-2 px-2.5 py-0.5 rounded-full text-xs font-medium bg-semantic-accent/15 text-semantic-accent border border-semantic-accent/30 mb-2">
          <span>首次运行初始化配置</span>
        </div>
        <h2 id="onboarding-title" class="text-lg font-semibold text-ink-primary">欢迎使用 CleanC 轻量级 C 盘清理工具</h2>
        <p class="text-xs text-ink-muted mt-1">
          请确认您的深度瘦身能力范围与自动清理偏好。以下所有选项后续均可随时在【系统设置】中修改。
        </p>
      </div>
      ${
        allowCancel
          ? `<button id="ob-btn-close" type="button" aria-label="关闭向导" class="focus-ring p-1.5 rounded-lg text-ink-muted hover:text-ink-primary hover:bg-canvas transition-colors cursor-pointer">
              <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
             </button>`
          : ""
      }
    </div>

    <!-- 主体滚动配置区 -->
    <div class="px-6 py-5 overflow-y-auto space-y-5 flex-1">
      <!-- 模块一：系统级深度瘦身开关（默认开启） -->
      <section class="space-y-3" aria-labelledby="ob-sec-deep">
        <div class="flex items-center justify-between">
          <h3 id="ob-sec-deep" class="text-sm font-semibold text-ink-primary flex items-center gap-2">
            <span class="w-1.5 h-4 rounded-full bg-semantic-warn"></span>
            <span>一、系统级深度瘦身能力开关</span>
          </h3>
          <span class="text-[11px] text-ink-muted">开启后仅在主界面提供选项，扫描时默认不勾选</span>
        </div>

        <div class="rounded-xl bg-canvas border border-border divide-y divide-border">
          <!-- 1. Windows Update 缓存 -->
          <div class="p-4 flex items-start justify-between gap-4">
            <div class="space-y-1 min-w-0">
              <div class="text-sm font-medium text-ink-primary">清理 Windows 更新缓存</div>
              <p class="text-xs text-ink-muted leading-relaxed">
                扫描 <code class="text-ink-primary/90 font-mono">C:\\Windows\\SoftwareDistribution\\Download</code> 历史更新安装包，清理时自动安全暂停并恢复更新服务。
              </p>
            </div>
            ${renderToggleSwitch({
              id: "ob-sw-wu",
              checked: draft.deepClean.enableWindowsUpdateCleanup,
              label: "开启清理 Windows 更新缓存能力",
            })}
          </div>

          <!-- 2. DISM WinSxS 冗余组件 -->
          <div class="p-4 flex items-start justify-between gap-4">
            <div class="space-y-1 min-w-0">
              <div class="text-sm font-medium text-ink-primary">调用 DISM 清理 WinSxS 冗余组件</div>
              <p class="text-xs text-ink-muted leading-relaxed">
                通过官方 <code class="text-ink-primary/90 font-mono">Dism.exe /online /Cleanup-Image /StartComponentCleanup</code> 回收旧版系统补丁备份。
              </p>
            </div>
            ${renderToggleSwitch({
              id: "ob-sw-dism",
              checked: draft.deepClean.enableDismCleanup,
              label: "开启 DISM 清理 WinSxS 组件能力",
            })}
          </div>

          <!-- 3. 休眠文件 hiberfil.sys 管理 -->
          <div class="p-4 flex items-start justify-between gap-4">
            <div class="space-y-1 min-w-0">
              <div class="text-sm font-medium text-ink-primary">一键管理休眠文件 hiberfil.sys ${escapeHtml(hibSizeHint)}</div>
              <p class="text-xs text-ink-muted leading-relaxed">
                支持通过 <code class="text-ink-primary/90 font-mono">powercfg -h off/on</code> 释放或随时恢复数 GB 系统休眠镜像文件。
              </p>
            </div>
            ${renderToggleSwitch({
              id: "ob-sw-hib",
              checked: draft.deepClean.enableHibernationManager,
              label: "开启休眠文件 hiberfil.sys 管理能力",
            })}
          </div>
        </div>
      </section>

      <!-- 模块二：定时自动静默清理（默认关闭） -->
      <section class="space-y-3" aria-labelledby="ob-sec-sched">
        <div class="flex items-center justify-between">
          <h3 id="ob-sec-sched" class="text-sm font-semibold text-ink-primary flex items-center gap-2">
            <span class="w-1.5 h-4 rounded-full bg-semantic-accent"></span>
            <span>二、定时自动静默清理配置（默认关闭）</span>
          </h3>
          <span class="text-[11px] px-2 py-0.5 rounded bg-[#21262D] text-ink-muted border border-border">零开机自启 · 零托盘常驻</span>
        </div>

        <div class="rounded-xl bg-canvas border border-border p-4 space-y-4">
          <div class="flex items-start justify-between gap-4">
            <div class="space-y-1 min-w-0">
              <div class="text-sm font-medium text-ink-primary">启用 Windows 任务计划定时清理</div>
              <p class="text-xs text-ink-muted leading-relaxed">
                底层仅通过系统原生 <code class="text-ink-primary/90 font-mono">schtasks</code> 按周期单次运行即退出，且<strong>强制仅执行零风险【安全清理】项</strong>。
              </p>
            </div>
            ${renderToggleSwitch({
              id: "ob-sw-autoclean",
              checked: draft.autoClean.enabled,
              label: "启用定时自动静默清理",
              warnStyle: true,
            })}
          </div>

          <!-- 展开式周期设置 -->
          <div id="ob-sched-details" class="${draft.autoClean.enabled ? "block" : "hidden"} pt-3 border-t border-border space-y-3">
            ${
              !isAdmin
                ? `<div class="rounded-lg bg-semantic-warn/10 border border-semantic-warn/35 px-3 py-2 text-xs text-semantic-warn">
                    当前进程未获管理员提权，注册系统计划任务可能受阻。建议保持关闭，或以管理员身份运行后开启。
                   </div>`
                : ""
            }
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label for="ob-sel-freq" class="block text-xs text-ink-muted mb-1">执行周期</label>
                <select id="ob-sel-freq" class="dark-input w-full cursor-pointer">
                  <option value="weekly" ${draft.autoClean.frequency === "weekly" ? "selected" : ""}>每周执行 (Weekly)</option>
                  <option value="monthly" ${draft.autoClean.frequency === "monthly" ? "selected" : ""}>每月执行 (Monthly)</option>
                </select>
              </div>

              <div id="ob-wrap-dow" class="${draft.autoClean.frequency === "monthly" ? "hidden" : "block"}">
                <label for="ob-sel-dow" class="block text-xs text-ink-muted mb-1">触发星期</label>
                <select id="ob-sel-dow" class="dark-input w-full cursor-pointer">
                  ${DAY_OF_WEEK_OPTIONS.map(
                    (o) => `<option value="${o.value}" ${draft.autoClean.dayOfWeek === o.value ? "selected" : ""}>${o.label}</option>`
                  ).join("")}
                </select>
              </div>

              <div id="ob-wrap-dom" class="${draft.autoClean.frequency === "monthly" ? "block" : "hidden"}">
                <label for="ob-sel-dom" class="block text-xs text-ink-muted mb-1">每月日期</label>
                <select id="ob-sel-dom" class="dark-input w-full cursor-pointer">
                  ${Array.from({ length: 28 }, (_, idx) => idx + 1)
                    .map((d) => `<option value="${d}" ${draft.autoClean.dayOfMonth === d ? "selected" : ""}>每月 ${d} 日</option>`)
                    .join("")}
                </select>
              </div>

              <div>
                <label for="ob-inp-time" class="block text-xs text-ink-muted mb-1">触发时间</label>
                <input id="ob-inp-time" type="time" value="${escapeHtml(draft.autoClean.startTime || "12:30")}" class="dark-input w-full" />
              </div>
            </div>

            <div class="flex items-center justify-between text-xs text-ink-muted bg-surface px-3 py-2 rounded-lg border border-border">
              <span>定时清理执行范围</span>
              <span class="text-semantic-safe font-medium">仅限安全清理项（已硬编码锁定）</span>
            </div>
          </div>
        </div>
      </section>
    </div>

    <!-- 底部操作栏 -->
    <div class="px-6 py-4 border-t border-border bg-canvas/60 flex items-center justify-between gap-4">
      <div class="text-xs text-ink-muted">
        默认删除方式：<span class="text-ink-primary font-medium">${draft.deleteMode === "recycle_bin" ? "移入回收站缓冲" : "直接彻底删除"}</span>（可在设置中切换）
      </div>
      <div class="flex items-center gap-2.5">
        ${
          allowCancel
            ? `<button id="ob-btn-cancel" type="button" class="focus-ring px-4 py-2 rounded-lg text-sm font-medium bg-surface border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer">取消</button>`
            : ""
        }
        <button
          id="ob-btn-submit"
          type="button"
          class="focus-ring px-5 py-2 rounded-lg text-sm font-medium bg-semantic-safe hover:bg-[#36b54e] text-white transition-colors cursor-pointer"
        >
          保存配置并开始使用
        </button>
      </div>
    </div>
  `;

  backdrop.classList.remove("hidden");
  backdrop.classList.add("flex");

  let releaseTrap = null;
  const closeModal = () => {
    backdrop.classList.add("hidden");
    backdrop.classList.remove("flex");
    if (releaseTrap) releaseTrap();
  };

  releaseTrap = trapModalFocus(backdrop, box, {
    onEscape: allowCancel ? closeModal : null,
  });

  // 绑定拨动开关与表单联动
  bindToggleSwitch(box.querySelector("#ob-sw-wu"), (val) => {
    draft.deepClean.enableWindowsUpdateCleanup = val;
  });
  bindToggleSwitch(box.querySelector("#ob-sw-dism"), (val) => {
    draft.deepClean.enableDismCleanup = val;
  });
  bindToggleSwitch(box.querySelector("#ob-sw-hib"), (val) => {
    draft.deepClean.enableHibernationManager = val;
  });
  bindToggleSwitch(box.querySelector("#ob-sw-autoclean"), (val) => {
    draft.autoClean.enabled = val;
    const detailsEl = box.querySelector("#ob-sched-details");
    if (detailsEl) {
      detailsEl.classList.toggle("hidden", !val);
    }
  });

  const freqEl = box.querySelector("#ob-sel-freq");
  const dowWrap = box.querySelector("#ob-wrap-dow");
  const domWrap = box.querySelector("#ob-wrap-dom");
  freqEl?.addEventListener("change", () => {
    draft.autoClean.frequency = freqEl.value;
    const isMonthly = freqEl.value === "monthly";
    dowWrap?.classList.toggle("hidden", isMonthly);
    domWrap?.classList.toggle("hidden", !isMonthly);
  });

  box.querySelector("#ob-sel-dow")?.addEventListener("change", (e) => {
    draft.autoClean.dayOfWeek = e.target.value;
  });
  box.querySelector("#ob-sel-dom")?.addEventListener("change", (e) => {
    draft.autoClean.dayOfMonth = Number(e.target.value) || 1;
  });
  box.querySelector("#ob-inp-time")?.addEventListener("change", (e) => {
    if (e.target.value) draft.autoClean.startTime = e.target.value.slice(0, 5);
  });

  box.querySelector("#ob-btn-close")?.addEventListener("click", closeModal);
  box.querySelector("#ob-btn-cancel")?.addEventListener("click", closeModal);

  const submitBtn = box.querySelector("#ob-btn-submit");
  submitBtn?.addEventListener("click", async () => {
    submitBtn.disabled = true;
    submitBtn.textContent = "正在保存配置...";
    try {
      const saved = await api.completeOnboarding(draft);
      const schedStatus = await api.getSchedulerStatus();
      updateStore({
        firstRun: false,
        config: saved,
        scheduler: schedStatus,
      });
      closeModal();
      showToast("初始化配置已保存", "success");
      if (typeof onCompleted === "function") onCompleted(saved);
    } catch (err) {
      submitBtn.disabled = false;
      submitBtn.textContent = "保存配置并开始使用";
      showToast(`保存配置失败：${err}`, "danger", 4800);
    }
  });
}
