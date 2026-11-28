// ui.js — 公共深色极简 UI 工具集：无障碍模态焦点捕获（Focus Trap）、确认弹窗、Toast 提示与格式化函数。

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = n;
  for (const unit of units) {
    val /= 1024;
    if (val < 1024 || unit === "TB") {
      return `${val.toFixed(2)} ${unit}`;
    }
  }
  return `${n} B`;
}

export function escapeHtml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// 渲染无障碍 Switch 拨动按钮 HTML
export function renderToggleSwitch({ id, checked, label, warnStyle = false, disabled = false }) {
  const cls = warnStyle ? "toggle-switch toggle-switch-warn" : "toggle-switch";
  return `
    <button
      type="button"
      id="${escapeHtml(id)}"
      role="switch"
      aria-checked="${checked ? "true" : "false"}"
      aria-label="${escapeHtml(label)}"
      ${disabled ? "disabled" : ""}
      class="${cls}"
    >
      <span class="toggle-thumb"></span>
    </button>
  `;
}

export function bindToggleSwitch(btnEl, onChange) {
  if (!btnEl) return;
  btnEl.addEventListener("click", () => {
    if (btnEl.disabled) return;
    const next = btnEl.getAttribute("aria-checked") !== "true";
    btnEl.setAttribute("aria-checked", next ? "true" : "false");
    if (typeof onChange === "function") {
      onChange(next);
    }
  });
}

// 非打扰式右下角 Toast 通知
export function showToast(message, variant = "info", durationMs = 3400) {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const palette = {
    success: {
      border: "border-semantic-safe/50",
      iconColor: "text-semantic-safe",
      svg: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`,
    },
    warn: {
      border: "border-semantic-warn/50",
      iconColor: "text-semantic-warn",
      svg: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    },
    danger: {
      border: "border-semantic-danger/55",
      iconColor: "text-semantic-danger",
      svg: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
    },
    info: {
      border: "border-semantic-accent/45",
      iconColor: "text-semantic-accent",
      svg: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`,
    },
  };

  const style = palette[variant] || palette.info;
  const toast = document.createElement("div");
  toast.className = `pointer-events-auto bg-surface border ${style.border} rounded-xl px-4 py-3 shadow-xl flex items-start gap-3 text-sm text-ink-primary transition-opacity duration-200`;
  toast.innerHTML = `
    <span class="${style.iconColor} mt-0.5">${style.svg}</span>
    <p class="flex-1 leading-snug break-words">${escapeHtml(message)}</p>
  `;

  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 200);
  }, durationMs);
}

// 模态框键盘焦点陷阱管理（遵循 WCAG / UI Pro Max: 打开移入焦点、Tab 循环锁定、关闭归还焦点）
export function trapModalFocus(backdropEl, dialogBoxEl, { onEscape = null } = {}) {
  const opener = document.activeElement;

  const handleKeyDown = (e) => {
    if (e.key === "Escape" && typeof onEscape === "function") {
      e.preventDefault();
      onEscape();
      return;
    }
    if (e.key !== "Tab") return;

    const focusables = Array.from(dialogBoxEl.querySelectorAll(FOCUSABLE_SELECTOR));
    if (focusables.length === 0) {
      e.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  backdropEl.addEventListener("keydown", handleKeyDown);
  requestAnimationFrame(() => {
    const focusables = dialogBoxEl.querySelectorAll(FOCUSABLE_SELECTOR);
    if (focusables.length > 0) {
      focusables[0].focus();
    }
  });

  return () => {
    backdropEl.removeEventListener("keydown", handleKeyDown);
    if (opener && typeof opener.focus === "function" && document.contains(opener)) {
      opener.focus();
    }
  };
}

// 通用深色风险确认模态框（供休眠开关、深度清理与大文件彻底删除共用）
export function openConfirmModal({
  title,
  description,
  warningItems = [],
  confirmText = "确认执行",
  cancelText = "取消",
  tone = "warn", // "warn" | "danger"
}) {
  return new Promise((resolve) => {
    const backdrop = document.getElementById("confirm-modal");
    const box = document.getElementById("confirm-dialog-box");
    if (!backdrop || !box) {
      resolve(false);
      return;
    }

    const isDanger = tone === "danger";
    const badgeClasses = isDanger
      ? "bg-semantic-danger/15 border-semantic-danger/35 text-semantic-danger"
      : "bg-semantic-warn/15 border-semantic-warn/35 text-semantic-warn";
    const confirmBtnClasses = isDanger
      ? "bg-semantic-danger hover:bg-[#ff645c] text-white"
      : "bg-semantic-warn hover:bg-[#e0a629] text-[#0D1117] font-semibold";

    const listHtml =
      warningItems.length > 0
        ? `<ul class="mt-3 space-y-1.5 rounded-lg bg-canvas border border-border p-3 text-xs text-ink-muted">
            ${warningItems.map((item) => `<li class="flex items-start gap-2"><span class="text-semantic-warn">•</span><span>${escapeHtml(item)}</span></li>`).join("")}
           </ul>`
        : "";

    box.innerHTML = `
      <div class="flex items-start gap-3.5">
        <div class="w-9 h-9 rounded-lg border ${badgeClasses} flex items-center justify-center shrink-0" aria-hidden="true">
          <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
            <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/>
            <line x1="12" y1="9" x2="12" y2="13"/>
            <line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
        </div>
        <div class="min-w-0 flex-1">
          <h3 id="confirm-modal-title" class="text-base font-semibold text-ink-primary">${escapeHtml(title)}</h3>
          <p class="text-sm text-ink-muted mt-1.5 leading-relaxed">${escapeHtml(description)}</p>
          ${listHtml}
        </div>
      </div>
      <div class="mt-6 flex items-center justify-end gap-2.5">
        <button id="confirm-btn-cancel" type="button" class="focus-ring px-4 py-2 rounded-lg text-sm font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer">
          ${escapeHtml(cancelText)}
        </button>
        <button id="confirm-btn-ok" type="button" class="focus-ring px-4 py-2 rounded-lg text-sm font-medium ${confirmBtnClasses} transition-colors cursor-pointer">
          ${escapeHtml(confirmText)}
        </button>
      </div>
    `;

    backdrop.classList.remove("hidden");
    backdrop.classList.add("flex");

    let releaseTrap = null;
    const closeWith = (ans) => {
      backdrop.classList.add("hidden");
      backdrop.classList.remove("flex");
      if (releaseTrap) releaseTrap();
      resolve(ans);
    };

    releaseTrap = trapModalFocus(backdrop, box, { onEscape: () => closeWith(false) });
    box.querySelector("#confirm-btn-cancel")?.addEventListener("click", () => closeWith(false));
    box.querySelector("#confirm-btn-ok")?.addEventListener("click", () => closeWith(true));
  });
}
