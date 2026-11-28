// logs_modal.js — 历史清理审计日志列表与内嵌查看器模态框
// 支持查看 logs/ 目录下最近生成的所有结构化 .log 文件明细，或一键在 Explorer 打开日志文件夹。

import { api } from "./api.js";
import { escapeHtml, formatBytes, showToast, trapModalFocus } from "./ui.js";

export async function openAuditLogsModal() {
  const backdrop = document.getElementById("logs-modal");
  const box = document.getElementById("logs-dialog-box");
  if (!backdrop || !box) return;

  backdrop.classList.remove("hidden");
  backdrop.classList.add("flex");

  box.innerHTML = `
    <div class="px-6 py-4 border-b border-border flex items-center justify-between gap-4 shrink-0">
      <div>
        <h3 id="logs-modal-title" class="text-base font-semibold text-ink-primary">可追溯清理审计日志</h3>
        <p class="text-xs text-ink-muted mt-0.5">每次清理自动记录删除路径、释放字节数与占用跳过原因（保存在程序同级 logs/ 目录）</p>
      </div>
      <div class="flex items-center gap-2">
        <button
          id="lg-btn-open-folder"
          type="button"
          class="focus-ring inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-canvas border border-border text-ink-primary hover:bg-[#21262D] transition-colors cursor-pointer"
        >
          <svg class="w-3.5 h-3.5 text-ink-muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
          </svg>
          <span>在资源管理器打开</span>
        </button>
        <button
          id="lg-btn-close"
          type="button"
          aria-label="关闭日志查看器"
          class="focus-ring p-1.5 rounded-lg text-ink-muted hover:text-ink-primary hover:bg-canvas transition-colors cursor-pointer"
        >
          <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
          </svg>
        </button>
      </div>
    </div>

    <div class="flex-1 min-h-0 flex flex-col sm:flex-row divide-y sm:divide-y-0 sm:divide-x divide-border">
      <!-- 左侧日志文件列表 -->
      <div id="lg-file-list" class="w-full sm:w-64 shrink-0 overflow-y-auto p-3 space-y-1 bg-canvas/40">
        <div class="text-xs text-ink-muted p-3">正在加载日志文件列表...</div>
      </div>

      <!-- 右侧日志内容阅读区 -->
      <div class="flex-1 min-w-0 min-h-0 flex flex-col bg-canvas">
        <div id="lg-preview-header" class="px-4 py-2 border-b border-border text-xs font-mono text-ink-muted truncate shrink-0">
          请选择左侧日志文件查看详情
        </div>
        <pre id="lg-preview-body" class="flex-1 overflow-auto p-4 text-xs font-mono text-ink-primary/90 leading-relaxed whitespace-pre-wrap break-all select-text">暂无内容</pre>
      </div>
    </div>
  `;

  let releaseTrap = null;
  const close = () => {
    backdrop.classList.add("hidden");
    backdrop.classList.remove("flex");
    if (releaseTrap) releaseTrap();
  };

  releaseTrap = trapModalFocus(backdrop, box, { onEscape: close });
  box.querySelector("#lg-btn-close")?.addEventListener("click", close);
  box.querySelector("#lg-btn-open-folder")?.addEventListener("click", async () => {
    try {
      await api.openLogDirectory();
      showToast("已在资源管理器中打开 logs 目录", "info", 2200);
    } catch (err) {
      showToast(`打开日志目录失败：${err}`, "danger");
    }
  });

  const listEl = box.querySelector("#lg-file-list");
  const headerEl = box.querySelector("#lg-preview-header");
  const bodyEl = box.querySelector("#lg-preview-body");

  try {
    const logs = (await api.listAuditLogs()) || [];
    if (logs.length === 0) {
      listEl.innerHTML = `<div class="p-4 text-xs text-ink-muted leading-relaxed">当前尚无历史清理日志文件。执行一次清理后，生成的 <code class="font-mono">.log</code> 文件将自动展示在此处。</div>`;
      bodyEl.textContent = "尚无审计日志记录。";
      return;
    }

    const selectLog = async (fileName) => {
      listEl.querySelectorAll("[data-log-name]").forEach((btn) => {
        const active = btn.getAttribute("data-log-name") === fileName;
        btn.className = active
          ? "focus-ring w-full text-left px-3 py-2.5 rounded-lg bg-semantic-accent/15 border border-semantic-accent/35 text-ink-primary transition-colors cursor-pointer"
          : "focus-ring w-full text-left px-3 py-2.5 rounded-lg hover:bg-surface border border-transparent text-ink-muted hover:text-ink-primary transition-colors cursor-pointer";
      });
      headerEl.textContent = fileName;
      bodyEl.textContent = "正在读取日志内容...";
      try {
        const text = await api.readAuditLogContent(fileName);
        bodyEl.textContent = text || "(空文件)";
      } catch (err) {
        bodyEl.textContent = `读取日志失败: ${err}`;
      }
    };

    listEl.innerHTML = logs
      .map(
        (item) => `
        <button type="button" data-log-name="${escapeHtml(item.name)}" class="focus-ring w-full text-left px-3 py-2.5 rounded-lg border border-transparent text-ink-muted cursor-pointer">
          <div class="text-xs font-mono font-medium truncate text-ink-primary">${escapeHtml(item.name)}</div>
          <div class="text-[11px] text-ink-muted mt-0.5 flex items-center justify-between">
            <span>${formatBytes(item.sizeBytes)}</span>
            <span>${escapeHtml((item.modTime || "").replace("T", " ").slice(0, 19))}</span>
          </div>
        </button>
      `
      )
      .join("");

    listEl.querySelectorAll("[data-log-name]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const name = btn.getAttribute("data-log-name");
        if (name) selectLog(name);
      });
    });

    await selectLog(logs[0].name);
  } catch (err) {
    listEl.innerHTML = `<div class="p-3 text-xs text-semantic-danger">加载日志列表失败：${escapeHtml(String(err))}</div>`;
  }
}
