// state.js — 轻量响应式全局应用状态容器，供导航栏、设置面板、清理工作台与空间分析共享状态。

const listeners = new Set();

export const store = {
  activeTab: "cleaner", // "cleaner" | "analyzer" | "settings"
  meta: { name: "CleanC", version: "0.1.0" },
  privilege: { isElevated: false, isAdminGroup: false, isAdmin: false },
  firstRun: false,
  config: null,
  drive: null,
  hibernation: null,
  scheduler: null,
  logsDir: "",
};

export function updateStore(partial) {
  Object.assign(store, partial);
  for (const fn of listeners) {
    try {
      fn(store);
    } catch (err) {
      console.error("[CleanC store listener error]", err);
    }
  }
}

export function subscribeStore(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
