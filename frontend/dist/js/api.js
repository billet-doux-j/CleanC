// api.js — 统一封装 Wails Go 后端绑定与事件订阅，并在纯浏览器调试预览时提供无损 Mock 回退。

function getWailsApp() {
  if (window.go && window.go.main && window.go.main.App) {
    return window.go.main.App;
  }
  return null;
}

// 浏览器离线预览态本地内存状态（仅在脱离 Wails 宿主单独打开 HTML 调试样式时生效）
let previewConfig = {
  version: 1,
  firstRun: true,
  deleteMode: "permanent",
  enableAuditLog: true,
  deepClean: {
    enableWindowsUpdateCleanup: true,
    enableDismCleanup: true,
    enableHibernationManager: true,
  },
  autoClean: {
    enabled: false,
    frequency: "weekly",
    level: "safe",
    dayOfWeek: "SUN",
    dayOfMonth: 1,
    startTime: "12:30",
  },
};

let previewHibernation = {
  enabled: true,
  fileExists: true,
  hiberfilPath: "C:\\hiberfil.sys",
  sizeBytes: 6871947673,
  sizeHuman: "6.40 GB",
};

export const api = {
  isWailsRuntime() {
    return Boolean(getWailsApp());
  },

  async getBootstrapState() {
    const app = getWailsApp();
    if (app) {
      return await app.GetBootstrapState();
    }
    return {
      meta: {
        name: "CleanC",
        version: "1.0.0",
        goVersion: "go1.27 (preview)",
        os: "windows",
        arch: "amd64",
      },
      privilege: {
        isElevated: true,
        isAdminGroup: true,
        isAdmin: true,
      },
      firstRun: previewConfig.firstRun,
      config: structuredClone(previewConfig),
      drive: {
        drive: "C:\\",
        totalBytes: 322122547200,
        freeBytes: 98956046490,
        usedBytes: 223166500710,
        usedPercent: 69.28,
        totalHuman: "300.00 GB",
        usedHuman: "207.84 GB",
        freeHuman: "92.16 GB",
      },
      hibernation: structuredClone(previewHibernation),
      scheduler: {
        taskName: "CleanC_AutoSafeClean",
        registered: previewConfig.autoClean.enabled,
        nextRunTime: previewConfig.autoClean.enabled ? "2026/12/06 12:30:00" : "",
        statusText: previewConfig.autoClean.enabled ? "Ready" : "",
      },
      logsDir: "D:\\CleanC\\logs",
    };
  },

  async getDriveUsage() {
    const app = getWailsApp();
    if (app) return await app.GetDriveUsage();
    const b = await this.getBootstrapState();
    return b.drive;
  },

  async getConfig() {
    const app = getWailsApp();
    if (app) return await app.GetConfig();
    return structuredClone(previewConfig);
  },

  async saveConfig(cfg) {
    const app = getWailsApp();
    if (app) return await app.SaveConfig(cfg);
    previewConfig = structuredClone(cfg);
    previewConfig.autoClean.level = "safe";
    return structuredClone(previewConfig);
  },

  async completeOnboarding(cfg) {
    const app = getWailsApp();
    if (app) return await app.CompleteOnboarding(cfg);
    previewConfig = structuredClone(cfg);
    previewConfig.firstRun = false;
    previewConfig.autoClean.level = "safe";
    return structuredClone(previewConfig);
  },

  async getSchedulerStatus() {
    const app = getWailsApp();
    if (app) return await app.GetSchedulerStatus();
    return {
      taskName: "CleanC_AutoSafeClean",
      registered: previewConfig.autoClean.enabled,
      nextRunTime: previewConfig.autoClean.enabled ? "2026/12/06 12:30:00" : "",
      statusText: previewConfig.autoClean.enabled ? "Ready" : "",
    };
  },

  async getHibernationStatus() {
    const app = getWailsApp();
    if (app) return await app.GetHibernationStatus();
    return structuredClone(previewHibernation);
  },

  async setHibernationEnabled(enabled) {
    const app = getWailsApp();
    if (app) return await app.SetHibernationEnabled(enabled);
    const freed = !enabled && previewHibernation.fileExists ? previewHibernation.sizeBytes : 0;
    previewHibernation = {
      enabled,
      fileExists: enabled,
      hiberfilPath: "C:\\hiberfil.sys",
      sizeBytes: enabled ? 6871947673 : 0,
      sizeHuman: enabled ? "6.40 GB" : "0 B",
    };
    return {
      action: enabled ? "powercfg -h on" : "powercfg -h off",
      freedBytes: freed,
      freedHuman: freed > 0 ? "6.40 GB" : "0 B",
      status: structuredClone(previewHibernation),
    };
  },

  async openLogDirectory() {
    const app = getWailsApp();
    if (app) return await app.OpenLogDirectory();
  },

  async listAuditLogs() {
    const app = getWailsApp();
    if (app) return await app.ListAuditLogs();
    return [
      {
        name: "clean_20261128_154000.log",
        path: "D:\\CleanC\\logs\\clean_20261128_154000.log",
        sizeBytes: 2860,
        modTime: "2026-11-28T15:40:00+08:00",
      },
    ];
  },

  async readAuditLogContent(fileName) {
    const app = getWailsApp();
    if (app) return await app.ReadAuditLogContent(fileName);
    return `# CleanC Structured Cleanup Audit Log (Preview)\n# file=${fileName} | trigger=manual_ui | delete_mode=permanent | level=safe\n--------------------------------------------------------------------------------\n2026-11-28T15:40:00+08:00 | DELETED | category="user_temp" | bytes=645922816 | size="616.00 MB" | path="C:\\Users\\Lenovo\\AppData\\Local\\Temp\\tmp_a.tmp"\n2026-11-28T15:40:00+08:00 | SKIPPED | category="thumbnails" | reason="sharing violation (locked by running process)" | path="C:\\Users\\Lenovo\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_256.db"\n--------------------------------------------------------------------------------\n# SUMMARY | deleted_count=1842 | skipped_count=5 | freed_human="2.30 GB"\n`;
  },

  // 供 Task 3.2 / Task 3.3 直接复用的扫描、清理与分析接口
  async scanAllCleanItems() {
    const app = getWailsApp();
    if (app) return await app.ScanAllCleanItems();

    // 离线浏览器调试预览回退数据
    await new Promise((r) => setTimeout(r, 320));
    const safeCats = [
      {
        id: "user_temp",
        name: "用户临时文件",
        description: "当前账户日常运行软件解压与遗留的临时缓存（%TEMP%），正在使用的文件将自动跳过",
        tier: "safe",
        defaultChecked: true,
        itemCount: 418,
        sizeBytes: 645922816,
        sizeHuman: "616.00 MB",
        subItems: [
          {
            id: "user_temp:local",
            categoryId: "user_temp",
            name: "当前用户 Temp 目录",
            description: "%LOCALAPPDATA%\\Temp",
            kind: "directory",
            itemCount: 418,
            sizeBytes: 645922816,
            sizeHuman: "616.00 MB",
            samplePaths: ["C:\\Users\\Lenovo\\AppData\\Local\\Temp\\scoped_dir1024\\tmp_a.tmp"],
          },
        ],
      },
      {
        id: "browser_cache",
        name: "主流浏览器缓存",
        description: "Chrome、Edge、Firefox 网页图片与编译脚本缓存（严格保护书签、保存密码、历史与 Cookie）",
        tier: "safe",
        defaultChecked: true,
        itemCount: 1890,
        sizeBytes: 1288490188,
        sizeHuman: "1.20 GB",
        subItems: [
          {
            id: "browser_cache:chrome",
            categoryId: "browser_cache",
            name: "Google Chrome 网页与 GPU 缓存",
            description: "Chrome Cache / Code Cache / GPUCache",
            kind: "directory",
            itemCount: 1240,
            sizeBytes: 858993459,
            sizeHuman: "819.20 MB",
            samplePaths: ["C:\\Users\\Lenovo\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\Cache_Data\\f_0001"],
          },
          {
            id: "browser_cache:edge",
            categoryId: "browser_cache",
            name: "Microsoft Edge 网页与 GPU 缓存",
            description: "Edge Cache / Code Cache / GPUCache",
            kind: "directory",
            itemCount: 650,
            sizeBytes: 429496729,
            sizeHuman: "409.60 MB",
            samplePaths: ["C:\\Users\\Lenovo\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\Cache_Data\\data_1"],
          },
        ],
      },
      {
        id: "recycle_bin",
        name: "Windows 回收站",
        description: "已删除但仍占用 C 盘空间的回收站文件（仅清空 C 盘回收站）",
        tier: "safe",
        defaultChecked: true,
        itemCount: 24,
        sizeBytes: 536870912,
        sizeHuman: "512.00 MB",
        subItems: [
          {
            id: "recycle_bin:c_drive",
            categoryId: "recycle_bin",
            name: "C 盘回收站",
            description: "C:\\$Recycle.Bin",
            kind: "recycle_bin",
            itemCount: 24,
            sizeBytes: 536870912,
            sizeHuman: "512.00 MB",
            samplePaths: ["C:\\$Recycle.Bin"],
          },
        ],
      },
    ];

    const deepCats = [];
    if (previewConfig.deepClean.enableWindowsUpdateCleanup) {
      deepCats.push({
        id: "deep_windows_update",
        name: "Windows 更新安装缓存",
        description: "清理 C:\\Windows\\SoftwareDistribution\\Download 下已安装完毕的历史系统更新包",
        tier: "deep",
        defaultChecked: false,
        itemCount: 36,
        sizeBytes: 1610612736,
        sizeHuman: "1.50 GB",
        subItems: [
          {
            id: "deep_windows_update:download",
            categoryId: "deep_windows_update",
            name: "SoftwareDistribution\\Download 缓存包",
            description: "Windows Update 历史补丁安装缓存",
            kind: "directory",
            itemCount: 36,
            sizeBytes: 1610612736,
            sizeHuman: "1.50 GB",
            samplePaths: ["C:\\Windows\\SoftwareDistribution\\Download\\9f2a1d\\windows11.0-kb5043.cab"],
          },
        ],
      });
    }
    if (previewConfig.deepClean.enableDismCleanup) {
      deepCats.push({
        id: "deep_dism_winsxs",
        name: "WinSxS 冗余系统组件 (DISM)",
        description: "调用官方 Dism.exe /StartComponentCleanup 清理旧版本系统补丁备份（耗时约 1~5 分钟）",
        tier: "deep",
        defaultChecked: false,
        itemCount: 1,
        sizeBytes: 838860800,
        sizeHuman: "800.00 MB",
        subItems: [
          {
            id: "deep_dism_winsxs:cmd",
            categoryId: "deep_dism_winsxs",
            name: "官方 DISM 组件存储清理引擎",
            description: "Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart",
            kind: "system_cmd",
            itemCount: 1,
            sizeBytes: 838860800,
            sizeHuman: "800.00 MB",
          },
        ],
      });
    }
    if (previewConfig.deepClean.enableHibernationManager && previewHibernation.fileExists) {
      deepCats.push({
        id: "deep_hibernation",
        name: "系统休眠文件 (hiberfil.sys)",
        description: "通过 powercfg -h off 关闭休眠并移除 C:\\hiberfil.sys 释放数 GB 空间",
        tier: "deep",
        defaultChecked: false,
        itemCount: 1,
        sizeBytes: previewHibernation.sizeBytes,
        sizeHuman: previewHibernation.sizeHuman,
        subItems: [
          {
            id: "deep_hibernation:hiberfil",
            categoryId: "deep_hibernation",
            name: "C:\\hiberfil.sys 休眠镜像",
            description: "系统休眠内存镜像文件",
            kind: "directory",
            itemCount: 1,
            sizeBytes: previewHibernation.sizeBytes,
            sizeHuman: previewHibernation.sizeHuman,
            samplePaths: ["C:\\hiberfil.sys"],
          },
        ],
      });
    }

    const safeBytes = safeCats.reduce((acc, c) => acc + c.sizeBytes, 0);
    const deepBytes = deepCats.reduce((acc, c) => acc + c.sizeBytes, 0);
    const boot = await this.getBootstrapState();
    return {
      scannedAt: new Date().toISOString(),
      durationMs: 328,
      drive: boot.drive,
      totalItems: 2370,
      totalSizeBytes: safeBytes + deepBytes,
      totalSizeHuman: "10.60 GB",
      safeSizeBytes: safeBytes,
      safeSizeHuman: "2.30 GB",
      deepSizeBytes: deepBytes,
      deepSizeHuman: "8.70 GB",
      categories: [...safeCats, ...deepCats],
    };
  },

  async executeCleanItems(req) {
    const app = getWailsApp();
    if (app) return await app.ExecuteCleanItems(req);

    const hasDeep = (req.selectedIds || []).some((id) => String(id).startsWith("deep_"));
    if (hasDeep && !req.confirmDeepRisk) {
      throw new Error("sysopt: explicit risk confirmation is required before executing deep cleanup items");
    }
    await new Promise((r) => setTimeout(r, 450));
    const boot = await this.getBootstrapState();
    return {
      summary: {
        sessionId: "20261128-154000",
        logFilePath: previewConfig.enableAuditLog ? "D:\\CleanC\\logs\\clean_20261128_154000.log" : "",
        startedAt: new Date().toISOString(),
        endedAt: new Date().toISOString(),
        durationMs: 452,
        deletedCount: 1842,
        skippedCount: 5,
        systemCount: hasDeep ? 1 : 0,
        freedBytes: 2471283916,
        freedHuman: "2.30 GB",
      },
      categoryStats: [],
      driveAfter: boot.drive,
    };
  },

  async analyzeWinSxSStore() {
    const app = getWailsApp();
    if (app) return await app.AnalyzeWinSxSStore();
    await new Promise((r) => setTimeout(r, 400));
    return {
      cleanupRecommended: true,
      rawOutput: "Component Store Cleanup Recommended : Yes (Preview)",
      durationMs: 400,
    };
  },

  async cancelCleanOperation() {
    const app = getWailsApp();
    if (app && typeof app.CancelCleanOperation === "function") {
      return await app.CancelCleanOperation();
    }
  },

  async analyzeDiskSpace(rootPath = "C:\\") {
    const app = getWailsApp();
    if (app) return await app.AnalyzeDiskSpace(rootPath);

    // 离线浏览器调试预览回退数据
    await new Promise((r) => setTimeout(r, 380));
    const boot = await this.getBootstrapState();
    return {
      rootPath: "C:\\",
      scannedAt: new Date().toISOString(),
      durationMs: 1420,
      drive: boot.drive,
      totalFiles: 318420,
      totalDirs: 42150,
      totalScanBytes: 223166500710,
      totalScanHuman: "207.84 GB",
      rootTree: {
        name: "C:\\",
        path: "C:\\",
        sizeBytes: 223166500710,
        sizeHuman: "207.84 GB",
        directBytes: 15032385536,
        directHuman: "14.00 GB",
        fileCount: 318420,
        percentOfRoot: 100,
        percentOfParent: 100,
        protected: true,
        protectRule: "DRIVE_ROOT",
        protectReason: "磁盘根目录受核心安全白名单保护",
        hasChildren: true,
        children: [
          {
            name: "Users",
            path: "C:\\Users",
            sizeBytes: 96636764160,
            sizeHuman: "90.00 GB",
            directBytes: 0,
            directHuman: "0 B",
            fileCount: 142000,
            percentOfRoot: 43.3,
            percentOfParent: 43.3,
            protected: true,
            protectRule: "PROTECTED_ANCESTOR",
            protectReason: "包含个人文档目录的上级容器受保护",
            hasChildren: true,
          },
          {
            name: "Program Files",
            path: "C:\\Program Files",
            sizeBytes: 59055800320,
            sizeHuman: "55.00 GB",
            directBytes: 0,
            directHuman: "0 B",
            fileCount: 78500,
            percentOfRoot: 26.46,
            percentOfParent: 26.46,
            protected: true,
            protectRule: "PROGRAM_FILES",
            protectReason: "Program Files 受硬编码白名单保护",
            hasChildren: true,
          },
          {
            name: "Windows",
            path: "C:\\Windows",
            sizeBytes: 38654705664,
            sizeHuman: "36.00 GB",
            directBytes: 32212254,
            directHuman: "30.72 MB",
            fileCount: 91200,
            percentOfRoot: 17.32,
            percentOfParent: 17.32,
            protected: true,
            protectRule: "PROTECTED_ANCESTOR",
            protectReason: "Windows 系统目录受保护",
            hasChildren: true,
          },
          {
            name: "NVIDIA",
            path: "C:\\NVIDIA",
            sizeBytes: 6442450944,
            sizeHuman: "6.00 GB",
            directBytes: 0,
            directHuman: "0 B",
            fileCount: 1840,
            percentOfRoot: 2.89,
            percentOfParent: 2.89,
            protected: false,
            hasChildren: true,
          },
        ],
      },
      topFiles: [
        {
          rank: 1,
          name: "pagefile.sys",
          path: "C:\\pagefile.sys",
          dirPath: "C:\\",
          extension: ".sys",
          sizeBytes: 8589934592,
          sizeHuman: "8.00 GB",
          percentOfRoot: 3.85,
          modTime: "2026-11-28T08:00:00+08:00",
          protected: true,
          protectRule: "SYSTEM_CORE",
          protectReason: "系统虚拟内存交换文件受保护",
        },
        {
          rank: 2,
          name: "ubuntu-24.04.1-desktop-amd64.iso",
          path: "C:\\Users\\Lenovo\\Downloads\\ubuntu-24.04.1-desktop-amd64.iso",
          dirPath: "C:\\Users\\Lenovo\\Downloads",
          extension: ".iso",
          sizeBytes: 6120328396,
          sizeHuman: "5.70 GB",
          percentOfRoot: 2.74,
          modTime: "2026-11-10T19:22:00+08:00",
          protected: false,
        },
        {
          rank: 3,
          name: "566.14-notebook-win10-win11-64bit-international-dch-whql.exe",
          path: "C:\\Users\\Lenovo\\Downloads\\566.14-notebook-win10-win11-64bit-international-dch-whql.exe",
          dirPath: "C:\\Users\\Lenovo\\Downloads",
          extension: ".exe",
          sizeBytes: 734003200,
          sizeHuman: "700.00 MB",
          percentOfRoot: 0.33,
          modTime: "2026-11-18T11:15:00+08:00",
          protected: false,
        },
        {
          rank: 4,
          name: "crash_dump_game.dmp",
          path: "C:\\Users\\Lenovo\\AppData\\Local\\CrashDumps\\crash_dump_game.dmp",
          dirPath: "C:\\Users\\Lenovo\\AppData\\Local\\CrashDumps",
          extension: ".dmp",
          sizeBytes: 262144000,
          sizeHuman: "250.00 MB",
          percentOfRoot: 0.12,
          modTime: "2026-11-25T21:04:00+08:00",
          protected: false,
        },
      ],
    };
  },

  async cancelAnalyzeDiskSpace() {
    const app = getWailsApp();
    if (app) return await app.CancelAnalyzeDiskSpace();
  },

  async getAnalyzedDirectory(dirPath) {
    const app = getWailsApp();
    if (app) return await app.GetAnalyzedDirectory(dirPath);
    const rep = await this.analyzeDiskSpace("C:\\");
    return rep.rootTree;
  },

  async getTopLargeFiles(minSizeMB, limit) {
    const app = getWailsApp();
    if (app) return await app.GetTopLargeFiles(minSizeMB, limit);
    const rep = await this.analyzeDiskSpace("C:\\");
    const minBytes = Number(minSizeMB || 0) * 1024 * 1024;
    return rep.topFiles.filter((f) => f.sizeBytes >= minBytes).slice(0, limit || 100);
  },

  async revealPathInExplorer(targetPath) {
    const app = getWailsApp();
    if (app) return await app.RevealPathInExplorer(targetPath);
  },

  async deleteAnalyzedPath(req) {
    const app = getWailsApp();
    if (app) return await app.DeleteAnalyzedPath(req);
    const boot = await this.getBootstrapState();
    return {
      targetPath: req.targetPath,
      deletedCount: 1,
      skippedCount: 0,
      freedBytes: 262144000,
      freedHuman: "250.00 MB",
      summary: { freedHuman: "250.00 MB" },
      driveAfter: boot.drive,
    };
  },

  onEvent(eventName, callback) {
    if (window.runtime && typeof window.runtime.EventsOn === "function") {
      window.runtime.EventsOn(eventName, callback);
      return () => {
        if (window.runtime && typeof window.runtime.EventsOff === "function") {
          window.runtime.EventsOff(eventName);
        }
      };
    }
    return () => {};
  },
};
