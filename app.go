package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"cleanc/internal/analyzer"
	"cleanc/internal/cleaner"
	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
	"cleanc/internal/scheduler"
	"cleanc/internal/sysopt"

	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// AppMeta 描述应用基础元信息，用于前后端绑定连通性校验。
type AppMeta struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	GoVersion string `json:"goVersion"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// BootstrapState 聚合前端冷启动所需的全部初始状态（权限、首次引导标记、当前配置、C盘占用、休眠状态与计划任务状态）。
type BootstrapState struct {
	Meta        AppMeta                  `json:"meta"`
	Privilege   safety.PrivilegeStatus   `json:"privilege"`
	FirstRun    bool                     `json:"firstRun"`
	Config      config.AppConfig         `json:"config"`
	Drive       cleaner.DriveUsage       `json:"drive"`
	Hibernation sysopt.HibernationStatus `json:"hibernation"`
	Scheduler   scheduler.TaskStatus     `json:"scheduler"`
	LogsDir     string                   `json:"logsDir"`
}

// UnifiedCleanRequest 描述主界面发起的分级清理请求（支持同时包含安全清理项与经过二次风险确认的深度清理项）。
type UnifiedCleanRequest struct {
	SelectedIDs     []string `json:"selectedIds"`
	DeleteMode      string   `json:"deleteMode,omitempty"` // 为空时使用 config.json 中的默认删除模式
	ConfirmDeepRisk bool     `json:"confirmDeepRisk"`      // 勾选任何 deep_* 项时必须为 true，否则后端强制拒绝执行
}

// App 是 Wails 前后端通信的核心桥接结构体（Phase 1 + Phase 2 全模块已挂载完毕）。
type App struct {
	ctx            context.Context
	baseDir        string
	guard          *safety.Guard
	cfgMgr         *config.Manager
	sched          *scheduler.Manager
	logMgr         *logger.Manager
	cleanerEngine  *cleaner.Engine
	sysoptMgr      *sysopt.Manager
	analyzerEngine *analyzer.Engine

	analyzeCancelMu sync.Mutex
	analyzeCancel   context.CancelFunc

	opMu           sync.Mutex
	nextOpID       uint64
	activeOps      map[uint64]context.CancelFunc
	cleanOpCancels map[uint64]context.CancelFunc
}

// NewApp 创建并初始化挂载了全部后端核心引擎的 App 实例。
func NewApp() *App {
	baseDir := resolveAppBaseDir()
	guard := safety.DefaultGuard()
	cfgMgr, _ := config.NewManager(baseDir)
	schedMgr, _ := scheduler.NewManager()
	logMgr, _ := logger.NewManager(baseDir)
	cleanEng := cleaner.NewEngine(cleaner.WithGuard(guard))
	sysMgr := sysopt.NewManager(sysopt.WithGuard(guard))
	anaEng := analyzer.NewEngine(analyzer.WithGuard(guard))

	return &App{
		baseDir:        baseDir,
		guard:          guard,
		cfgMgr:         cfgMgr,
		sched:          schedMgr,
		logMgr:         logMgr,
		cleanerEngine:  cleanEng,
		sysoptMgr:      sysMgr,
		analyzerEngine: anaEng,
	}
}

func resolveAppBaseDir() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return filepath.Dir(exe)
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		return wd
	}
	return "."
}

// startup 在 Wails 窗口就绪时触发，保存运行时上下文。
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

// shutdown 在应用退出前触发，优雅取消所有正在执行的扫描、清理及外部子进程（如 DISM / powercfg / schtasks），绝不阻塞窗口关闭。
func (a *App) shutdown(ctx context.Context) {
	_ = ctx
	a.CancelAnalyzeDiskSpace()
	a.CancelAllOperations()
}

func (a *App) beginTrackedOp(isCleanOrDISM bool) (context.Context, context.CancelFunc) {
	opCtx, cancel := context.WithCancel(a.runtimeCtx())

	a.opMu.Lock()
	if a.activeOps == nil {
		a.activeOps = make(map[uint64]context.CancelFunc)
	}
	if a.cleanOpCancels == nil {
		a.cleanOpCancels = make(map[uint64]context.CancelFunc)
	}
	a.nextOpID++
	id := a.nextOpID
	a.activeOps[id] = cancel
	if isCleanOrDISM {
		a.cleanOpCancels[id] = cancel
	}
	a.opMu.Unlock()

	var once sync.Once
	done := func() {
		once.Do(func() {
			a.opMu.Lock()
			delete(a.activeOps, id)
			delete(a.cleanOpCancels, id)
			a.opMu.Unlock()
			cancel()
		})
	}
	return opCtx, done
}

// CancelCleanOperation 供前端用户主动中止正在进行的扫描、清理或 DISM 诊断子进程树。
func (a *App) CancelCleanOperation() {
	a.opMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(a.cleanOpCancels))
	for id, fn := range a.cleanOpCancels {
		cancels = append(cancels, fn)
		delete(a.cleanOpCancels, id)
	}
	a.opMu.Unlock()

	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
}

// CancelAllOperations 立即取消当前进程内挂载的全部后台操作与外部子进程树（用于窗口关闭与极端退出兜底）。
func (a *App) CancelAllOperations() {
	a.opMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(a.activeOps))
	for id, fn := range a.activeOps {
		cancels = append(cancels, fn)
		delete(a.activeOps, id)
		delete(a.cleanOpCancels, id)
	}
	a.opMu.Unlock()

	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
}

// GetAppMeta 返回应用元信息。
func (a *App) GetAppMeta() AppMeta {
	return AppMeta{
		Name:      "CleanC",
		Version:   "1.0.0",
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

// GetBootstrapState 一次性返回前端主界面与首次启动向导所需的完整初始化状态。
func (a *App) GetBootstrapState() (BootstrapState, error) {
	cfg, err := a.cfgMgr.Load()
	if err != nil {
		return BootstrapState{}, err
	}
	firstRun, _ := a.cfgMgr.IsFirstRun()
	driveUsage, _ := cleaner.GetDriveUsage(`C:\`)
	hibStatus := a.sysoptMgr.GetHibernationStatus()
	var schedStatus scheduler.TaskStatus
	if a.sched != nil {
		opCtx, done := a.beginTrackedOp(false)
		schedStatus, _ = a.sched.QueryStatusContext(opCtx)
		done()
	}

	return BootstrapState{
		Meta:        a.GetAppMeta(),
		Privilege:   safety.CheckPrivilege(),
		FirstRun:    firstRun,
		Config:      cfg,
		Drive:       driveUsage,
		Hibernation: hibStatus,
		Scheduler:   schedStatus,
		LogsDir:     a.logMgr.LogsDir(),
	}, nil
}

// GetDriveUsage 实时读取 C 盘空间占用信息（总容量、已用、可用及百分比）。
func (a *App) GetDriveUsage() (cleaner.DriveUsage, error) {
	return cleaner.GetDriveUsage(`C:\`)
}

// CheckAdminPrivilege 返回当前进程的 Windows UAC 管理员权限状态。
func (a *App) CheckAdminPrivilege() safety.PrivilegeStatus {
	return safety.CheckPrivilege()
}

// InspectPathSafety 校验指定路径是否受核心安全白名单保护，返回规范化路径及拦截原因。
func (a *App) InspectPathSafety(targetPath string) safety.Decision {
	return a.guard.Inspect(targetPath)
}

// GetConfig 读取当前本地配置（若首次运行尚未落盘则返回默认配置，其中 firstRun = true）。
func (a *App) GetConfig() (config.AppConfig, error) {
	return a.cfgMgr.Load()
}

// SaveConfig 同步 Windows 计划任务配置并原子落盘保存 config.json。
func (a *App) SaveConfig(cfg config.AppConfig) (config.AppConfig, error) {
	cfg.Sanitize()
	if a.sched != nil {
		opCtx, done := a.beginTrackedOp(false)
		err := a.sched.SyncContext(opCtx, cfg.AutoClean)
		done()
		if err != nil {
			return cfg, err
		}
	}
	return a.cfgMgr.Save(cfg)
}

// CompleteOnboarding 完成首次启动引导配置：同步计划任务、将 firstRun 设为 false 并持久化 config.json。
func (a *App) CompleteOnboarding(cfg config.AppConfig) (config.AppConfig, error) {
	cfg.FirstRun = false
	return a.SaveConfig(cfg)
}

// GetSchedulerStatus 查询 Windows 任务计划程序中 CleanC 自动清理任务的真实注册状态。
func (a *App) GetSchedulerStatus() (scheduler.TaskStatus, error) {
	if a.sched == nil {
		return scheduler.TaskStatus{TaskName: scheduler.DefaultTaskName, Registered: false}, nil
	}
	opCtx, done := a.beginTrackedOp(false)
	defer done()
	return a.sched.QueryStatusContext(opCtx)
}

// GetHibernationStatus 查询系统休眠开关与 C:\hiberfil.sys 实时体积。
func (a *App) GetHibernationStatus() sysopt.HibernationStatus {
	return a.sysoptMgr.GetHibernationStatus()
}

// SetHibernationEnabled 一键关闭（释放数 GB 空间）或恢复开启系统休眠文件 hiberfil.sys，并写入审计日志。
func (a *App) SetHibernationEnabled(enabled bool) (sysopt.HibernationResult, error) {
	cfg, _ := a.cfgMgr.Load()
	runCtx, done := a.beginTrackedOp(true)
	defer done()

	res, err := a.sysoptMgr.SetHibernation(runCtx, enabled)
	if cfg.EnableAuditLog {
		if sess, sErr := a.logMgr.StartSession(logger.SessionOptions{
			Enabled:    true,
			Trigger:    "manual_ui_hibernation",
			DeleteMode: "system_powercfg",
			Level:      "deep",
			IsAdmin:    safety.IsAdmin(),
		}); sErr == nil {
			sess.RecordSystemAction("hibernation_toggle", res.Action, res.FreedBytes, err)
			sess.Close()
		}
	}
	return res, err
}

// AnalyzeWinSxSStore 按需调用官方 DISM /AnalyzeComponentStore 评估 WinSxS 组件库是否建议清理。
func (a *App) AnalyzeWinSxSStore() (sysopt.DISMAnalysisResult, error) {
	runCtx, done := a.beginTrackedOp(true)
	defer done()
	return a.sysoptMgr.AnalyzeWinSxS(runCtx)
}

// ScanSafeClean 仅并发扫描层级一【安全清理】分类。
func (a *App) ScanSafeClean() (cleaner.ScanReport, error) {
	runCtx, done := a.beginTrackedOp(true)
	defer done()
	return a.cleanerEngine.ScanSafe(runCtx, a.emitCleanerProgress)
}

// ScanAllCleanItems 一键扫描【层级一：安全清理（默认勾选）】与【层级二：深度清理（按设置开关动态展示，默认不勾选）】完整树。
func (a *App) ScanAllCleanItems() (cleaner.ScanReport, error) {
	started := time.Now()
	cfg, err := a.cfgMgr.Load()
	if err != nil {
		return cleaner.ScanReport{}, err
	}
	runCtx, done := a.beginTrackedOp(true)
	defer done()

	safeReport, err := a.cleanerEngine.ScanSafe(runCtx, a.emitCleanerProgress)
	if err != nil {
		return cleaner.ScanReport{}, err
	}

	deepCats, err := a.sysoptMgr.ScanDeepItems(runCtx, cfg.DeepClean, a.emitCleanerProgress)
	if err != nil {
		return cleaner.ScanReport{}, err
	}

	merged := cleaner.MergeDeepCategories(safeReport, deepCats)
	merged.DurationMs = time.Since(started).Milliseconds()
	return merged, nil
}

// ExecuteSafeClean 仅执行层级一安全清理项。
func (a *App) ExecuteSafeClean(selectedIDs []string, deleteModeOverride string) (cleaner.CleanResult, error) {
	return a.ExecuteCleanItems(UnifiedCleanRequest{
		SelectedIDs:     selectedIDs,
		DeleteMode:      deleteModeOverride,
		ConfirmDeepRisk: false,
	})
}

// ExecuteCleanItems 统一执行分级清理（若包含任何层级二 deep_* 项，后端强制校验 ConfirmDeepRisk == true）。
func (a *App) ExecuteCleanItems(req UnifiedCleanRequest) (cleaner.CleanResult, error) {
	var safeIDs []string
	var deepIDs []string
	for _, id := range req.SelectedIDs {
		if sysopt.IsDeepCategoryID(id) {
			deepIDs = append(deepIDs, id)
		} else if id != "" {
			safeIDs = append(safeIDs, id)
		}
	}

	// 后端硬性拦截：未经过二次风险确认绝不允许执行深度清理项
	if len(deepIDs) > 0 && !req.ConfirmDeepRisk {
		return cleaner.CleanResult{}, sysopt.ErrDeepCleanConfirmationRequired
	}

	cfg, err := a.cfgMgr.Load()
	if err != nil {
		return cleaner.CleanResult{}, err
	}

	mode := cfg.DeleteMode
	switch config.DeleteMode(req.DeleteMode) {
	case config.DeleteModePermanent, config.DeleteModeRecycleBin:
		mode = config.DeleteMode(req.DeleteMode)
	}

	levelLabel := "safe"
	if len(deepIDs) > 0 {
		levelLabel = "safe+deep"
	}

	sess, err := a.logMgr.StartSession(logger.SessionOptions{
		Enabled:    cfg.EnableAuditLog,
		Trigger:    "manual_ui",
		DeleteMode: string(mode),
		Level:      levelLabel,
		IsAdmin:    safety.IsAdmin(),
	})
	if err != nil {
		return cleaner.CleanResult{}, err
	}

	runCtx, done := a.beginTrackedOp(true)
	defer done()
	var combinedStats []cleaner.CategoryCleanStat

	if len(safeIDs) > 0 {
		safeRes, sErr := a.cleanerEngine.ExecuteClean(runCtx, cleaner.CleanRequest{
			SelectedIDs:     safeIDs,
			DeleteMode:      mode,
			KeepSessionOpen: true,
		}, sess, a.emitCleanerProgress)
		if sErr != nil {
			sess.Close()
			return cleaner.CleanResult{}, sErr
		}
		combinedStats = append(combinedStats, safeRes.CategoryStats...)
	}

	if len(deepIDs) > 0 {
		deepStats, dErr := a.sysoptMgr.ExecuteDeepClean(
			runCtx,
			deepIDs,
			cfg.DeepClean,
			mode,
			sess,
			a.emitCleanerProgress,
		)
		if dErr != nil {
			sess.Close()
			return cleaner.CleanResult{}, dErr
		}
		combinedStats = append(combinedStats, deepStats...)
	}

	finalSummary := sess.Close()
	driveAfter, _ := cleaner.GetDriveUsage(`C:\`)

	return cleaner.CleanResult{
		Summary:       finalSummary,
		CategoryStats: combinedStats,
		DriveAfter:    driveAfter,
	}, nil
}

// AnalyzeDiskSpace 高速并发分析指定路径（为空时默认 `C:\`）的目录树体积占比与 Top 100 大文件，实时推送 `analyzer:progress` 事件。
func (a *App) AnalyzeDiskSpace(rootPath string) (analyzer.AnalyzeReport, error) {
	a.CancelAnalyzeDiskSpace()

	scanCtx, cancel := context.WithCancel(a.runtimeCtx())
	a.analyzeCancelMu.Lock()
	a.analyzeCancel = cancel
	a.analyzeCancelMu.Unlock()
	defer func() {
		a.analyzeCancelMu.Lock()
		a.analyzeCancel = nil
		a.analyzeCancelMu.Unlock()
		cancel()
	}()

	return a.analyzerEngine.Analyze(scanCtx, rootPath, a.emitAnalyzerProgress)
}

// CancelAnalyzeDiskSpace 中止正在进行中的空间分析扫描任务。
func (a *App) CancelAnalyzeDiskSpace() {
	a.analyzeCancelMu.Lock()
	cancel := a.analyzeCancel
	a.analyzeCancel = nil
	a.analyzeCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// GetAnalyzedDirectory 从最近一次空间分析快照中秒级钻取指定目录的子目录体积占比。
func (a *App) GetAnalyzedDirectory(dirPath string) (analyzer.DirNodeView, error) {
	return a.analyzerEngine.GetDirectoryChildren(dirPath)
}

// GetTopLargeFiles 按最小 MB 阈值（如 0 / 100 / 500 / 1024）秒级筛选 Top N 大文件排行榜。
func (a *App) GetTopLargeFiles(minSizeMB int64, limit int) ([]analyzer.FileEntry, error) {
	var minBytes int64
	if minSizeMB > 0 {
		minBytes = minSizeMB * 1024 * 1024
	}
	return a.analyzerEngine.FilterTopFiles(minBytes, limit)
}

// RevealPathInExplorer 在 Windows 资源管理器中打开目标所在文件夹并高亮选中。
func (a *App) RevealPathInExplorer(targetPath string) error {
	return a.analyzerEngine.RevealInExplorer(targetPath)
}

// DeleteAnalyzedPath 在空间分析视图对指定大文件或目录执行受白名单与二次确认保护的删除，并写入结构化审计日志。
func (a *App) DeleteAnalyzedPath(req analyzer.DeleteItemRequest) (analyzer.DeleteItemResult, error) {
	cfg, err := a.cfgMgr.Load()
	if err != nil {
		return analyzer.DeleteItemResult{}, err
	}

	mode := req.DeleteMode
	if mode != config.DeleteModePermanent && mode != config.DeleteModeRecycleBin {
		mode = cfg.DeleteMode
	}
	req.DeleteMode = mode

	sess, err := a.logMgr.StartSession(logger.SessionOptions{
		Enabled:    cfg.EnableAuditLog,
		Trigger:    "analyzer_single",
		DeleteMode: string(mode),
		Level:      "single_item",
		IsAdmin:    safety.IsAdmin(),
	})
	if err != nil {
		return analyzer.DeleteItemResult{}, err
	}

	opCtx, done := a.beginTrackedOp(false)
	defer done()
	res, delErr := a.analyzerEngine.DeleteItem(opCtx, req, sess)
	if delErr != nil {
		sess.Close()
		return analyzer.DeleteItemResult{}, delErr
	}
	return res, nil
}

func (a *App) runtimeCtx() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func (a *App) emitCleanerProgress(evt cleaner.ProgressEvent) {
	if a.ctx != nil {
		wailsRuntime.EventsEmit(a.ctx, "cleaner:progress", evt)
	}
}

func (a *App) emitAnalyzerProgress(evt analyzer.AnalyzeProgress) {
	if a.ctx != nil {
		wailsRuntime.EventsEmit(a.ctx, "analyzer:progress", evt)
	}
}

// ListAuditLogs 返回程序同级 logs/ 目录下按时间倒序排列的清理日志列表。
func (a *App) ListAuditLogs() ([]logger.LogFileInfo, error) {
	return a.logMgr.ListLogs()
}

// ReadAuditLogContent 安全读取指定审计日志文件的内容文本供界面内嵌查看。
func (a *App) ReadAuditLogContent(fileName string) (string, error) {
	return a.logMgr.ReadLogContent(fileName)
}

// OpenLogDirectory 在 Windows 资源管理器中一键打开程序同级 logs/ 日志目录。
func (a *App) OpenLogDirectory() error {
	return a.logMgr.OpenDirectory()
}

// RunSilentSafeCleanCLI 为 Windows 计划任务（--silent-safe-clean）提供无界面单次全自动安全清理与审计日志记录（严格仅执行层级一安全清理）。
func (a *App) RunSilentSafeCleanCLI() error {
	cfg, err := a.cfgMgr.Load()
	if err != nil {
		return err
	}
	sess, err := a.logMgr.StartSession(logger.SessionOptions{
		Enabled:    cfg.EnableAuditLog,
		Trigger:    "scheduled_silent",
		DeleteMode: string(cfg.DeleteMode),
		Level:      string(config.CleanLevelSafe),
		IsAdmin:    safety.IsAdmin(),
	})
	if err != nil {
		return err
	}

	_, cleanErr := a.cleanerEngine.ExecuteClean(context.Background(), cleaner.CleanRequest{
		OnlyDefaultSafe: true,
		DeleteMode:      cfg.DeleteMode,
	}, sess, nil)
	return cleanErr
}
