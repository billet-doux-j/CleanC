//go:build windows

package sysopt

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cleanc/internal/cleaner"
	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
)

// 层级二【深度清理】固定分类 ID 常量，与层级一 ID 命名空间严格区分。
const (
	CatDeepWindowsUpdate = "deep_windows_update"
	CatDeepDISMWinSxS    = "deep_dism_winsxs"
	CatDeepHibernation   = "deep_hibernation"
	CatDeepDeliveryOpt   = "deep_delivery_opt"
	CatDeepDriverBackups = "deep_driver_backups"
)

const serviceStopTimeout = 15 * time.Second

// PathSetOverrides 允许在单元测试中替换系统默认路径而不触碰宿主机真实系统目录。
type PathSetOverrides struct {
	WindowsUpdateDownloadDirs []string
	DeliveryOptimizationDirs  []string
	DriverBackupDirs          []string
	WinRoot                   string
}

// Manager 统一管理所有层级二【深度清理 / 系统级瘦身】扫描与执行逻辑。
type Manager struct {
	guard              *safety.Guard
	runner             CommandRunner
	svcCtrl            ServiceController
	adminCheck         func() bool
	fileSizer          func(absPath string) (bool, int64)
	recycleOne         func(absPath string) error
	hiberfilPath       string
	dismAnalyzeTimeout time.Duration
	dismCleanupTimeout time.Duration
	paths              PathSetOverrides

	snapMu    sync.RWMutex
	dirSnaps  map[string][]scannedDeepFile // key: CategoryID
	subDirs   map[string][]string          // key: CategoryID -> 待清理空子目录
}

type scannedDeepFile struct {
	path    string
	rootDir string
	size    int64
}

// Option 配置系统瘦身管理器。
type Option func(*Manager)

// WithGuard 注入安全白名单校验器。
func WithGuard(g *safety.Guard) Option {
	return func(m *Manager) {
		if g != nil {
			m.guard = g
		}
	}
}

// WithRunner 注入自定义外部命令执行器（用于单元测试或超时测试）。
func WithRunner(r CommandRunner) Option {
	return func(m *Manager) {
		if r != nil {
			m.runner = r
		}
	}
}

// WithServiceController 注入自定义 Windows 服务控制器（用于单元测试）。
func WithServiceController(sc ServiceController) Option {
	return func(m *Manager) {
		if sc != nil {
			m.svcCtrl = sc
		}
	}
}

// WithAdminCheck 注入自定义管理员权限检测函数（用于单元测试）。
func WithAdminCheck(fn func() bool) Option {
	return func(m *Manager) {
		if fn != nil {
			m.adminCheck = fn
		}
	}
}

// WithHiberfilProbe 注入休眠文件路径与大小探测桩函数（用于单元测试）。
func WithHiberfilProbe(path string, fn func(absPath string) (bool, int64)) Option {
	return func(m *Manager) {
		if strings.TrimSpace(path) != "" {
			m.hiberfilPath = path
		}
		if fn != nil {
			m.fileSizer = fn
		}
	}
}

// WithDISMTimeouts 自定义 DISM 分析与清理超时时间（用于 Phase 4 边界超时测试）。
func WithDISMTimeouts(analyzeTimeout, cleanupTimeout time.Duration) Option {
	return func(m *Manager) {
		if analyzeTimeout > 0 {
			m.dismAnalyzeTimeout = analyzeTimeout
		}
		if cleanupTimeout > 0 {
			m.dismCleanupTimeout = cleanupTimeout
		}
	}
}

// WithPathOverrides 覆盖深度清理目录集合（用于隔离沙箱测试）。
func WithPathOverrides(p PathSetOverrides) Option {
	return func(m *Manager) {
		m.paths = p
	}
}

// WithRecycleFunc 注入单文件回收站移动函数。
func WithRecycleFunc(fn func(absPath string) error) Option {
	return func(m *Manager) {
		if fn != nil {
			m.recycleOne = fn
		}
	}
}

// NewManager 创建层级二系统级深度瘦身管理器。
func NewManager(opts ...Option) *Manager {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = `C:\Windows`
	}

	m := &Manager{
		guard:              safety.DefaultGuard(),
		runner:             hiddenSystemRunner{},
		svcCtrl:            winSCMController{},
		adminCheck:         safety.IsAdmin,
		fileSizer:          queryLockedSystemFileSize,
		recycleOne:         cleaner.MoveFileToRecycleBin,
		hiberfilPath:       defaultHiberfilPath,
		dismAnalyzeTimeout: defaultDISMAnalyzeTimeout,
		dismCleanupTimeout: defaultDISMCleanupTimeout,
		paths: PathSetOverrides{
			WinRoot: winRoot,
			WindowsUpdateDownloadDirs: []string{
				filepath.Join(winRoot, `SoftwareDistribution\Download`),
			},
			DeliveryOptimizationDirs: []string{
				filepath.Join(winRoot, `ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache`),
				filepath.Join(winRoot, `SoftwareDistribution\DeliveryOptimization`),
			},
			DriverBackupDirs: []string{
				`C:\NVIDIA`,
				`C:\AMD`,
				`C:\SWSetup`,
				`C:\Drivers`,
			},
		},
		dirSnaps: make(map[string][]scannedDeepFile),
		subDirs:  make(map[string][]string),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

// IsDeepCategoryID 判断给定 ID 是否属于层级二【深度清理】范畴（前端勾选任一此类 ID 必须经过二次风险确认）。
func IsDeepCategoryID(id string) bool {
	trimmed := strings.TrimSpace(id)
	return strings.HasPrefix(trimmed, "deep_")
}

// ScanDeepItems 根据用户在引导向导或【设置】中开启的 DeepCleanSettings 扫描所有可用深度清理项。
// 所有返回分类的 Tier 均为 `cleaner.TierDeep`，且 `DefaultChecked` 固定为 `false`。
func (m *Manager) ScanDeepItems(
	ctx context.Context,
	settings config.DeepCleanSettings,
	onProgress cleaner.ProgressFunc,
) ([]cleaner.CategoryResult, error) {
	var categories []cleaner.CategoryResult
	newSnaps := make(map[string][]scannedDeepFile)
	newSubDirs := make(map[string][]string)

	// 1. Windows 更新缓存（受 EnableWindowsUpdateCleanup 控制）
	if settings.EnableWindowsUpdateCleanup {
		files, dirs, totalBytes, samples := m.scanDirectoryGroup(ctx, m.paths.WindowsUpdateDownloadDirs)
		newSnaps[CatDeepWindowsUpdate] = files
		newSubDirs[CatDeepWindowsUpdate] = dirs
		categories = append(categories, buildDeepCategory(
			CatDeepWindowsUpdate,
			"Windows 更新安装缓存",
			"清理 C:\\Windows\\SoftwareDistribution\\Download 下已安装完毕的历史系统更新包（清理时自动暂停并恢复 Windows Update 服务）",
			"deep_windows_update:download",
			"SoftwareDistribution\\Download 缓存包",
			int64(len(files)),
			totalBytes,
			samples,
		))
		emitDeepProgress(onProgress, "scan", "Windows 更新安装缓存", totalBytes, 25)
	}

	// 2. DISM WinSxS 冗余组件清理（受 EnableDISMCleanup 控制）
	if settings.EnableDISMCleanup {
		pendingEst := estimateWinSxSPendingBytes(m.paths.WinRoot)
		categories = append(categories, cleaner.CategoryResult{
			ID:             CatDeepDISMWinSxS,
			Name:           "WinSxS 冗余系统组件 (DISM)",
			Description:    "调用官方 Dism.exe /StartComponentCleanup 清理旧版本系统补丁备份（执行耗时约 1~5 分钟，清理后无法卸载旧补丁）",
			Tier:           cleaner.TierDeep,
			DefaultChecked: false,
			ItemCount:      1,
			SizeBytes:      pendingEst,
			SizeHuman:      logger.FormatBytes(pendingEst),
			SubItems: []cleaner.SubItemResult{
				{
					ID:          "deep_dism_winsxs:cmd",
					CategoryID:  CatDeepDISMWinSxS,
					Name:        "官方 DISM 组件存储清理引擎",
					Description: "Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart",
					Kind:        cleaner.TargetKind("system_cmd"),
					ItemCount:   1,
					SizeBytes:   pendingEst,
					SizeHuman:   logger.FormatBytes(pendingEst),
				},
			},
		})
		emitDeepProgress(onProgress, "scan", "WinSxS 组件存储状态", pendingEst, 50)
	}

	// 3. 休眠文件 hiberfil.sys 关闭释放（受 EnableHibernationManager 控制）
	if settings.EnableHibernationManager {
		hib := m.GetHibernationStatus()
		var itemCnt int64
		var samples []string
		if hib.FileExists && hib.SizeBytes > 0 {
			itemCnt = 1
			samples = []string{hib.HiberfilPath}
		}
		categories = append(categories, buildDeepCategory(
			CatDeepHibernation,
			"系统休眠文件 (hiberfil.sys)",
			"通过 powercfg -h off 关闭休眠并移除 C:\\hiberfil.sys 释放数 GB 空间（会影响快速启动与休眠保存桌面状态，可随时在设置中一键恢复）",
			"deep_hibernation:hiberfil",
			"C:\\hiberfil.sys 休眠镜像",
			itemCnt,
			hib.SizeBytes,
			samples,
		))
		emitDeepProgress(onProgress, "scan", "休眠文件 hiberfil.sys", hib.SizeBytes, 70)
	}

	// 4. 系统传递优化缓存（Delivery Optimization）
	{
		files, dirs, totalBytes, samples := m.scanDirectoryGroup(ctx, m.paths.DeliveryOptimizationDirs)
		newSnaps[CatDeepDeliveryOpt] = files
		newSubDirs[CatDeepDeliveryOpt] = dirs
		categories = append(categories, buildDeepCategory(
			CatDeepDeliveryOpt,
			"系统传递优化缓存 (Delivery Optimization)",
			"Windows 更新与 Microsoft Store 点对点分发下载缓存，删除后不影响系统及应用运行",
			"deep_delivery_opt:cache",
			"DeliveryOptimization Cache",
			int64(len(files)),
			totalBytes,
			samples,
		))
		emitDeepProgress(onProgress, "scan", "系统传递优化缓存", totalBytes, 85)
	}

	// 5. 显卡与硬件驱动解压安装备份残留
	{
		files, dirs, totalBytes, samples := m.scanDirectoryGroup(ctx, m.paths.DriverBackupDirs)
		newSnaps[CatDeepDriverBackups] = files
		newSubDirs[CatDeepDriverBackups] = dirs
		categories = append(categories, buildDeepCategory(
			CatDeepDriverBackups,
			"旧版驱动解压安装包残留",
			"NVIDIA / AMD / OEM 驱动升级时在 C 盘根目录遗留的解压安装源包（C:\\NVIDIA、C:\\AMD、C:\\SWSetup、C:\\Drivers），不影响已安装驱动",
			"deep_driver_backups:staging",
			"C:\\NVIDIA / C:\\AMD / C:\\SWSetup / C:\\Drivers",
			int64(len(files)),
			totalBytes,
			samples,
		))
		emitDeepProgress(onProgress, "scan", "驱动安装解压残留", totalBytes, 100)
	}

	m.snapMu.Lock()
	m.dirSnaps = newSnaps
	m.subDirs = newSubDirs
	m.snapMu.Unlock()

	return categories, ctx.Err()
}

// ExecuteDeepClean 执行用户手动勾选并已完成二次风险确认的深度清理分类。
func (m *Manager) ExecuteDeepClean(
	ctx context.Context,
	selectedIDs []string,
	settings config.DeepCleanSettings,
	deleteMode config.DeleteMode,
	sess *logger.Session,
	onProgress cleaner.ProgressFunc,
) ([]cleaner.CategoryCleanStat, error) {
	chosen := normalizeDeepSelection(selectedIDs)
	if len(chosen) == 0 {
		return nil, nil
	}

	// 若尚未存在目录扫描快照，先按当前设置执行一次深度扫描
	m.snapMu.RLock()
	needScan := len(m.dirSnaps) == 0 && (chosen[CatDeepWindowsUpdate] || chosen[CatDeepDeliveryOpt] || chosen[CatDeepDriverBackups])
	m.snapMu.RUnlock()
	if needScan {
		if _, err := m.ScanDeepItems(ctx, settings, onProgress); err != nil {
			return nil, err
		}
	}

	var stats []cleaner.CategoryCleanStat

	// 1. Windows 更新缓存清理（暂停 wuauserv -> 清理文件 -> 恢复 wuauserv）
	if chosen[CatDeepWindowsUpdate] {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		st := cleaner.CategoryCleanStat{
			CategoryID:   CatDeepWindowsUpdate,
			CategoryName: "Windows 更新安装缓存",
		}
		if !settings.EnableWindowsUpdateCleanup {
			st.SkippedCount = 1
			if sess != nil {
				sess.RecordSystemAction(CatDeepWindowsUpdate, "skipped: disabled in settings", 0, ErrFeatureDisabledInConfig)
			}
		} else {
			emitDeepProgress(onProgress, "clean", st.CategoryName, 0, 15)
			m.cleanServiceBackedCategory(ctx, CatDeepWindowsUpdate, "wuauserv", deleteMode, &st, sess)
		}
		st.FreedHuman = logger.FormatBytes(st.FreedBytes)
		stats = append(stats, st)
	}

	// 2. 系统传递优化缓存清理（暂停 DoSvc -> 清理文件 -> 恢复 DoSvc）
	if chosen[CatDeepDeliveryOpt] {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		st := cleaner.CategoryCleanStat{
			CategoryID:   CatDeepDeliveryOpt,
			CategoryName: "系统传递优化缓存",
		}
		emitDeepProgress(onProgress, "clean", st.CategoryName, 0, 35)
		m.cleanServiceBackedCategory(ctx, CatDeepDeliveryOpt, "DoSvc", deleteMode, &st, sess)
		st.FreedHuman = logger.FormatBytes(st.FreedBytes)
		stats = append(stats, st)
	}

	// 3. 旧版驱动解压残留清理
	if chosen[CatDeepDriverBackups] {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		st := cleaner.CategoryCleanStat{
			CategoryID:   CatDeepDriverBackups,
			CategoryName: "旧版驱动解压安装包残留",
		}
		emitDeepProgress(onProgress, "clean", st.CategoryName, 0, 55)
		m.cleanSnapFiles(ctx, CatDeepDriverBackups, deleteMode, &st, sess)
		st.FreedHuman = logger.FormatBytes(st.FreedBytes)
		stats = append(stats, st)
	}

	// 4. 休眠文件 hiberfil.sys 关闭释放（powercfg -h off）
	if chosen[CatDeepHibernation] {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		st := cleaner.CategoryCleanStat{
			CategoryID:   CatDeepHibernation,
			CategoryName: "系统休眠文件 (hiberfil.sys)",
		}
		if !settings.EnableHibernationManager {
			st.SkippedCount = 1
			if sess != nil {
				sess.RecordSystemAction(CatDeepHibernation, "skipped: disabled in settings", 0, ErrFeatureDisabledInConfig)
			}
		} else {
			emitDeepProgress(onProgress, "clean", st.CategoryName, 0, 75)
			hibRes, err := m.SetHibernation(ctx, false)
			if err != nil {
				st.SkippedCount = 1
				if sess != nil {
					sess.RecordSystemAction("hiberfil_off", m.hiberfilPath, 0, err)
				}
			} else {
				st.DeletedCount = 1
				st.FreedBytes = hibRes.FreedBytes
				if sess != nil {
					sess.RecordSystemAction("hiberfil_off", hibRes.Action, hibRes.FreedBytes, nil)
				}
			}
		}
		st.FreedHuman = logger.FormatBytes(st.FreedBytes)
		stats = append(stats, st)
	}

	// 5. DISM WinSxS 组件清理（耗时最长，排在最后执行）
	if chosen[CatDeepDISMWinSxS] {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		st := cleaner.CategoryCleanStat{
			CategoryID:   CatDeepDISMWinSxS,
			CategoryName: "WinSxS 冗余系统组件 (DISM)",
		}
		if !settings.EnableDISMCleanup {
			st.SkippedCount = 1
			if sess != nil {
				sess.RecordSystemAction(CatDeepDISMWinSxS, "skipped: disabled in settings", 0, ErrFeatureDisabledInConfig)
			}
		} else {
			emitDeepProgress(onProgress, "clean", st.CategoryName+"（正在运行官方 DISM 引擎，请稍候...）", 0, 90)
			freed, _, err := m.RunDISMComponentCleanup(ctx)
			if err != nil {
				st.SkippedCount = 1
				if sess != nil {
					sess.RecordSystemAction("dism_start_component_cleanup", "Dism.exe /StartComponentCleanup", 0, err)
				}
			} else {
				st.DeletedCount = 1
				st.FreedBytes = freed
				if sess != nil {
					sess.RecordSystemAction("dism_start_component_cleanup", formatDISMSummaryDetail(freed), freed, nil)
				}
			}
		}
		st.FreedHuman = logger.FormatBytes(st.FreedBytes)
		stats = append(stats, st)
	}

	// 清理失效快照
	m.snapMu.Lock()
	m.dirSnaps = make(map[string][]scannedDeepFile)
	m.subDirs = make(map[string][]string)
	m.snapMu.Unlock()

	if err := ctx.Err(); err != nil {
		return stats, err
	}
	emitDeepProgress(onProgress, "clean", "深度清理执行完成", 0, 100)
	return stats, nil
}

func (m *Manager) cleanServiceBackedCategory(
	ctx context.Context,
	catID string,
	serviceName string,
	deleteMode config.DeleteMode,
	stat *cleaner.CategoryCleanStat,
	sess *logger.Session,
) {
	var wasRunning bool
	if m.adminCheck() && m.svcCtrl != nil && serviceName != "" {
		stopCtx, cancel := context.WithTimeout(ctx, serviceStopTimeout)
		running, stopErr := m.svcCtrl.StopIfRunning(stopCtx, serviceName)
		cancel()
		wasRunning = running
		if stopErr != nil && sess != nil {
			sess.RecordSystemAction("service_stop_warn", serviceName, 0, stopErr)
		}
		if wasRunning {
			defer func() {
				startCtx, sCancel := context.WithTimeout(context.Background(), serviceStopTimeout)
				defer sCancel()
				if startErr := m.svcCtrl.StartService(startCtx, serviceName); startErr != nil && sess != nil {
					sess.RecordSystemAction("service_restart_warn", serviceName, 0, startErr)
				}
			}()
		}
	}

	m.cleanSnapFiles(ctx, catID, deleteMode, stat, sess)
}

func (m *Manager) cleanSnapFiles(
	ctx context.Context,
	catID string,
	deleteMode config.DeleteMode,
	stat *cleaner.CategoryCleanStat,
	sess *logger.Session,
) {
	m.snapMu.RLock()
	files := append([]scannedDeepFile(nil), m.dirSnaps[catID]...)
	dirs := append([]string(nil), m.subDirs[catID]...)
	m.snapMu.RUnlock()

	for _, f := range files {
		if ctx.Err() != nil {
			return
		}
		hasRP, rpErr := safety.HasReparsePointRelative(f.rootDir, f.path)
		if rpErr != nil {
			if errors.Is(rpErr, os.ErrNotExist) {
				// 并发消失文件（TOCTOU ENOENT）静默跳过，不报错且不虚增体积
				continue
			}
			stat.SkippedCount++
			if sess != nil {
				sess.RecordSkipped(catID, f.path, rpErr.Error())
			}
			continue
		}
		if hasRP || !safety.IsWithinResolvedRoot(f.rootDir, f.path) {
			stat.SkippedCount++
			if sess != nil {
				sess.RecordSkipped(catID, f.path, "skipped reparse point / junction escape")
			}
			continue
		}
		if err := m.guard.ValidateDeleteTarget(f.path); err != nil {
			stat.SkippedCount++
			if sess != nil {
				sess.RecordSkipped(catID, f.path, err.Error())
			}
			continue
		}

		var delErr error
		if deleteMode == config.DeleteModeRecycleBin && m.recycleOne != nil {
			delErr = m.recycleOne(f.path)
		} else {
			delErr = os.Remove(f.path)
		}

		if delErr == nil {
			stat.DeletedCount++
			stat.FreedBytes += f.size
			if sess != nil {
				sess.RecordDeleted(catID, f.path, f.size)
			}
		} else {
			isGone, reason := cleaner.ClassifyDeleteError(delErr)
			if !isGone {
				stat.SkippedCount++
				if sess != nil {
					sess.RecordSkipped(catID, f.path, reason)
				}
			}
		}
	}

	// 彻底删除模式下自底向上移除已变空的子目录（绝不删除配置根容器目录本身或重解析点）
	if deleteMode != config.DeleteModeRecycleBin && len(dirs) > 0 {
		sort.Slice(dirs, func(i, j int) bool {
			return len(dirs[i]) > len(dirs[j])
		})
		for _, d := range dirs {
			if isRP, rpErr := safety.IsReparsePoint(d); rpErr != nil || isRP {
				continue
			}
			if m.guard.ValidateDeleteTarget(d) == nil {
				_ = os.Remove(d)
			}
		}
	}
}

func (m *Manager) scanDirectoryGroup(ctx context.Context, roots []string) (files []scannedDeepFile, subDirs []string, totalBytes int64, samples []string) {
	seen := make(map[string]struct{})
	for _, rawRoot := range roots {
		if ctx.Err() != nil {
			break
		}
		normRoot, err := safety.NormalizeWindowsPath(rawRoot)
		if err != nil {
			continue
		}
		if isRP, rpErr := safety.IsReparsePoint(normRoot); rpErr != nil || isRP {
			continue
		}
		if _, resErr := safety.ResolveTargetPathStrict(normRoot); resErr != nil {
			continue
		}
		_ = m.walkDeepDir(ctx, normRoot, normRoot, seen, &files, &subDirs, &totalBytes, &samples)
	}
	return files, subDirs, totalBytes, samples
}

func (m *Manager) walkDeepDir(
	ctx context.Context,
	rootDir string,
	curDir string,
	seen map[string]struct{},
	files *[]scannedDeepFile,
	subDirs *[]string,
	totalBytes *int64,
	samples *[]string,
) bool {
	if ctx.Err() != nil {
		return false
	}
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return false
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return false
		}
		fullPath := filepath.Join(curDir, entry.Name())
		if entry.Type()&fs.ModeSymlink != 0 || entry.Type()&fs.ModeIrregular != 0 {
			continue
		}
		if isRP, rpErr := safety.IsReparsePoint(fullPath); rpErr != nil || isRP {
			continue
		}
		if !safety.IsWithinResolvedRoot(rootDir, fullPath) {
			continue
		}

		dec := m.guard.Inspect(fullPath)
		if entry.IsDir() {
			if !dec.Allowed && dec.Rule != safety.RuleProtectedContainerRoot {
				continue
			}
			readable := m.walkDeepDir(ctx, rootDir, fullPath, seen, files, subDirs, totalBytes, samples)
			if readable && !strings.EqualFold(fullPath, rootDir) && dec.Allowed {
				*subDirs = append(*subDirs, dec.NormalizedPath)
			}
			continue
		}

		if !dec.Allowed {
			continue
		}
		info, iErr := entry.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			continue
		}

		key := strings.ToLower(dec.NormalizedPath)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		sz := info.Size()
		if sz < 0 {
			sz = 0
		}
		*files = append(*files, scannedDeepFile{path: dec.NormalizedPath, rootDir: rootDir, size: sz})
		*totalBytes += sz
		if len(*samples) < 8 {
			*samples = append(*samples, dec.NormalizedPath)
		}
	}
	return true
}

func normalizeDeepSelection(ids []string) map[string]bool {
	out := make(map[string]bool)
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if !IsDeepCategoryID(id) {
			continue
		}
		// 兼容传入子项 ID（如 `deep_windows_update:download` -> 归一化为 `deep_windows_update`）
		if colon := strings.IndexByte(id, ':'); colon > 0 {
			id = id[:colon]
		}
		out[id] = true
	}
	return out
}

func buildDeepCategory(catID, catName, catDesc, subID, subName string, count, sizeBytes int64, samples []string) cleaner.CategoryResult {
	human := logger.FormatBytes(sizeBytes)
	return cleaner.CategoryResult{
		ID:             catID,
		Name:           catName,
		Description:    catDesc,
		Tier:           cleaner.TierDeep,
		DefaultChecked: false,
		ItemCount:      count,
		SizeBytes:      sizeBytes,
		SizeHuman:      human,
		SubItems: []cleaner.SubItemResult{
			{
				ID:          subID,
				CategoryID:  catID,
				Name:        subName,
				Description: catDesc,
				Kind:        cleaner.TargetKindDirectory,
				ItemCount:   count,
				SizeBytes:   sizeBytes,
				SizeHuman:   human,
				SamplePaths: samples,
			},
		},
	}
}

func emitDeepProgress(fn cleaner.ProgressFunc, phase, target string, bytesVal int64, pct int) {
	if fn == nil {
		return
	}
	fn(cleaner.ProgressEvent{
		Phase:         phase,
		CurrentTarget: target,
		BytesCounter:  bytesVal,
		BytesHuman:    logger.FormatBytes(bytesVal),
		Percent:       pct,
	})
}
