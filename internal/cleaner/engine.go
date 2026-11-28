//go:build windows

package cleaner

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
)

const (
	maxSamplePathsPerSubItem = 8
	recycleBatchSize         = 64
)

// ProgressEvent 用于向前端实时推送扫描或清理进度与滚动字节数。
type ProgressEvent struct {
	Phase          string `json:"phase"`          // "scan" | "clean"
	CurrentTarget  string `json:"currentTarget"`  // 当前正在扫描或清理的分类/子项名称
	ProcessedItems int64  `json:"processedItems"` // 已处理文件数
	TotalItems     int64  `json:"totalItems"`     // 清理阶段总待处理项数（扫描阶段为 0）
	BytesCounter   int64  `json:"bytesCounter"`   // 扫描阶段为已发现字节数；清理阶段为已释放字节数
	BytesHuman     string `json:"bytesHuman"`
	Percent        int    `json:"percent"` // 0..100
}

// ProgressFunc 为扫描与清理进度回调签名。
type ProgressFunc func(evt ProgressEvent)

// SubItemResult 表示分类下单个子项的扫描统计结果。
type SubItemResult struct {
	ID          string     `json:"id"`
	CategoryID  string     `json:"categoryId"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Kind        TargetKind `json:"kind"`
	ItemCount   int64      `json:"itemCount"`
	SizeBytes   int64      `json:"sizeBytes"`
	SizeHuman   string     `json:"sizeHuman"`
	SamplePaths []string   `json:"samplePaths,omitempty"`
}

// CategoryResult 表示一级分类的聚合扫描结果（供前端树状勾选组件直接渲染）。
type CategoryResult struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Tier           CleanTier       `json:"tier"`
	DefaultChecked bool            `json:"defaultChecked"`
	ItemCount      int64           `json:"itemCount"`
	SizeBytes      int64           `json:"sizeBytes"`
	SizeHuman      string          `json:"sizeHuman"`
	SubItems       []SubItemResult `json:"subItems"`
}

// ScanReport 表示一次完整扫描的汇总报告（可包含层级一安全清理与层级二深度清理分类）。
type ScanReport struct {
	ScannedAt      string           `json:"scannedAt"`
	DurationMs     int64            `json:"durationMs"`
	Drive          DriveUsage       `json:"drive"`
	TotalItems     int64            `json:"totalItems"`
	TotalSizeBytes int64            `json:"totalSizeBytes"`
	TotalSizeHuman string           `json:"totalSizeHuman"`
	SafeSizeBytes  int64            `json:"safeSizeBytes"`
	SafeSizeHuman  string           `json:"safeSizeHuman"`
	DeepSizeBytes  int64            `json:"deepSizeBytes"`
	DeepSizeHuman  string           `json:"deepSizeHuman"`
	Categories     []CategoryResult `json:"categories"`
}

// MergeDeepCategories 将系统瘦身模块扫描出的层级二【深度清理】分类合并入基础安全扫描报告，自动刷新分级容量统计。
func MergeDeepCategories(base ScanReport, deepCategories []CategoryResult) ScanReport {
	if base.SafeSizeBytes == 0 && len(base.Categories) > 0 {
		for _, c := range base.Categories {
			if c.Tier == TierSafe {
				base.SafeSizeBytes += c.SizeBytes
			}
		}
		base.SafeSizeHuman = logger.FormatBytes(base.SafeSizeBytes)
	}
	for _, dc := range deepCategories {
		base.Categories = append(base.Categories, dc)
		base.DeepSizeBytes += dc.SizeBytes
		base.TotalItems += dc.ItemCount
		base.TotalSizeBytes += dc.SizeBytes
	}
	base.DeepSizeHuman = logger.FormatBytes(base.DeepSizeBytes)
	base.TotalSizeHuman = logger.FormatBytes(base.TotalSizeBytes)
	return base
}

// CleanRequest 描述用户发起的一次清理执行请求。
type CleanRequest struct {
	// SelectedIDs 支持传入一级 CategoryID（如 "user_temp"）或细粒度 SubItemID（如 "browser_cache:chrome"）。
	// 若为空切片且 OnlyDefaultSafe == true，则自动选中所有 DefaultChecked 的安全清理项。
	SelectedIDs     []string          `json:"selectedIds"`
	OnlyDefaultSafe bool              `json:"onlyDefaultSafe"`
	DeleteMode      config.DeleteMode `json:"deleteMode"`
	KeepSessionOpen bool              `json:"-"` // 组合执行深度清理时保持审计会话开启，由上层统一 Close
}

// CategoryCleanStat 记录每个分类在清理执行后的实际释放与跳过情况。
type CategoryCleanStat struct {
	CategoryID   string `json:"categoryId"`
	CategoryName string `json:"categoryName"`
	DeletedCount int    `json:"deletedCount"`
	SkippedCount int    `json:"skippedCount"`
	FreedBytes   int64  `json:"freedBytes"`
	FreedHuman   string `json:"freedHuman"`
}

// CleanResult 汇总一次清理任务的最终结果及清理后的最新磁盘占用。
type CleanResult struct {
	Summary       logger.SessionSummary `json:"summary"`
	CategoryStats []CategoryCleanStat   `json:"categoryStats"`
	DriveAfter    DriveUsage            `json:"driveAfter"`
}

type scannedFile struct {
	path    string
	rootDir string
	size    int64
}

type subTargetSnapshot struct {
	spec          SubTargetSpec
	categoryID    string
	categoryName  string
	files         []scannedFile
	candidateDirs []string // 扫描过的非根子目录（用于彻底删除后按深度倒序清理空文件夹）
	rbStats       RecycleBinStats
	sizeBytes     int64
	itemCount     int64
	samples       []string
}

// RecyclingFunc 抽象单文件与批量回收站删除接口，便于测试替换或真实调用 shell32。
type RecyclingProvider struct {
	Query      func(drive string) (RecycleBinStats, error)
	Empty      func(drive string) error
	RecycleOne func(absPath string) error
	RecycleBat func(absPaths []string) error
}

// Engine 为并发扫描与安全清理核心引擎。
type Engine struct {
	guard        *safety.Guard
	specsBuilder func() []CategorySpec
	recycler     RecyclingProvider
	workers      int

	snapMu   sync.RWMutex
	snapshot map[string]*subTargetSnapshot // key: SubTargetSpec.ID
	lastSpecs []CategorySpec
}

// EngineOption 用于配置 Engine（支持单元测试注入自定义保护器、扫描目录与回收站桩函数）。
type EngineOption func(*Engine)

// WithGuard 注入自定义安全白名单校验器。
func WithGuard(g *safety.Guard) EngineOption {
	return func(e *Engine) {
		if g != nil {
			e.guard = g
		}
	}
}

// WithCategorySpecsBuilder 注入自定义扫描分类规则构造函数。
func WithCategorySpecsBuilder(fn func() []CategorySpec) EngineOption {
	return func(e *Engine) {
		if fn != nil {
			e.specsBuilder = fn
		}
	}
}

// WithRecyclingProvider 注入自定义回收站接口实现。
func WithRecyclingProvider(rp RecyclingProvider) EngineOption {
	return func(e *Engine) {
		e.recycler = rp
	}
}

// NewEngine 创建并发安全扫描与清理引擎。
func NewEngine(opts ...EngineOption) *Engine {
	workers := runtime.GOMAXPROCS(0)
	if workers < 4 {
		workers = 4
	}
	if workers > 12 {
		workers = 12
	}

	e := &Engine{
		guard:        safety.DefaultGuard(),
		specsBuilder: DefaultSafeCategorySpecs,
		recycler: RecyclingProvider{
			Query:      QueryRecycleBin,
			Empty:      EmptyRecycleBin,
			RecycleOne: MoveFileToRecycleBin,
			RecycleBat: MoveBatchToRecycleBin,
		},
		workers: workers,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// ScanSafe 并发执行层级一【安全清理】全量扫描，自动跳过重解析点、白名单受保护项并做全局路径去重。
func (e *Engine) ScanSafe(ctx context.Context, onProgress ProgressFunc) (ScanReport, error) {
	started := time.Now()
	specs := e.specsBuilder()

	type job struct {
		catIdx int
		subIdx int
		cat    CategorySpec
		sub    SubTargetSpec
	}

	var jobs []job
	for ci, cat := range specs {
		for si, sub := range cat.SubTargets {
			jobs = append(jobs, job{catIdx: ci, subIdx: si, cat: cat, sub: sub})
		}
	}

	results := make([]*subTargetSnapshot, len(jobs))
	var globalSeenMu sync.Mutex
	globalSeenPaths := make(map[string]struct{}, 4096)

	var processedFiles atomic.Int64
	var discoveredBytes atomic.Int64
	var completedJobs atomic.Int32
	totalJobs := int32(len(jobs))

	jobCh := make(chan int, len(jobs))
	for i := range jobs {
		jobCh <- i
	}
	close(jobCh)

	workerCount := e.workers
	if workerCount > len(jobs) && len(jobs) > 0 {
		workerCount = len(jobs)
	}

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobCh {
				if ctx.Err() != nil {
					return
				}
				jb := jobs[idx]
				snap := e.scanSingleSubTarget(ctx, jb.cat, jb.sub, &globalSeenMu, globalSeenPaths, func(deltaBytes int64) {
					filesNow := processedFiles.Add(1)
					bytesNow := discoveredBytes.Add(deltaBytes)
					// 每扫描 64 个文件节流推送一次实时滚动进度，避免高频事件淹没前端
					if onProgress != nil && filesNow%64 == 0 {
						done := completedJobs.Load()
						pct := int((done * 95) / maxInt32(totalJobs, 1))
						onProgress(ProgressEvent{
							Phase:          "scan",
							CurrentTarget:  jb.sub.Name,
							ProcessedItems: filesNow,
							BytesCounter:   bytesNow,
							BytesHuman:     logger.FormatBytes(bytesNow),
							Percent:        pct,
						})
					}
				})
				results[idx] = snap
				done := completedJobs.Add(1)
				if onProgress != nil {
					bytesNow := discoveredBytes.Load()
					onProgress(ProgressEvent{
						Phase:          "scan",
						CurrentTarget:  jb.sub.Name,
						ProcessedItems: processedFiles.Load(),
						BytesCounter:   bytesNow,
						BytesHuman:     logger.FormatBytes(bytesNow),
						Percent:        int((done * 100) / maxInt32(totalJobs, 1)),
					})
				}
			}
		}()
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return ScanReport{}, err
	}

	// 组装树状报告并写入线程安全快照缓存
	snapMap := make(map[string]*subTargetSnapshot, len(results))
	catResults := make([]CategoryResult, len(specs))
	for ci, cat := range specs {
		catResults[ci] = CategoryResult{
			ID:             cat.ID,
			Name:           cat.Name,
			Description:    cat.Description,
			Tier:           cat.Tier,
			DefaultChecked: cat.DefaultChecked,
			SubItems:       make([]SubItemResult, 0, len(cat.SubTargets)),
		}
	}

	var grandItems int64
	var grandBytes int64
	for idx, jb := range jobs {
		snap := results[idx]
		if snap == nil {
			continue
		}
		snapMap[jb.sub.ID] = snap
		subRes := SubItemResult{
			ID:          jb.sub.ID,
			CategoryID:  jb.cat.ID,
			Name:        jb.sub.Name,
			Description: jb.sub.Description,
			Kind:        jb.sub.Kind,
			ItemCount:   snap.itemCount,
			SizeBytes:   snap.sizeBytes,
			SizeHuman:   logger.FormatBytes(snap.sizeBytes),
			SamplePaths: snap.samples,
		}
		catResults[jb.catIdx].SubItems = append(catResults[jb.catIdx].SubItems, subRes)
		catResults[jb.catIdx].ItemCount += snap.itemCount
		catResults[jb.catIdx].SizeBytes += snap.sizeBytes
		grandItems += snap.itemCount
		grandBytes += snap.sizeBytes
	}

	for ci := range catResults {
		catResults[ci].SizeHuman = logger.FormatBytes(catResults[ci].SizeBytes)
	}

	e.snapMu.Lock()
	e.snapshot = snapMap
	e.lastSpecs = specs
	e.snapMu.Unlock()

	driveUsage, _ := GetDriveUsage(`C:\`)
	dur := time.Since(started).Milliseconds()
	if dur < 0 {
		dur = 0
	}

	return ScanReport{
		ScannedAt:      time.Now().Format(time.RFC3339),
		DurationMs:     dur,
		Drive:          driveUsage,
		TotalItems:     grandItems,
		TotalSizeBytes: grandBytes,
		TotalSizeHuman: logger.FormatBytes(grandBytes),
		SafeSizeBytes:  grandBytes,
		SafeSizeHuman:  logger.FormatBytes(grandBytes),
		DeepSizeBytes:  0,
		DeepSizeHuman:  logger.FormatBytes(0),
		Categories:     catResults,
	}, nil
}

func (e *Engine) scanSingleSubTarget(
	ctx context.Context,
	cat CategorySpec,
	sub SubTargetSpec,
	seenMu *sync.Mutex,
	seenPaths map[string]struct{},
	onFileFound func(deltaBytes int64),
) *subTargetSnapshot {
	snap := &subTargetSnapshot{
		spec:         sub,
		categoryID:   cat.ID,
		categoryName: cat.Name,
	}

	if sub.Kind == TargetKindRecycleBin {
		if e.recycler.Query != nil {
			if rb, err := e.recycler.Query(sub.Drive); err == nil {
				snap.rbStats = rb
				snap.sizeBytes = rb.SizeBytes
				snap.itemCount = rb.ItemCount
				if rb.ItemCount > 0 || rb.SizeBytes > 0 {
					snap.samples = []string{normalizeDriveRoot(sub.Drive) + "$Recycle.Bin"}
				}
			}
		}
		return snap
	}

	for _, rawRoot := range sub.Roots {
		if ctx.Err() != nil {
			break
		}
		normRoot, err := safety.NormalizeWindowsPath(rawRoot)
		if err != nil {
			continue
		}
		// 若根目录本身是重解析点（Symlink / Junction）或包含循环联接点，严禁穿透扫描！
		isRP, rpErr := safety.IsReparsePoint(normRoot)
		if rpErr != nil || isRP {
			continue
		}
		if _, resErr := safety.ResolveTargetPathStrict(normRoot); resErr != nil {
			continue
		}

		_ = e.walkCleanableRoot(ctx, normRoot, normRoot, sub, seenMu, seenPaths, snap, onFileFound)
	}

	return snap
}

func (e *Engine) walkCleanableRoot(
	ctx context.Context,
	rootDir string,
	currentDir string,
	sub SubTargetSpec,
	seenMu *sync.Mutex,
	seenPaths map[string]struct{},
	snap *subTargetSnapshot,
	onFileFound func(deltaBytes int64),
) bool {
	if ctx.Err() != nil {
		return false
	}
	entries, err := os.ReadDir(currentDir)
	if err != nil {
		// 无权限（ACL 拒绝访问）或目录被并发移除时静默跳过，绝不报错中断
		return false
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return false
		}
		fullPath := filepath.Join(currentDir, entry.Name())

		// 检查重解析点（防止 Junction / Symlink 自指循环或跨盘穿透至系统目录与个人文档）
		if entry.Type()&fs.ModeSymlink != 0 || entry.Type()&fs.ModeIrregular != 0 {
			continue
		}
		if isRP, rpErr := safety.IsReparsePoint(fullPath); rpErr != nil || isRP {
			continue
		}
		if !safety.IsWithinResolvedRoot(rootDir, fullPath) {
			continue
		}

		if entry.IsDir() {
			if !sub.Recursive {
				continue
			}
			// 若该子目录整体已命中安全白名单受保护子树，直接剪枝跳过
			dec := e.guard.Inspect(fullPath)
			if !dec.Allowed && dec.Rule != safety.RuleProtectedContainerRoot {
				continue
			}
			readable := e.walkCleanableRoot(ctx, rootDir, fullPath, sub, seenMu, seenPaths, snap, onFileFound)
			if readable && sub.RemoveEmptySubdirs && !strings.EqualFold(fullPath, rootDir) && dec.Allowed {
				snap.candidateDirs = append(snap.candidateDirs, dec.NormalizedPath)
			}
			continue
		}

		// 文件名与扩展名过滤
		if !matchesFileFilters(entry.Name(), sub.FilePrefixes, sub.AllowedExts) {
			continue
		}

		// 核心硬编码白名单校验
		dec := e.guard.Inspect(fullPath)
		if !dec.Allowed {
			continue
		}

		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}

		// 全局去重（同一物理规范化路径绝不重复统计）
		key := strings.ToLower(dec.NormalizedPath)
		seenMu.Lock()
		if _, exists := seenPaths[key]; exists {
			seenMu.Unlock()
			continue
		}
		seenPaths[key] = struct{}{}
		seenMu.Unlock()

		fSize := info.Size()
		if fSize < 0 {
			fSize = 0
		}
		snap.files = append(snap.files, scannedFile{
			path:    dec.NormalizedPath,
			rootDir: rootDir,
			size:    fSize,
		})
		snap.sizeBytes += fSize
		snap.itemCount++
		if len(snap.samples) < maxSamplePathsPerSubItem {
			snap.samples = append(snap.samples, dec.NormalizedPath)
		}
		if onFileFound != nil {
			onFileFound(fSize)
		}
	}
	return true
}

// ExecuteClean 按用户勾选的分类/子项与删除模式执行安全清理，全程记录审计日志并在完成后清理快照缓存。
func (e *Engine) ExecuteClean(
	ctx context.Context,
	req CleanRequest,
	sess *logger.Session,
	onProgress ProgressFunc,
) (CleanResult, error) {
	mode := req.DeleteMode
	if mode != config.DeleteModeRecycleBin {
		mode = config.DeleteModePermanent
	}

	// 若尚未扫描，自动先执行一次安全扫描以获取精确待清理清单
	e.snapMu.RLock()
	hasSnap := len(e.snapshot) > 0
	e.snapMu.RUnlock()
	if !hasSnap {
		if _, err := e.ScanSafe(ctx, onProgress); err != nil {
			return CleanResult{}, err
		}
	}

	selectedSnaps, specsOrder := e.selectTargetSnapshots(req)

	// 计算总待处理项数用于进度百分比
	var totalItems int64
	for _, s := range selectedSnaps {
		if s.spec.Kind == TargetKindRecycleBin {
			if s.itemCount > 0 {
				totalItems++
			}
		} else {
			totalItems += int64(len(s.files))
		}
	}

	// 关键顺序保护：若用户同时勾选了“清空回收站（recycle_bin）”与“缓冲模式：移入回收站”，
	// 必须最先清空原有回收站旧垃圾，再把本次清理的文件移入回收站，确保本次清理的文件依然保留在回收站可供反悔恢复！
	sort.SliceStable(selectedSnaps, func(i, j int) bool {
		iRB := selectedSnaps[i].spec.Kind == TargetKindRecycleBin
		jRB := selectedSnaps[j].spec.Kind == TargetKindRecycleBin
		if iRB != jRB {
			return iRB
		}
		return false
	})

	catStatMap := make(map[string]*CategoryCleanStat)
	for _, cat := range specsOrder {
		catStatMap[cat.ID] = &CategoryCleanStat{
			CategoryID:   cat.ID,
			CategoryName: cat.Name,
		}
	}

	var processed int64
	var freedTotal int64

	emitCleanProgress := func(targetName string) {
		if onProgress == nil {
			return
		}
		pct := 100
		if totalItems > 0 {
			pct = int((processed * 100) / totalItems)
			if pct > 100 {
				pct = 100
			}
		}
		onProgress(ProgressEvent{
			Phase:          "clean",
			CurrentTarget:  targetName,
			ProcessedItems: processed,
			TotalItems:     totalItems,
			BytesCounter:   freedTotal,
			BytesHuman:     logger.FormatBytes(freedTotal),
			Percent:        pct,
		})
	}

	for _, snap := range selectedSnaps {
		if ctx.Err() != nil {
			break
		}
		stat := catStatMap[snap.categoryID]
		if stat == nil {
			stat = &CategoryCleanStat{CategoryID: snap.categoryID, CategoryName: snap.categoryName}
			catStatMap[snap.categoryID] = stat
		}

		if snap.spec.Kind == TargetKindRecycleBin {
			if snap.sizeBytes == 0 && snap.itemCount == 0 {
				continue
			}
			processed++
			if e.recycler.Empty != nil {
				err := e.recycler.Empty(snap.spec.Drive)
				if err != nil {
					stat.SkippedCount++
					if sess != nil {
						sess.RecordSystemAction("empty_recycle_bin", normalizeDriveRoot(snap.spec.Drive)+"$Recycle.Bin", 0, err)
					}
				} else {
					stat.DeletedCount += int(maxInt64(snap.itemCount, 1))
					stat.FreedBytes += snap.sizeBytes
					freedTotal += snap.sizeBytes
					if sess != nil {
						sess.RecordSystemAction("empty_recycle_bin", normalizeDriveRoot(snap.spec.Drive)+"$Recycle.Bin", snap.sizeBytes, nil)
					}
				}
			}
			emitCleanProgress(snap.spec.Name)
			continue
		}

		// 普通文件集合清理：执行前逐一复核整条子目录链重解析点、物理容器边界与白名单（彻底防御扫描后子目录被替换为 Junction 的 TOCTOU 穿透攻击）
		eligible := make([]scannedFile, 0, len(snap.files))
		for _, sf := range snap.files {
			hasRP, rpErr := safety.HasReparsePointRelative(sf.rootDir, sf.path)
			if rpErr != nil {
				if errors.Is(rpErr, os.ErrNotExist) {
					// 扫描后至清理前已被外部并发删除（TOCTOU ENOENT），静默忽略且不虚增释放体积
					processed++
					continue
				}
				stat.SkippedCount++
				processed++
				if sess != nil {
					sess.RecordSkipped(snap.categoryID, sf.path, rpErr.Error())
				}
				continue
			}
			if hasRP || !safety.IsWithinResolvedRoot(sf.rootDir, sf.path) {
				stat.SkippedCount++
				processed++
				if sess != nil {
					sess.RecordSkipped(snap.categoryID, sf.path, "skipped reparse point / junction escape")
				}
				continue
			}
			if err := e.guard.ValidateDeleteTarget(sf.path); err != nil {
				stat.SkippedCount++
				processed++
				if sess != nil {
					sess.RecordSkipped(snap.categoryID, sf.path, err.Error())
				}
				continue
			}
			eligible = append(eligible, sf)
		}

		if mode == config.DeleteModeRecycleBin {
			e.deleteFilesViaRecycleBin(ctx, snap, eligible, stat, sess, &processed, &freedTotal, emitCleanProgress)
		} else {
			e.deleteFilesPermanently(ctx, snap, eligible, stat, sess, &processed, &freedTotal, emitCleanProgress)
		}
	}

	// 清理已失效的扫描缓存，确保下次扫描反映最新磁盘状态
	e.snapMu.Lock()
	e.snapshot = nil
	e.snapMu.Unlock()

	var statsList []CategoryCleanStat
	for _, cat := range specsOrder {
		if st, ok := catStatMap[cat.ID]; ok && (st.DeletedCount > 0 || st.SkippedCount > 0 || st.FreedBytes > 0) {
			st.FreedHuman = logger.FormatBytes(st.FreedBytes)
			statsList = append(statsList, *st)
		}
	}

	var summary logger.SessionSummary
	if sess != nil {
		if req.KeepSessionOpen {
			summary = sess.Snapshot()
		} else {
			summary = sess.Close()
		}
	} else {
		summary = logger.SessionSummary{
			FreedBytes: freedTotal,
			FreedHuman: logger.FormatBytes(freedTotal),
		}
	}

	driveAfter, _ := GetDriveUsage(`C:\`)
	return CleanResult{
		Summary:       summary,
		CategoryStats: statsList,
		DriveAfter:    driveAfter,
	}, nil
}

func (e *Engine) deleteFilesPermanently(
	ctx context.Context,
	snap *subTargetSnapshot,
	files []scannedFile,
	stat *CategoryCleanStat,
	sess *logger.Session,
	processed *int64,
	freedTotal *int64,
	emitProgress func(string),
) {
	for idx, sf := range files {
		if ctx.Err() != nil {
			return
		}
		err := os.Remove(sf.path)
		*processed++
		if err == nil {
			stat.DeletedCount++
			stat.FreedBytes += sf.size
			*freedTotal += sf.size
			if sess != nil {
				sess.RecordDeleted(snap.categoryID, sf.path, sf.size)
			}
		} else {
			isGone, reason := ClassifyDeleteError(err)
			if !isGone {
				stat.SkippedCount++
				if sess != nil {
					sess.RecordSkipped(snap.categoryID, sf.path, reason)
				}
			}
		}
		if (idx+1)%32 == 0 || idx == len(files)-1 {
			emitProgress(snap.spec.Name)
		}
	}

	// 自底向上尝试移除已变空的临时子目录（非空或占用目录 os.Remove 会直接返回错误并安全忽略，且绝不触碰容器根目录）
	if snap.spec.RemoveEmptySubdirs && len(snap.candidateDirs) > 0 {
		dirs := append([]string(nil), snap.candidateDirs...)
		sort.Slice(dirs, func(i, j int) bool {
			return len(dirs[i]) > len(dirs[j])
		})
		for _, d := range dirs {
			if isRP, rpErr := safety.IsReparsePoint(d); rpErr != nil || isRP {
				continue
			}
			if e.guard.ValidateDeleteTarget(d) == nil {
				_ = os.Remove(d)
			}
		}
	}
}

func (e *Engine) deleteFilesViaRecycleBin(
	ctx context.Context,
	snap *subTargetSnapshot,
	files []scannedFile,
	stat *CategoryCleanStat,
	sess *logger.Session,
	processed *int64,
	freedTotal *int64,
	emitProgress func(string),
) {
	for start := 0; start < len(files); start += recycleBatchSize {
		if ctx.Err() != nil {
			return
		}
		end := start + recycleBatchSize
		if end > len(files) {
			end = len(files)
		}
		batch := files[start:end]

		// 仅筛选当前仍存在的路径组成批次
		activeBatch := make([]scannedFile, 0, len(batch))
		batchPaths := make([]string, 0, len(batch))
		for _, sf := range batch {
			if _, statErr := os.Lstat(sf.path); statErr == nil {
				activeBatch = append(activeBatch, sf)
				batchPaths = append(batchPaths, sf.path)
			} else {
				*processed++
			}
		}
		if len(activeBatch) == 0 {
			emitProgress(snap.spec.Name)
			continue
		}

		// 优先整批移入回收站；若批内存在被锁定的文件或超长路径导致整批返回错误，自动无缝降级为逐文件移入！
		batchAttempted := false
		if e.recycler.RecycleBat != nil && len(batchPaths) > 1 {
			batchAttempted = true
			if batchErr := e.recycler.RecycleBat(batchPaths); batchErr == nil {
				for _, sf := range activeBatch {
					*processed++
					stat.DeletedCount++
					stat.FreedBytes += sf.size
					*freedTotal += sf.size
					if sess != nil {
						sess.RecordDeleted(snap.categoryID, sf.path, sf.size)
					}
				}
				emitProgress(snap.spec.Name)
				continue
			}
		}

		// 逐文件回退模式：确保仅跳过真正被锁定的单个文件，其余文件全部正常移入回收站
		for _, sf := range activeBatch {
			if ctx.Err() != nil {
				return
			}
			*processed++
			if _, statErr := os.Lstat(sf.path); os.IsNotExist(statErr) {
				if batchAttempted {
					// 已在部分成功的批次中移入回收站
					stat.DeletedCount++
					stat.FreedBytes += sf.size
					*freedTotal += sf.size
					if sess != nil {
						sess.RecordDeleted(snap.categoryID, sf.path, sf.size)
					}
				}
				// 若未调用过批次接口而文件已不存在，属于并发消失文件（TOCTOU ENOENT），静默忽略且不虚增体积
				continue
			}

			err := e.recycler.RecycleOne(sf.path)
			if err == nil {
				stat.DeletedCount++
				stat.FreedBytes += sf.size
				*freedTotal += sf.size
				if sess != nil {
					sess.RecordDeleted(snap.categoryID, sf.path, sf.size)
				}
			} else {
				isGone, reason := ClassifyDeleteError(err)
				if !isGone {
					stat.SkippedCount++
					if sess != nil {
						sess.RecordSkipped(snap.categoryID, sf.path, reason)
					}
				}
			}
		}
		emitProgress(snap.spec.Name)
	}
}

func (e *Engine) selectTargetSnapshots(req CleanRequest) ([]*subTargetSnapshot, []CategorySpec) {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()

	selectedSet := make(map[string]struct{}, len(req.SelectedIDs))
	for _, id := range req.SelectedIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			selectedSet[id] = struct{}{}
		}
	}

	var chosen []*subTargetSnapshot
	for _, cat := range e.lastSpecs {
		_, catSelected := selectedSet[cat.ID]
		if len(selectedSet) == 0 && req.OnlyDefaultSafe && cat.Tier == TierSafe && cat.DefaultChecked {
			catSelected = true
		}
		for _, sub := range cat.SubTargets {
			_, subSelected := selectedSet[sub.ID]
			if !catSelected && !subSelected {
				continue
			}
			if snap, ok := e.snapshot[sub.ID]; ok {
				chosen = append(chosen, snap)
			}
		}
	}
	return chosen, e.lastSpecs
}

func matchesFileFilters(fileName string, prefixes []string, exts []string) bool {
	lowerName := strings.ToLower(fileName)
	if len(prefixes) > 0 {
		matchedPrefix := false
		for _, p := range prefixes {
			if strings.HasPrefix(lowerName, strings.ToLower(p)) {
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			return false
		}
	}
	if len(exts) > 0 {
		matchedExt := false
		ext := strings.ToLower(filepath.Ext(lowerName))
		for _, allowed := range exts {
			if ext == strings.ToLower(allowed) {
				matchedExt = true
				break
			}
		}
		if !matchedExt {
			return false
		}
	}
	return true
}

func maxInt32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
