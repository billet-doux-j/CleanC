//go:build windows

package analyzer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cleanc/internal/cleaner"
	"cleanc/internal/config"
	"cleanc/internal/logger"
	"cleanc/internal/safety"
)

// 常用大文件筛选阈值常量（字节）。
const (
	FilterAll       int64 = 0
	FilterOver100MB int64 = 100 * 1024 * 1024
	FilterOver500MB int64 = 500 * 1024 * 1024
	FilterOver1GB   int64 = 1024 * 1024 * 1024

	// pruneLeafThresholdBytes 控制深层微小目录索引裁剪阈值（先 100% 精确汇总父目录体积，再释放深层微小叶节点以控制常驻内存 < 2MB）。
	pruneLeafThresholdBytes = 512 * 1024
	maxDirectChildrenInView = 60
)

var (
	// ErrNoAnalysisSnapshot 表示尚未执行磁盘空间分析扫描。
	ErrNoAnalysisSnapshot = errors.New("analyzer: disk space scan has not been executed yet")
	// ErrDirectoryNotInSnapshot 表示请求的钻取目录不在最近一次扫描结果中。
	ErrDirectoryNotInSnapshot = errors.New("analyzer: directory not found in current scan snapshot")
	// ErrConfirmationRequired 表示执行大文件或目录删除前必须经过用户确认。
	ErrConfirmationRequired = errors.New("analyzer: explicit user confirmation is required before deleting item")
	// ErrReparsePointProtected 禁止删除或穿透符号链接/目录联接点。
	ErrReparsePointProtected = errors.New("analyzer: symbolic links and NTFS junctions cannot be deleted here")
)

// AnalyzeProgress 描述高速空间扫描期间实时推送给前端的滚动进度数据。
type AnalyzeProgress struct {
	CurrentDir   string `json:"currentDir"`
	ScannedFiles int64  `json:"scannedFiles"`
	ScannedDirs  int64  `json:"scannedDirs"`
	ScannedBytes int64  `json:"scannedBytes"`
	ScannedHuman string `json:"scannedHuman"`
}

// ProgressFunc 为空间分析实时进度回调。
type ProgressFunc func(evt AnalyzeProgress)

// DirNodeView 表示目录树空间占比视图节点。
type DirNodeView struct {
	Name            string        `json:"name"`
	Path            string        `json:"path"`
	SizeBytes       int64         `json:"sizeBytes"`
	SizeHuman       string        `json:"sizeHuman"`
	DirectBytes     int64         `json:"directBytes"`
	DirectHuman     string        `json:"directHuman"`
	FileCount       int64         `json:"fileCount"`
	PercentOfRoot   float64       `json:"percentOfRoot"`
	PercentOfParent float64       `json:"percentOfParent"`
	Protected       bool          `json:"protected"`
	ProtectRule     string        `json:"protectRule,omitempty"`
	ProtectReason   string        `json:"protectReason,omitempty"`
	HasChildren     bool          `json:"hasChildren"`
	Children        []DirNodeView `json:"children,omitempty"`
}

// FileEntry 表示大文件排行榜中的单条文件信息。
type FileEntry struct {
	Rank          int     `json:"rank"`
	Name          string  `json:"name"`
	Path          string  `json:"path"`
	DirPath       string  `json:"dirPath"`
	Extension     string  `json:"extension"`
	SizeBytes     int64   `json:"sizeBytes"`
	SizeHuman     string  `json:"sizeHuman"`
	PercentOfRoot float64 `json:"percentOfRoot"`
	ModTime       string  `json:"modTime"`
	Protected     bool    `json:"protected"`
	ProtectRule   string  `json:"protectRule,omitempty"`
	ProtectReason string  `json:"protectReason,omitempty"`
}

// AnalyzeReport 表示一次 C 盘（或指定路径）空间分析的完整首屏结果。
type AnalyzeReport struct {
	RootPath       string             `json:"rootPath"`
	ScannedAt      string             `json:"scannedAt"`
	DurationMs     int64              `json:"durationMs"`
	Drive          cleaner.DriveUsage `json:"drive"`
	TotalFiles     int64              `json:"totalFiles"`
	TotalDirs      int64              `json:"totalDirs"`
	TotalScanBytes int64              `json:"totalScanBytes"`
	TotalScanHuman string             `json:"totalScanHuman"`
	RootTree       DirNodeView        `json:"rootTree"`
	TopFiles       []FileEntry        `json:"topFiles"`
}

// DeleteItemRequest 描述用户在空间分析视图对单个大文件或目录发起的删除请求。
type DeleteItemRequest struct {
	TargetPath string            `json:"targetPath"`
	DeleteMode config.DeleteMode `json:"deleteMode"` // "permanent" | "recycle_bin"
	Confirmed  bool              `json:"confirmed"`  // 必须为 true
}

// DeleteItemResult 返回单项大文件/目录删除后的执行结果与最新磁盘状态。
type DeleteItemResult struct {
	TargetPath   string                `json:"targetPath"`
	DeletedCount int                   `json:"deletedCount"`
	SkippedCount int                   `json:"skippedCount"`
	FreedBytes   int64                 `json:"freedBytes"`
	FreedHuman   string                `json:"freedHuman"`
	Summary      logger.SessionSummary `json:"summary"`
	DriveAfter   cleaner.DriveUsage    `json:"driveAfter"`
}

type dirNode struct {
	path        string
	name        string
	depth       int
	directBytes int64
	directFiles int64
	totalBytes  int64
	totalFiles  int64
	children    []*dirNode
}

// workStack 为无界切片 LIFO 并发工作栈，彻底消除有界 Channel 父子互等死锁风险。
type workStack struct {
	mu      sync.Mutex
	cond    *sync.Cond
	stack   []*dirNode
	active  int // 当前正在执行目录读取的活跃 Worker 数
	closed  bool
}

func newWorkStack(root *dirNode) *workStack {
	ws := &workStack{
		stack: []*dirNode{root},
	}
	ws.cond = sync.NewCond(&ws.mu)
	return ws
}

func (ws *workStack) pop(ctx context.Context) (*dirNode, bool) {
	ws.mu.Lock()
	defer ws.mu.Unlock()

	for len(ws.stack) == 0 && !ws.closed {
		if ctx.Err() != nil {
			ws.closed = true
			ws.cond.Broadcast()
			return nil, false
		}
		if ws.active == 0 {
			// 栈已空且没有任何 Worker 仍在产生新子目录 -> 全局遍历自然收敛完成！
			ws.closed = true
			ws.cond.Broadcast()
			return nil, false
		}
		ws.cond.Wait()
	}

	if ws.closed || len(ws.stack) == 0 || ctx.Err() != nil {
		return nil, false
	}

	// LIFO 弹出栈顶，保持极低内存前沿并让多协程自然窃取不同顶层子树
	last := len(ws.stack) - 1
	node := ws.stack[last]
	ws.stack[last] = nil
	ws.stack = ws.stack[:last]
	ws.active++
	return node, true
}

func (ws *workStack) completeAndPush(children []*dirNode) {
	ws.mu.Lock()
	ws.active--
	if !ws.closed && len(children) > 0 {
		ws.stack = append(ws.stack, children...)
		ws.cond.Broadcast()
	} else if ws.active == 0 && len(ws.stack) == 0 {
		ws.closed = true
		ws.cond.Broadcast()
	}
	ws.mu.Unlock()
}

func (ws *workStack) abort() {
	ws.mu.Lock()
	ws.closed = true
	ws.cond.Broadcast()
	ws.mu.Unlock()
}

// Engine 管理高速磁盘目录树分析、Top N 大文件缓存、下钻查询与安全单项删除。
type Engine struct {
	guard          *safety.Guard
	workers        int
	topCacheSize   int
	recycleOne     func(absPath string) error
	explorerLaunch func(cmdLine string) error

	snapMu       sync.RWMutex
	rootNode     *dirNode
	dirIndex     map[string]*dirNode // 小写规范化路径 -> *dirNode，支持 O(1) 秒级钻取
	cachedTop    []FileEntry
	rootScanSize int64
}

// Option 配置空间分析引擎。
type Option func(*Engine)

// WithGuard 注入自定义安全白名单校验器。
func WithGuard(g *safety.Guard) Option {
	return func(e *Engine) {
		if g != nil {
			e.guard = g
		}
	}
}

// WithTopCacheSize 自定义内部缓存的最大大文件排行数量（默认 500）。
func WithTopCacheSize(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.topCacheSize = n
		}
	}
}

// WithRecycleFunc 注入单文件/目录移入回收站函数（便于单元测试隔离）。
func WithRecycleFunc(fn func(absPath string) error) Option {
	return func(e *Engine) {
		if fn != nil {
			e.recycleOne = fn
		}
	}
}

// WithExplorerLauncher 注入自定义资源管理器启动函数（便于单元测试验证命令行）。
func WithExplorerLauncher(fn func(cmdLine string) error) Option {
	return func(e *Engine) {
		if fn != nil {
			e.explorerLaunch = fn
		}
	}
}

// NewEngine 创建并发高速空间分析引擎。
func NewEngine(opts ...Option) *Engine {
	workers := runtime.GOMAXPROCS(0) * 2
	if workers < 8 {
		workers = 8
	}
	if workers > 24 {
		workers = 24
	}

	e := &Engine{
		guard:          safety.DefaultGuard(),
		workers:        workers,
		topCacheSize:   DefaultMaxCachedTopFiles,
		recycleOne:     cleaner.MoveFileToRecycleBin,
		explorerLaunch: launchExplorerCmdLine,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// Analyze 并发扫描指定根目录（为空时默认 `C:\`），构建目录树占比索引与 Top N 大文件排行榜。
func (e *Engine) Analyze(ctx context.Context, rootPath string, onProgress ProgressFunc) (AnalyzeReport, error) {
	started := time.Now()
	if strings.TrimSpace(rootPath) == "" {
		rootPath = `C:\`
	}
	normRoot, err := safety.NormalizeWindowsPath(rootPath)
	if err != nil {
		return AnalyzeReport{}, err
	}
	// 严格拒绝直接以符号链接、NTFS 目录联接或循环重解析点作为空间分析根路径，防止跨盘穿透与无限递归
	if _, resErr := safety.ResolveTargetPathStrict(normRoot); resErr != nil {
		return AnalyzeReport{}, resErr
	}
	if len(normRoot) > 3 {
		if isRP, rpErr := safety.IsReparsePoint(normRoot); rpErr != nil {
			return AnalyzeReport{}, rpErr
		} else if isRP {
			return AnalyzeReport{}, fmt.Errorf("%w: %s", ErrReparsePointProtected, normRoot)
		}
	}

	rootName := normRoot
	if base := filepath.Base(normRoot); base != `.` && base != `\` {
		rootName = base
	}
	root := &dirNode{
		path:  normRoot,
		name:  rootName,
		depth: 0,
	}

	ws := newWorkStack(root)
	stopWatcher := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			ws.abort()
		case <-stopWatcher:
		}
	}()

	var scannedFiles atomic.Int64
	var scannedDirs atomic.Int64
	var scannedBytes atomic.Int64

	trackers := make([]*topTracker, e.workers)
	var wg sync.WaitGroup
	for w := 0; w < e.workers; w++ {
		trackers[w] = newTopTracker(e.topCacheSize)
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			localTop := trackers[workerIdx]

			for {
				node, ok := ws.pop(ctx)
				if !ok {
					return
				}

				func(node *dirNode) {
					completed := false
					defer func() {
						if r := recover(); r != nil {
							ws.abort()
							panic(r)
						}
						if !completed {
							ws.completeAndPush(nil)
						}
					}()

					files, subNames, readErr := readDirFast(node.path)
					if readErr != nil {
						completed = true
						ws.completeAndPush(nil)
						return
					}

					var dirBytes int64
					for _, f := range files {
						dirBytes += f.sizeBytes
						localTop.consider(candidateFile{
							dirPath:   node.path,
							name:      f.name,
							sizeBytes: f.sizeBytes,
							modUnix:   f.modTime,
						})
					}
					node.directBytes = dirBytes
					node.directFiles = int64(len(files))

					var children []*dirNode
					if len(subNames) > 0 {
						children = make([]*dirNode, 0, len(subNames))
						for _, sub := range subNames {
							childPath := filepath.Join(node.path, sub)
							children = append(children, &dirNode{
								path:  childPath,
								name:  sub,
								depth: node.depth + 1,
							})
						}
						node.children = children
					}

					dNow := scannedDirs.Add(1)
					fNow := scannedFiles.Add(int64(len(files)))
					bNow := scannedBytes.Add(dirBytes)

					// 每遍历 256 个目录节流触发一次进度回调，保证高吞吐同时前端数字丝滑滚动
					if onProgress != nil && dNow%256 == 0 {
						onProgress(AnalyzeProgress{
							CurrentDir:   node.path,
							ScannedFiles: fNow,
							ScannedDirs:  dNow,
							ScannedBytes: bNow,
							ScannedHuman: logger.FormatBytes(bNow),
						})
					}

					completed = true
					ws.completeAndPush(children)
				}(node)
			}
		}(w)
	}

	wg.Wait()
	close(stopWatcher)

	if err := ctx.Err(); err != nil {
		return AnalyzeReport{}, err
	}

	// 单线程内存后序汇总目录树总大小并排序，构建秒级钻取索引
	dirIndex := make(map[string]*dirNode, 4096)
	rollupAndPruneTree(root, dirIndex)

	// 归并各协程局部最小堆，仅对最终候选 Top K 文件执行一次 safety.Guard 标注（耗时 < 10ms）
	mergedCandidates := mergeTopTrackers(trackers, e.topCacheSize)
	cachedTop := make([]FileEntry, 0, len(mergedCandidates))
	for idx, cf := range mergedCandidates {
		fullPath := filepath.Join(cf.dirPath, cf.name)
		dec := e.guard.Inspect(fullPath)
		entry := FileEntry{
			Rank:          idx + 1,
			Name:          cf.name,
			Path:          fullPath,
			DirPath:       cf.dirPath,
			Extension:     strings.ToLower(filepath.Ext(cf.name)),
			SizeBytes:     cf.sizeBytes,
			SizeHuman:     logger.FormatBytes(cf.sizeBytes),
			PercentOfRoot: calcPercent(cf.sizeBytes, root.totalBytes),
			ModTime:       time.Unix(cf.modUnix, 0).Format(time.RFC3339),
			Protected:     !dec.Allowed,
		}
		if !dec.Allowed {
			entry.ProtectRule = string(dec.Rule)
			entry.ProtectReason = dec.Reason
		}
		cachedTop = append(cachedTop, entry)
	}

	e.snapMu.Lock()
	e.rootNode = root
	e.dirIndex = dirIndex
	e.cachedTop = cachedTop
	e.rootScanSize = root.totalBytes
	e.snapMu.Unlock()

	top100, _ := e.FilterTopFiles(FilterAll, DefaultTopLimit)
	rootView := e.buildDirNodeView(root, root.totalBytes, root.totalBytes, 2)

	driveVol := normRoot[:3]
	driveUsage, _ := cleaner.GetDriveUsage(driveVol)
	totalDirsCount := scannedDirs.Load()
	totalFilesCount := scannedFiles.Load()

	if onProgress != nil {
		onProgress(AnalyzeProgress{
			CurrentDir:   normRoot,
			ScannedFiles: totalFilesCount,
			ScannedDirs:  totalDirsCount,
			ScannedBytes: root.totalBytes,
			ScannedHuman: logger.FormatBytes(root.totalBytes),
		})
	}

	return AnalyzeReport{
		RootPath:       normRoot,
		ScannedAt:      time.Now().Format(time.RFC3339),
		DurationMs:     maxInt64Val(time.Since(started).Milliseconds(), 0),
		Drive:          driveUsage,
		TotalFiles:     totalFilesCount,
		TotalDirs:      totalDirsCount,
		TotalScanBytes: root.totalBytes,
		TotalScanHuman: logger.FormatBytes(root.totalBytes),
		RootTree:       rootView,
		TopFiles:       top100,
	}, nil
}

// FilterTopFiles 在最近一次空间分析快照中按最小体积阈值（如 0 / 100MB / 500MB / 1GB）秒级过滤并返回前 limit 个大文件。
func (e *Engine) FilterTopFiles(minSizeBytes int64, limit int) ([]FileEntry, error) {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()

	if e.rootNode == nil {
		return nil, ErrNoAnalysisSnapshot
	}
	if limit <= 0 {
		limit = DefaultTopLimit
	}

	out := make([]FileEntry, 0, minInt(limit, len(e.cachedTop)))
	for _, item := range e.cachedTop {
		if item.SizeBytes < minSizeBytes {
			// cachedTop 已严格按体积降序排列，小于阈值可直接提前终止！
			break
		}
		cp := item
		cp.Rank = len(out) + 1
		cp.PercentOfRoot = calcPercent(cp.SizeBytes, e.rootScanSize)
		out = append(out, cp)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// GetDirectoryChildren 秒级钻取指定目录的下一级子目录体积占比详情（无需重新扫描磁盘）。
func (e *Engine) GetDirectoryChildren(dirPath string) (DirNodeView, error) {
	norm, err := safety.NormalizeWindowsPath(dirPath)
	if err != nil {
		return DirNodeView{}, err
	}

	e.snapMu.RLock()
	defer e.snapMu.RUnlock()

	if e.rootNode == nil {
		return DirNodeView{}, ErrNoAnalysisSnapshot
	}
	key := strings.ToLower(strings.TrimRight(norm, `\`))
	if len(norm) == 3 && norm[1] == ':' && norm[2] == '\\' {
		key = strings.ToLower(norm)
	}
	node, ok := e.dirIndex[key]
	if !ok {
		return DirNodeView{}, fmt.Errorf("%w: %s", ErrDirectoryNotInSnapshot, norm)
	}

	return e.buildDirNodeView(node, node.totalBytes, e.rootScanSize, 1), nil
}

// RevealInExplorer 在 Windows 资源管理器中打开目标文件或目录所在文件夹并高亮选中该项。
func (e *Engine) RevealInExplorer(targetPath string) error {
	norm, err := safety.NormalizeWindowsPath(targetPath)
	if err != nil {
		return err
	}

	// 验证目标存在（兼容常规文件/目录以及被内核独占锁定的系统文件如 C:\hiberfil.sys）
	if !pathExistsOnWindows(norm) {
		return fmt.Errorf("analyzer: target no longer exists on disk: %s", norm)
	}

	cmdLine := buildExplorerSelectCmdLine(norm)
	return e.explorerLaunch(cmdLine)
}

// DeleteItem 对用户在空间分析页面指定的大文件或目录执行受白名单与二次确认保护的删除（移入回收站或彻底删除）。
func (e *Engine) DeleteItem(
	ctx context.Context,
	req DeleteItemRequest,
	sess *logger.Session,
) (DeleteItemResult, error) {
	if !req.Confirmed {
		return DeleteItemResult{}, ErrConfirmationRequired
	}

	norm, err := safety.NormalizeWindowsPath(req.TargetPath)
	if err != nil {
		return DeleteItemResult{}, err
	}

	// 1. 最高优先级硬编码白名单拦截器校验（含展开重解析点后的真实路径与循环联接拦截，即使目标文件尚未存在亦强制拦截）
	if guardErr := e.guard.ValidateDeleteTarget(norm); guardErr != nil {
		return DeleteItemResult{}, guardErr
	}

	// 2. 拒绝直接操作或穿过任何重解析点（Symlink / NTFS Junction，防止跨盘穿透至未设白名单的其他分区目录）
	if hasRP, rpErr := safety.HasAnyReparsePointInPath(norm); rpErr != nil {
		if !errors.Is(rpErr, os.ErrNotExist) {
			return DeleteItemResult{}, rpErr
		}
	} else if hasRP {
		return DeleteItemResult{}, fmt.Errorf("%w: %s", ErrReparsePointProtected, norm)
	}
	if isRP, rpErr := safety.IsReparsePoint(norm); rpErr != nil {
		if errors.Is(rpErr, os.ErrNotExist) {
			return e.finishConcurrentGoneItem(norm, sess), nil
		}
		return DeleteItemResult{}, rpErr
	} else if isRP {
		return DeleteItemResult{}, fmt.Errorf("%w: %s", ErrReparsePointProtected, norm)
	}

	fi, statErr := os.Lstat(norm)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return e.finishConcurrentGoneItem(norm, sess), nil
		}
		return DeleteItemResult{}, statErr
	}

	mode := req.DeleteMode
	if mode != config.DeleteModeRecycleBin {
		mode = config.DeleteModePermanent
	}

	var deletedCount int
	var skippedCount int
	var freedBytes int64

	if !fi.IsDir() {
		fSize := fi.Size()
		var delErr error
		if mode == config.DeleteModeRecycleBin {
			delErr = e.recycleOne(norm)
		} else {
			delErr = os.Remove(norm)
		}
		if delErr != nil {
			isGone, reason := cleaner.ClassifyDeleteError(delErr)
			if isGone {
				return e.finishConcurrentGoneItem(norm, sess), nil
			}
			skippedCount = 1
			if sess != nil {
				sess.RecordSkipped("analyzer_file", norm, reason)
			}
			return DeleteItemResult{}, fmt.Errorf("analyzer: delete failed (%s): %w", reason, delErr)
		}
		deletedCount = 1
		freedBytes = fSize
		if sess != nil {
			sess.RecordDeleted("analyzer_file", norm, fSize)
		}
	} else {
		// 目录删除：先递归做重解析点与白名单预检，确保目录内部未嵌套任何受保护目标或联接点
		files, subDirs, permSkipped, totalDirBytes, inspectErr := e.collectSafeDirectoryContents(
			ctx,
			norm,
			mode == config.DeleteModePermanent,
			sess,
		)
		if inspectErr != nil {
			if errors.Is(inspectErr, os.ErrNotExist) {
				return e.finishConcurrentGoneItem(norm, sess), nil
			}
			return DeleteItemResult{}, inspectErr
		}
		skippedCount += permSkipped

		if mode == config.DeleteModeRecycleBin {
			if recErr := e.recycleOne(norm); recErr != nil {
				isGone, reason := cleaner.ClassifyDeleteError(recErr)
				if isGone {
					return e.finishConcurrentGoneItem(norm, sess), nil
				}
				if sess != nil {
					sess.RecordSkipped("analyzer_dir", norm, reason)
				}
				return DeleteItemResult{}, fmt.Errorf("analyzer: move directory to recycle bin failed (%s): %w", reason, recErr)
			}
			deletedCount = maxInt(len(files), 1)
			freedBytes = totalDirBytes
			if sess != nil {
				sess.RecordDeleted("analyzer_dir", norm, totalDirBytes)
			}
		} else {
			for _, sf := range files {
				if ctx.Err() != nil {
					break
				}
				if hasRP, rpErr := safety.HasReparsePointRelative(norm, sf.path); (rpErr != nil && !errors.Is(rpErr, os.ErrNotExist)) || hasRP || !safety.IsWithinResolvedRoot(norm, sf.path) {
					skippedCount++
					if sess != nil {
						sess.RecordSkipped("analyzer_dir", sf.path, "skipped reparse point / junction escape")
					}
					continue
				}
				if rmErr := os.Remove(sf.path); rmErr == nil {
					deletedCount++
					freedBytes += sf.size
					if sess != nil {
						sess.RecordDeleted("analyzer_dir", sf.path, sf.size)
					}
				} else {
					isGone, reason := cleaner.ClassifyDeleteError(rmErr)
					if !isGone {
						skippedCount++
						if sess != nil {
							sess.RecordSkipped("analyzer_dir", sf.path, reason)
						}
					}
				}
			}
			// 自底向上移除变空的子目录及目标目录自身（严格跳过重解析点）
			sort.Slice(subDirs, func(i, j int) bool {
				return len(subDirs[i]) > len(subDirs[j])
			})
			for _, sd := range subDirs {
				if isRP, rpErr := safety.IsReparsePoint(sd); rpErr == nil && !isRP {
					_ = os.Remove(sd)
				}
			}
			if isRP, rpErr := safety.IsReparsePoint(norm); rpErr == nil && !isRP {
				_ = os.Remove(norm)
			}
		}
	}

	// 从内存快照移除已删路径，保证前端无须全盘重扫即可立即刷新列表
	if freedBytes > 0 || deletedCount > 0 {
		e.purgeDeletedFromSnapshot(norm, freedBytes)
	}

	var summary logger.SessionSummary
	if sess != nil {
		summary = sess.Close()
	} else {
		summary = logger.SessionSummary{
			DeletedCount: deletedCount,
			SkippedCount: skippedCount,
			FreedBytes:   freedBytes,
			FreedHuman:   logger.FormatBytes(freedBytes),
		}
	}

	driveAfter, _ := cleaner.GetDriveUsage(norm[:3])
	return DeleteItemResult{
		TargetPath:   norm,
		DeletedCount: deletedCount,
		SkippedCount: skippedCount,
		FreedBytes:   freedBytes,
		FreedHuman:   logger.FormatBytes(freedBytes),
		Summary:      summary,
		DriveAfter:   driveAfter,
	}, nil
}

type safeDirFile struct {
	path string
	size int64
}

func (e *Engine) finishConcurrentGoneItem(norm string, sess *logger.Session) DeleteItemResult {
	e.purgeDeletedFromSnapshot(norm, 0)
	var summary logger.SessionSummary
	if sess != nil {
		sess.RecordSkipped("analyzer_item", norm, "item disappeared concurrently (ENOENT)")
		summary = sess.Close()
	} else {
		summary = logger.SessionSummary{
			SkippedCount: 0,
			FreedBytes:   0,
			FreedHuman:   logger.FormatBytes(0),
		}
	}
	driveAfter, _ := cleaner.GetDriveUsage(norm[:3])
	return DeleteItemResult{
		TargetPath: norm,
		FreedBytes: 0,
		FreedHuman: logger.FormatBytes(0),
		Summary:    summary,
		DriveAfter: driveAfter,
	}
}

func (e *Engine) collectSafeDirectoryContents(
	ctx context.Context,
	rootDir string,
	allowSkipRestrictedChild bool,
	sess *logger.Session,
) (files []safeDirFile, subDirs []string, permSkipped int, totalBytes int64, err error) {
	walkErr := filepath.WalkDir(rootDir, func(cur string, d fs.DirEntry, wErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		isRoot := strings.EqualFold(cur, rootDir)
		if wErr != nil {
			if !isRoot && (errors.Is(wErr, os.ErrNotExist) || errors.Is(wErr, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(wErr, syscall.ERROR_PATH_NOT_FOUND)) {
				// 子项在遍历中途已并发消失（TOCTOU ENOENT），安全忽略
				return nil
			}
			if !isRoot && allowSkipRestrictedChild && (os.IsPermission(wErr) || errors.Is(wErr, syscall.ERROR_ACCESS_DENIED)) {
				permSkipped++
				if sess != nil {
					sess.RecordSkipped("analyzer_dir", cur, "access denied (ACL restricted subdirectory)")
				}
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			return wErr
		}
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("%w: nested link %s", ErrReparsePointProtected, cur)
		}
		if isRP, rpErr := safety.IsReparsePoint(cur); rpErr != nil {
			if !isRoot && errors.Is(rpErr, os.ErrNotExist) {
				return nil
			}
			return rpErr
		} else if isRP {
			return fmt.Errorf("%w: nested reparse point %s", ErrReparsePointProtected, cur)
		}
		if gErr := e.guard.ValidateDeleteTarget(cur); gErr != nil {
			return gErr
		}
		if d.IsDir() {
			if !isRoot {
				subDirs = append(subDirs, cur)
			}
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			if errors.Is(iErr, os.ErrNotExist) {
				return nil
			}
			return iErr
		}
		sz := info.Size()
		if sz < 0 {
			sz = 0
		}
		files = append(files, safeDirFile{path: cur, size: sz})
		totalBytes += sz
		return nil
	})
	return files, subDirs, permSkipped, totalBytes, walkErr
}

func (e *Engine) purgeDeletedFromSnapshot(deletedNormPath string, freedBytes int64) {
	e.snapMu.Lock()
	defer e.snapMu.Unlock()

	lowerTarget := strings.ToLower(strings.TrimRight(deletedNormPath, `\`))
	filtered := e.cachedTop[:0]
	for _, item := range e.cachedTop {
		itemLower := strings.ToLower(item.Path)
		if itemLower == lowerTarget || strings.HasPrefix(itemLower, lowerTarget+`\`) {
			continue
		}
		filtered = append(filtered, item)
	}
	e.cachedTop = filtered

	if e.rootScanSize >= freedBytes {
		e.rootScanSize -= freedBytes
	}

	if e.dirIndex == nil {
		return
	}
	// 若删除的是整个子目录，从索引与父目录 children 中移除
	delete(e.dirIndex, lowerTarget)
	parentPath := filepath.Dir(deletedNormPath)
	parentKey := normalizeDirIndexKey(parentPath)
	if parentNode, ok := e.dirIndex[parentKey]; ok && len(parentNode.children) > 0 {
		kept := parentNode.children[:0]
		for _, ch := range parentNode.children {
			if !strings.EqualFold(strings.TrimRight(ch.path, `\`), strings.TrimRight(deletedNormPath, `\`)) {
				kept = append(kept, ch)
			}
		}
		parentNode.children = kept
	}

	// 沿祖先链向上扣减已释放字节数，使目录树占比实时同步更新
	cur := parentPath
	for {
		key := normalizeDirIndexKey(cur)
		if node, ok := e.dirIndex[key]; ok {
			if node.totalBytes >= freedBytes {
				node.totalBytes -= freedBytes
			} else {
				node.totalBytes = 0
			}
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
}

func normalizeDirIndexKey(normPath string) string {
	if len(normPath) == 3 && normPath[1] == ':' && normPath[2] == '\\' {
		return strings.ToLower(normPath)
	}
	return strings.ToLower(strings.TrimRight(normPath, `\`))
}

func (e *Engine) buildDirNodeView(node *dirNode, parentBytes int64, rootBytes int64, maxChildDepth int) DirNodeView {
	dec := e.guard.Inspect(node.path)
	view := DirNodeView{
		Name:            node.name,
		Path:            node.path,
		SizeBytes:       node.totalBytes,
		SizeHuman:       logger.FormatBytes(node.totalBytes),
		DirectBytes:     node.directBytes,
		DirectHuman:     logger.FormatBytes(node.directBytes),
		FileCount:       node.totalFiles,
		PercentOfRoot:   calcPercent(node.totalBytes, rootBytes),
		PercentOfParent: calcPercent(node.totalBytes, parentBytes),
		Protected:       !dec.Allowed,
		HasChildren:     len(node.children) > 0,
	}
	if !dec.Allowed {
		view.ProtectRule = string(dec.Rule)
		view.ProtectReason = dec.Reason
	}

	if maxChildDepth > 0 && len(node.children) > 0 {
		limit := minInt(len(node.children), maxDirectChildrenInView)
		view.Children = make([]DirNodeView, 0, limit)
		for i := 0; i < limit; i++ {
			ch := node.children[i]
			if ch.totalBytes == 0 && ch.totalFiles == 0 {
				continue
			}
			view.Children = append(view.Children, e.buildDirNodeView(ch, node.totalBytes, rootBytes, maxChildDepth-1))
		}
	}
	return view
}

func rollupAndPruneTree(node *dirNode, index map[string]*dirNode) {
	totalB := node.directBytes
	totalF := node.directFiles

	for _, ch := range node.children {
		rollupAndPruneTree(ch, index)
		totalB += ch.totalBytes
		totalF += ch.totalFiles
	}

	node.totalBytes = totalB
	node.totalFiles = totalF

	// 按总大小降序排列子目录
	if len(node.children) > 1 {
		sort.Slice(node.children, func(i, j int) bool {
			return node.children[i].totalBytes > node.children[j].totalBytes
		})
	}

	// 裁剪深度 >= 3 且总大小不足 512KB 的微小叶目录引用（父节点体积已精确累加完毕），大幅降低全盘索引常驻内存
	if node.depth >= 2 && len(node.children) > 0 {
		kept := node.children[:0]
		for _, ch := range node.children {
			if ch.totalBytes >= pruneLeafThresholdBytes || node.depth < 2 {
				kept = append(kept, ch)
			}
		}
		node.children = kept
	}

	// 注册到钻取哈希索引
	key := strings.ToLower(strings.TrimRight(node.path, `\`))
	if len(node.path) == 3 && node.path[1] == ':' && node.path[2] == '\\' {
		key = strings.ToLower(node.path)
	}
	index[key] = node
}

// buildExplorerSelectCmdLine 构造严格兼容带空格与中文路径的 Windows Explorer 选中参数：
// 形如：`C:\Windows\explorer.exe /select,"C:\Path With Spaces\file.iso"`。
func buildExplorerSelectCmdLine(normalizedPath string) string {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	explorerExe := filepath.Join(winRoot, "explorer.exe")
	return fmt.Sprintf(`"%s" /select,"%s"`, explorerExe, normalizedPath)
}

func launchExplorerCmdLine(cmdLine string) error {
	winRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	explorerExe := filepath.Join(winRoot, "explorer.exe")
	cmd := exec.Command(explorerExe)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:    cmdLine,
		HideWindow: true,
	}
	return cmd.Start()
}

func pathExistsOnWindows(normPath string) bool {
	if _, err := os.Lstat(normPath); err == nil {
		return true
	}
	// 兜底检查如 C:\hiberfil.sys 等导致 Lstat 特殊情况的系统锁定文件
	parent := filepath.Dir(normPath)
	base := filepath.Base(normPath)
	files, dirs, err := readDirFast(parent)
	if err != nil {
		return false
	}
	for _, f := range files {
		if strings.EqualFold(f.name, base) {
			return true
		}
	}
	for _, d := range dirs {
		if strings.EqualFold(d, base) {
			return true
		}
	}
	return false
}

func calcPercent(part, whole int64) float64 {
	if whole <= 0 || part <= 0 {
		return 0
	}
	if part >= whole {
		return 100
	}
	return math.Round((float64(part)/float64(whole))*10000) / 100
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxInt64Val(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
